package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/segfaultpw/orangebox/internal/adapter/claudecode"
	"github.com/segfaultpw/orangebox/internal/client"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/store"
)

const (
	// chainWindow is how many of the newest entries status checks the chain
	// of; orangebox verify checks all of them.
	chainWindow  = 1000
	probeTimeout = time.Second
	// floodRecent is how old the newest intake-flood finding may be for the
	// flood to count as going on: the daemon tells one that goes on once a
	// minute.
	floodRecent = 2 * time.Minute
	// The daemon's rules for free space below the floor, its return, and a
	// flood of events. The daemon package cannot be imported here.
	ruleStorageLow       = "storage-low"
	ruleStorageRecovered = "storage-recovered"
	ruleIntakeFlood      = "intake-flood"
	// floodEnded ends the evidence of the intake-flood finding the daemon
	// writes once a flood is over.
	floodEnded = " ended"
)

// check is one line of orangebox status. A note says something the user
// may want to change and is no failure.
type check struct {
	name string
	ok   bool
	note bool
	text string
}

// printChecks writes a line for each check and returns the exit status: 1
// when one failed.
func printChecks(w io.Writer, checks []check) int {
	code := 0
	for _, ch := range checks {
		mark := "ok"
		switch {
		case ch.note:
			mark = "note"
		case !ch.ok:
			mark, code = "FAIL", 1
		}
		_, _ = fmt.Fprintf(w, "%-4s  %-10s  %s\n", mark, ch.name, ch.text)
	}
	return code
}

func runStatus(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("status", stderr)
	c := addCommon(fs)
	pos, err := parseArgs(fs, args)
	if err != nil {
		return usageStatus(err, 2)
	}
	if len(pos) > 0 {
		_, _ = fmt.Fprintf(stderr, "orangebox status: unexpected argument %q\n", pos[0])
		return 2
	}
	cfg, dir, err := c.load()
	if err != nil {
		return fail(stderr, "%v", err)
	}
	heartbeat := time.Duration(cfg.HeartbeatSeconds) * time.Second
	logChecks := checkLog(dir, heartbeat, cfg.RetentionDays, time.Now())
	checks := append([]check{checkDaemon(cfg.IngestSocket()), logChecks[0], checkHooks(cfg.ManagedSettingsPath)}, checkHarnesses()...)
	if c.thisMachine() {
		checks = append(checks, platformChecks(cfg)...)
	}
	checks = append(checks, logChecks[1:]...)
	out := bufio.NewWriter(stdout)
	code := printChecks(out, checks)
	if err := out.Flush(); err != nil {
		return fail(stderr, "write output: %s", rootCause(err))
	}
	return code
}

// checkDaemon connects to the ingest socket and waits for the ack. A
// connection that sends nothing is acked and not recorded, so the probe
// adds nothing to the log.
func checkDaemon(sock string) check {
	ch := check{name: "daemon"}
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", sock)
	if err != nil {
		ch.text = fmt.Sprintf("%s is not reachable: %s", sock, rootCause(err))
		return ch
	}
	defer func() { _ = conn.Close() }()
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		ch.text = sock + " is not a unix socket"
		return ch
	}
	var ack [1]byte
	err = uc.SetDeadline(time.Now().Add(probeTimeout))
	if err == nil {
		err = uc.CloseWrite()
	}
	if err == nil {
		_, err = io.ReadFull(uc, ack[:])
	}
	switch {
	case err != nil:
		ch.text = fmt.Sprintf("%s accepted a connection but did not answer: %s", sock, rootCause(err))
	case ack[0] != client.Ack:
		ch.text = fmt.Sprintf("%s answered %#x, not the daemon's ack", sock, ack[0])
	default:
		ch.ok, ch.text = true, sock+" accepts events"
	}
	return ch
}

// checkHooks reads the managed settings drop-in and fails unless every hook
// event the recorder knows runs the orangebox binary: a file from an older
// package, or one with an event taken out, records less and says nothing.
// It reads the file only; whether the harness applies it is not something
// a file can show.
func checkHooks(path string) check {
	ch := check{name: "hooks"}
	data, err := os.ReadFile(path) //nolint:gosec // the configured managed settings file
	switch {
	case errors.Is(err, fs.ErrNotExist):
		ch.text = path + " not found, so the hooks are not registered"
		return ch
	case err != nil:
		ch.text = fmt.Sprintf("cannot read %s: %s", path, rootCause(err))
		return ch
	}
	var settings struct {
		Hooks map[string][]hookGroup `json:"hooks"`
	}
	if err := json.Unmarshal(data, &settings); err != nil {
		ch.text = path + " is not a valid settings file"
		return ch
	}
	want := claudecode.HookEvents()
	var missing []string
	for _, name := range want {
		if !runsOrangebox(settings.Hooks[name]) {
			missing = append(missing, name)
		}
	}
	switch {
	case len(missing) == len(want):
		ch.text = path + " does not run the orangebox binary"
	case len(missing) > 0:
		ch.text = fmt.Sprintf("%s runs orangebox on %d of %d hook events; these are not recorded: %s",
			path, len(want)-len(missing), len(want), strings.Join(missing, ", "))
	default:
		ch.ok, ch.text = true, fmt.Sprintf("%s runs orangebox on all %d hook events", path, len(want))
	}
	return ch
}

// hookGroup is one matcher group of a Claude Code settings hooks entry.
type hookGroup struct {
	Hooks []struct {
		Command string `json:"command"`
	} `json:"hooks"`
}

func runsOrangebox(groups []hookGroup) bool {
	for _, g := range groups {
		for _, h := range g.Hooks {
			fields := strings.Fields(h.Command)
			if len(fields) > 0 && filepath.Base(strings.Trim(fields[0], `"'`)) == "orangebox" {
				return true
			}
		}
	}
	return false
}

// chainItem is what the chain check needs of one entry or unreadable line.
type chainItem struct {
	seq        uint64
	hash, prev string
	hashOK     bool
	err        error
}

// logScan is what status learns from the newest segments of the log.
type logScan struct {
	window   []chainItem
	last     *store.Record
	notifier notifierScan
	// entries is how many entries were read. start is the newest
	// daemon_start among them, storage the newest storage-low or
	// storage-recovered finding and flood the newest intake-flood finding;
	// each is nil when there is none. event is the newest event, and
	// eventDegraded says it was stored without its raw, as the daemon
	// stores events below the free-space floor.
	entries               uint64
	start, storage, flood *store.Record
	event                 *store.Record
	eventDegraded         bool
	// header is the newest segment header, and headerChained says it names
	// its key chain.
	header        *store.Record
	headerChained bool
}

// degraded reports whether the newest thing the log says about the storage
// floor is that the daemon is below it: the newest of the last event, which
// carries the mark itself, the last storage-low or storage-recovered
// finding, and the last daemon_start, since the daemon reads the free space
// when it starts and says so again when it is still low.
func (sc *logScan) degraded() bool {
	var newest uint64
	low := false
	for _, c := range []struct {
		rec *store.Record
		low bool
	}{
		{sc.start, false},
		{sc.event, sc.eventDegraded},
		{sc.storage, sc.storage != nil && findingOf(sc.storage).Rule == ruleStorageLow},
	} {
		if c.rec != nil && c.rec.Body.Seq > newest {
			newest, low = c.rec.Body.Seq, c.low
		}
	}
	return low
}

// needsCause says the log is degraded and nothing read so far tells since
// when: neither the finding nor a daemon_start, before which it is not to
// be looked for.
func (sc *logScan) needsCause() bool {
	return sc.degraded() && sc.storage == nil && sc.start == nil
}

// degradedMark reports whether raw is what the daemon stores in place of an
// event's raw below the free-space floor.
func degradedMark(raw json.RawMessage) bool {
	if len(raw) > 512 {
		return false
	}
	var m struct {
		Degraded bool   `json:"degraded"`
		SHA256   string `json:"sha256"`
	}
	return json.Unmarshal(raw, &m) == nil && m.Degraded && m.SHA256 != ""

}

// take keeps r when it is newer than what the scan holds of its kind.
// Segments are read newest first, and each from its start. degraded is
// degradedMark of its raw, which r no longer holds.
func (sc *logScan) take(r *store.Record, degraded bool) {
	newer := func(have *store.Record) bool { return have == nil || r.Body.Seq > have.Body.Seq }
	switch r.Body.Kind {
	case entry.KindSegmentHeader:
		if newer(sc.header) {
			h, err := store.ParseSegmentHeader(r.Body.Data)
			sc.header, sc.headerChained = r, err == nil && h.Chain != nil
		}
	case entry.KindEvent:
		if newer(sc.event) {
			sc.event, sc.eventDegraded = r, degraded
		}
	case entry.KindDaemonStart:
		if newer(sc.start) {
			sc.start = r
		}
	case entry.KindFinding:
		switch findingOf(r).Rule {
		case ruleStorageLow, ruleStorageRecovered:
			if newer(sc.storage) {
				sc.storage = r
			}
		case ruleIntakeFlood:
			if newer(sc.flood) {
				sc.flood = r
			}
		}
	}
}

// statusFinding is what status reads of a finding entry.
type statusFinding struct {
	Rule     string `json:"rule"`
	Evidence string `json:"evidence"`
}

func findingOf(r *store.Record) statusFinding {
	var f statusFinding
	_ = json.Unmarshal(r.Body.Data, &f) // a finding that cannot be read has no rule
	return f
}

// notifierScan is what the notifier check reads: the newest of
// notifier_connect, notifier_disconnect and daemon_start, and for each uid
// the number of its subscribers attached by its newest notifier entry
// since the newest daemon_start.
type notifierScan struct {
	newest *store.Record
	byUID  map[uint32]int
	// done says nothing older can change the above: a daemon_start was
	// read, or the uids found account for everything attached.
	done bool
}

// notifierData is the data the daemon writes with each notifier_connect and
// notifier_disconnect: the subscribers of the entry's uid and of all uids
// attached after its event. Entries written before these fields existed
// have neither.
type notifierData struct {
	Attached      *int `json:"attached"`
	AttachedTotal *int `json:"attached_total"`
}

func readNotifierData(rec *store.Record) (notifierData, bool) {
	var d notifierData
	if json.Unmarshal(rec.Body.Data, &d) != nil || d.Attached == nil || d.AttachedTotal == nil {
		return notifierData{}, false
	}
	return d, true
}

// segmentNotifiers is the notifier part of one segment, read forwards.
type segmentNotifiers struct {
	newest   *store.Record
	byUID    map[uint32]int
	sawStart bool
}

func (sn *segmentNotifiers) add(r *store.Record) {
	switch r.Body.Kind {
	case entry.KindDaemonStart:
		sn.newest, sn.byUID, sn.sawStart = r, map[uint32]int{}, true
	case entry.KindNotifierConnect, entry.KindNotifierDisconnect:
		sn.newest = r
		if d, ok := readNotifierData(r); ok && r.Body.Peer != nil {
			if sn.byUID == nil {
				sn.byUID = map[uint32]int{}
			}
			sn.byUID[r.Body.Peer.UID] = *d.Attached
		}
	}
}

// merge takes in an older segment's part, as segments are read newest
// first.
func (n *notifierScan) merge(sn segmentNotifiers) {
	if n.done {
		return
	}
	if n.newest == nil {
		n.newest = sn.newest
	}
	for uid, a := range sn.byUID {
		if _, ok := n.byUID[uid]; !ok {
			if n.byUID == nil {
				n.byUID = map[uint32]int{}
			}
			n.byUID[uid] = a
		}
	}
	switch {
	case sn.sawStart:
		n.done = true
	case n.newest != nil && n.newest.Body.Kind == entry.KindDaemonStart:
		n.done = true
	case n.newest != nil:
		d, ok := readNotifierData(n.newest)
		if !ok {
			n.done = true
			break
		}
		sum := 0
		for _, a := range n.byUID {
			sum += a
		}
		n.done = sum >= *d.AttachedTotal
	}
}

// checkLog returns the log, notifier, last entry, chain, storage, intake
// and retention checks. It reads segments newest first and stops once it
// has the chain window and the newest entry that decides whether a
// notifier is attached; the intake check tells of the entries read for
// that. When the newest event shows the daemon is degraded, it reads on
// back to the finding that says since when.
func checkLog(dir string, heartbeat time.Duration, retentionDays int, now time.Time) []check {
	logCh := check{name: "log"}
	sc, err := scanLog(dir)
	if err != nil {
		logCh.text = strings.TrimPrefix(readError(dir, err), "orangebox: ")
		skipped := "not checked, the log cannot be read"
		return []check{
			logCh, {name: "notifier", text: skipped}, {name: "last entry", text: skipped}, {name: "chain", text: skipped},
			{name: "storage", text: skipped}, {name: "intake", text: skipped}, retentionCheck(dir, retentionDays),
		}
	}
	logCh.ok, logCh.text = true, dir+" is readable"
	return []check{
		logCh, notifierCheck(sc.notifier), lastEntryCheck(sc.last, heartbeat, now), chainCheck(sc),
		storageCheck(sc), intakeCheck(sc, now), retentionCheck(dir, retentionDays),
	}
}

// storageCheck tells whether the daemon is in degraded mode, in which it
// stores events without their raw, see logScan.degraded, and since when:
// the storage-low finding that began it, for which scanLog reads as far
// back as it takes.
func storageCheck(sc logScan) check {
	ch := check{name: "storage", ok: true}
	rec := sc.storage
	if sc.degraded() {
		ch.ok = false
		f := statusFinding{}
		if rec != nil {
			f = findingOf(rec)
		}
		if f.Rule != ruleStorageLow || (sc.start != nil && sc.start.Body.Seq > rec.Body.Seq) {
			ch.text = "degraded: the newest event, at " + at(sc.event) + ", is stored without its raw event; the storage-low finding for it is not among the entries of the log"
			return ch
		}
		ch.text = "degraded since " + at(rec) + ": free space is below the floor, so event entries are stored without their raw event"
		if f.Evidence != "" {
			ch.text += " (" + clean(f.Evidence) + ")"
		}
		return ch
	}
	switch {
	case rec == nil:
		ch.text = "raw event bodies are stored; no storage-low among the last " + count(sc.entries, "entry", "entries")
	case sc.start != nil && sc.start.Body.Seq > rec.Body.Seq:
		ch.text = "raw event bodies are stored; no storage-low since the daemon started at " + at(sc.start)
	case findingOf(rec).Rule == ruleStorageRecovered:
		ch.text = "raw event bodies are stored again since " + at(rec) + "; free space was below the floor before"
	default:
		ch.text = "raw event bodies are stored; the newest event, at " + at(sc.event) + ", has its raw event"
	}
	return ch
}

// intakeCheck tells of the newest intake-flood finding among the entries
// read.
func intakeCheck(sc logScan, now time.Time) check {
	ch := check{name: "intake", ok: true}
	rec := sc.flood
	if rec == nil {
		ch.text = "no intake flood among the last " + count(sc.entries, "entry", "entries")
		return ch
	}
	evidence := findingOf(rec).Evidence
	// The finding the daemon writes when a flood is over says so.
	if strings.HasSuffix(evidence, floodEnded) {
		ch.text = "no flood now; the last ended by " + at(rec)
		return ch
	}
	ts, err := time.Parse(time.RFC3339Nano, rec.Body.TS)
	if err == nil && now.Sub(ts) <= floodRecent {
		ch.ok = false
		ch.text = fmt.Sprintf("flood reported %s (seq %s): %s", ago(now.Sub(ts)), thousands(rec.Body.Seq), clean(findingOf(rec).Evidence))
		return ch
	}
	ch.text = "no flood now; the last was reported at " + at(rec)
	return ch
}

// retentionCheck tells the retention setting and how far back the log
// goes, by the date in the name of its oldest segment.
func retentionCheck(dir string, days int) check {
	ch := check{name: "retention", ok: true, text: "the log is kept forever"}
	if days > 0 {
		ch.text = "segments older than " + count(uint64(days), "day", "days") + " are pruned" //nolint:gosec // positive
	}
	segs, err := store.ListSegments(dir)
	switch {
	case err != nil:
		ch.ok = false
		ch.text += "; the segments cannot be listed: " + rootCause(err)
	case len(segs) == 0:
		ch.text += "; the log has no segments"
	default:
		date := segs[0].Date
		if t, err := time.Parse("20060102", date); err == nil {
			date = t.Format(time.DateOnly)
		}
		ch.text += "; the oldest segment is from " + date
	}
	return ch
}

// at is the local time and the seq of rec.
func at(rec *store.Record) string {
	return fmt.Sprintf("%s (seq %s)", localTime(rec.Body.TS), thousands(rec.Body.Seq))
}

func scanLog(dir string) (logScan, error) {
	var sc logScan
	segs, err := store.ListSegments(dir)
	if err != nil {
		return sc, err
	}
	for i := len(segs) - 1; i >= 0; i-- {
		var (
			ring      []chainItem
			last      *store.Record
			notifiers segmentNotifiers
		)
		keep := func(it chainItem) {
			ring = append(ring, it)
			if len(ring) > chainWindow {
				ring = ring[1:]
			}
		}
		end, err := store.ReadSegment(dir, segs[i].Name, store.SegmentPos{}, func(rec store.Record, err error) bool {
			it := chainItem{err: err}
			if err == nil {
				it = chainItem{seq: rec.Body.Seq, hash: rec.Line.Hash, prev: rec.Body.Prev, hashOK: rec.Line.HashOK()}
				r := rec
				degraded := rec.Body.Kind == entry.KindEvent && degradedMark(rec.Body.Raw)
				r.Line.Body, r.Body.Norm, r.Body.Raw = nil, nil, nil
				last = &r
				notifiers.add(&r)
				sc.entries++
				sc.take(&r, degraded)
			}
			keep(it)
			return true
		})
		if err != nil {
			return sc, err
		}
		// Only the newest segment may end in a line still being written.
		if end.Partial && i < len(segs)-1 {
			keep(chainItem{err: tornLine(segs[i].Name, end.Pos)})
		}
		sc.window = append(ring, sc.window...)
		if len(sc.window) > chainWindow {
			sc.window = sc.window[len(sc.window)-chainWindow:]
		}
		if sc.last == nil {
			sc.last = last
		}
		sc.notifier.merge(notifiers)
		if sc.notifier.done && len(sc.window) >= chainWindow && !sc.needsCause() {
			break
		}
	}
	return sc, nil
}

// notifierCheck reads the newest of notifier_connect, notifier_disconnect
// and daemon_start. A connection does not outlive the daemon, so a connect
// before the newest daemon_start no longer counts. The newest notifier
// entry tells how many subscribers are attached in all; a uid with more
// than one is pointed out, since the second may not be orangebox notify
// but something that holds a slot.
func notifierCheck(n notifierScan) check {
	ch := check{name: "notifier"}
	rec := n.newest
	if rec == nil {
		ch.text = "no notifier has connected"
		return ch
	}
	at := fmt.Sprintf("%s (seq %s)", localTime(rec.Body.TS), thousands(rec.Body.Seq))
	if rec.Body.Kind == entry.KindDaemonStart {
		ch.text = "no notifier has connected since the daemon started at " + at
		return ch
	}
	d, ok := readNotifierData(rec)
	switch {
	case !ok && rec.Body.Kind == entry.KindNotifierConnect:
		ch.ok, ch.text = true, "attached since "+at
		return ch
	case !ok || *d.AttachedTotal <= 0:
		ch.text = "the notifier disconnected at " + at
		return ch
	}
	ch.ok = true
	ch.text = count(uint64(*d.AttachedTotal), "notifier", "notifiers") + " attached, as of " + at
	uids := make([]uint32, 0, len(n.byUID))
	for uid, a := range n.byUID {
		if a > 1 {
			uids = append(uids, uid)
		}
	}
	slices.Sort(uids)
	for _, uid := range uids {
		ch.text += fmt.Sprintf("; %d notifiers attached for uid %d, one may be something other than orangebox notify", n.byUID[uid], uid)
	}
	return ch
}

func lastEntryCheck(rec *store.Record, heartbeat time.Duration, now time.Time) check {
	ch := check{name: "last entry"}
	if rec == nil {
		ch.text = "the log has no entries"
		return ch
	}
	ts, err := time.Parse(time.RFC3339Nano, rec.Body.TS)
	if err != nil {
		ch.text = fmt.Sprintf("entry %s has an invalid time", thousands(rec.Body.Seq))
		return ch
	}
	age := now.Sub(ts)
	ch.text = fmt.Sprintf("%s (seq %s, %s)", ago(age), thousands(rec.Body.Seq), localTime(rec.Body.TS))
	ch.ok = age <= 3*heartbeat
	if !ch.ok {
		ch.text += fmt.Sprintf("; the daemon writes an entry at least every %s while it runs", heartbeat)
	}
	return ch
}

// chainCheck tells whether the newest entries link up, and whether the log
// still names its key chains: a log whose newest segment header names none
// links up entry by entry and cannot verify.
func chainCheck(sc logScan) check {
	ch := linkCheck(sc.window)
	if ch.ok && sc.header != nil && !sc.headerChained {
		ch.ok = false
		ch.text = fmt.Sprintf("the segment header at seq %d in %s does not name its key chain: the log has lost its key chains and orangebox verify fails on it; "+
			"the way out is a new log: move the state directory aside and run orangebox init", sc.header.Body.Seq, clean(sc.header.Segment))
	}
	return ch
}

func linkCheck(window []chainItem) check {
	ch := check{name: "chain"}
	if len(window) == 0 {
		ch.ok, ch.text = true, "no entries to check"
		return ch
	}
	for i, it := range window {
		var problem string
		switch {
		case it.err != nil:
			var le *store.LineError
			if errors.As(it.err, &le) {
				problem = fmt.Sprintf("%s line %d cannot be read", le.Segment, le.Line)
			} else {
				problem = "a line cannot be read"
			}
		case !it.hashOK:
			problem = fmt.Sprintf("entry %s does not match its hash", thousands(it.seq))
		case i > 0 && window[i-1].err == nil && it.seq != window[i-1].seq+1:
			problem = fmt.Sprintf("seq %s follows seq %s", thousands(it.seq), thousands(window[i-1].seq))
		case i > 0 && window[i-1].err == nil && it.prev != window[i-1].hash:
			problem = fmt.Sprintf("entry %s does not link to entry %s", thousands(it.seq), thousands(window[i-1].seq))
		}
		if problem != "" {
			ch.text = problem + "; run orangebox verify"
			return ch
		}
	}
	ch.ok, ch.text = true, fmt.Sprintf("the last %s link up", count(uint64(len(window)), "entry", "entries"))
	if len(window) >= chainWindow {
		// The log may hold more than the window, which only verify reads.
		ch.text = fmt.Sprintf("the newest %s link up; run orangebox verify for the whole log", count(uint64(len(window)), "entry", "entries"))
	}
	return ch
}

func localTime(ts string) string {
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return clean(ts)
	}
	return t.Local().Format(time.DateTime)
}
