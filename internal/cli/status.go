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
	"strings"
	"time"

	"github.com/segfaultpw/orangebox/internal/client"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/store"
)

const (
	// chainWindow is how many of the newest entries status checks the chain
	// of; orangebox verify checks all of them.
	chainWindow  = 1000
	probeTimeout = time.Second
)

// check is one line of orangebox status.
type check struct {
	name string
	ok   bool
	text string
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
	logChecks := checkLog(dir, heartbeat, time.Now())
	checks := append([]check{checkDaemon(cfg.IngestSocket()), logChecks[0], checkHooks(cfg.ManagedSettingsPath)}, logChecks[1:]...)
	out := bufio.NewWriter(stdout)
	code := 0
	for _, ch := range checks {
		mark := "ok"
		if !ch.ok {
			mark, code = "FAIL", 1
		}
		_, _ = fmt.Fprintf(out, "%-4s  %-10s  %s\n", mark, ch.name, ch.text)
	}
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

// checkHooks reads the managed settings drop-in and counts the hook events
// whose command runs the orangebox binary.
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
	events := 0
	for _, groups := range settings.Hooks {
		if runsOrangebox(groups) {
			events++
		}
	}
	if events == 0 {
		ch.text = path + " does not run the orangebox binary"
		return ch
	}
	ch.ok, ch.text = true, fmt.Sprintf("%s runs orangebox on %s", path, count(uint64(events), "hook event", "hook events"))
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
	notifier *store.Record // the newest notifier_connect, notifier_disconnect or daemon_start
}

// checkLog returns the log, notifier, last entry and chain checks. It reads
// segments newest first and stops once it has the chain window and the
// newest entry that decides whether a notifier is attached.
func checkLog(dir string, heartbeat time.Duration, now time.Time) []check {
	logCh := check{name: "log"}
	sc, err := scanLog(dir)
	if err != nil {
		logCh.text = strings.TrimPrefix(readError(dir, err), "orangebox: ")
		skipped := "not checked, the log cannot be read"
		return []check{logCh, {name: "notifier", text: skipped}, {name: "last entry", text: skipped}, {name: "chain", text: skipped}}
	}
	logCh.ok, logCh.text = true, dir+" is readable"
	return []check{logCh, notifierCheck(sc.notifier), lastEntryCheck(sc.last, heartbeat, now), chainCheck(sc.window)}
}

func scanLog(dir string) (logScan, error) {
	var sc logScan
	segs, err := store.ListSegments(dir)
	if err != nil {
		return sc, err
	}
	for i := len(segs) - 1; i >= 0; i-- {
		var (
			ring     []chainItem
			last     *store.Record
			notifier *store.Record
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
				r.Line.Body, r.Body.Norm, r.Body.Raw = nil, nil, nil
				last = &r
				switch rec.Body.Kind {
				case entry.KindNotifierConnect, entry.KindNotifierDisconnect, entry.KindDaemonStart:
					notifier = &r
				}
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
		if sc.notifier == nil {
			sc.notifier = notifier
		}
		if sc.notifier != nil && len(sc.window) >= chainWindow {
			break
		}
	}
	return sc, nil
}

// notifierCheck reads the newest of notifier_connect, notifier_disconnect
// and daemon_start. A connection does not outlive the daemon, so a connect
// before the newest daemon_start no longer counts.
func notifierCheck(rec *store.Record) check {
	ch := check{name: "notifier"}
	if rec == nil {
		ch.text = "no notifier has connected"
		return ch
	}
	at := fmt.Sprintf("%s (seq %s)", localTime(rec.Body.TS), thousands(rec.Body.Seq))
	switch rec.Body.Kind {
	case entry.KindNotifierConnect:
		ch.ok, ch.text = true, "attached since "+at
	case entry.KindNotifierDisconnect:
		ch.text = "the notifier disconnected at " + at
	default:
		ch.text = "no notifier has connected since the daemon started at " + at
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

func chainCheck(window []chainItem) check {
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
	return ch
}

func localTime(ts string) string {
	t, err := time.Parse(time.RFC3339Nano, ts)
	if err != nil {
		return clean(ts)
	}
	return t.Local().Format(time.DateTime)
}
