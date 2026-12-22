package daemon

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/client"
	"github.com/segfaultpw/orangebox/internal/config"
	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
	"github.com/segfaultpw/orangebox/internal/timingtest"
	"github.com/segfaultpw/orangebox/internal/verify"
)

const gib = uint64(1) << 30

// fakeSpace is a filesystem whose free space the test sets.
type fakeSpace struct {
	mu          sync.Mutex
	free, total uint64
	err         error
	calls       int
	// block, when set, holds every call until it is closed.
	block chan struct{}
}

func (f *fakeSpace) read(string) (free, total uint64, err error) {
	f.mu.Lock()
	block := f.block
	f.mu.Unlock()
	if block != nil {
		<-block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	return f.free, f.total, f.err
}

func (f *fakeSpace) set(free uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.free = free
}

// withSpace gives the daemon of e a filesystem of 100 GiB with free bytes
// free, read every 10 ms. The default floor is then 5 GiB, the larger of
// 512 MiB and 5 percent.
func withSpace(e *env, free uint64) *fakeSpace {
	f := &fakeSpace{free: free, total: 100 * gib}
	e.setup = func(d *Daemon) {
		d.space = f.read
		d.spaceEvery = 10 * time.Millisecond
	}
	return f
}

func TestSpaceFloor(t *testing.T) {
	for _, tc := range []struct {
		bytes   int64
		percent int
		total   uint64
		want    uint64
	}{
		{512 << 20, 5, 4 << 40, 5 << 30},
		{20 << 30, 5, 4 << 40, 20 << 30},
		{512 << 20, 5, 100 * gib, 5 * gib},
		{512 << 20, 5, 4 * gib, 512 << 20},
		{0, 0, 100 * gib, 0},
		{0, 100, 3 * gib, 3 * gib},
		{1 << 20, 0, 0, 1 << 20},
		// A total that would overflow when multiplied.
		{0, 50, 1 << 63, 5 * gib},
		{0, 7, 1099, 76},
	} {
		got := spaceFloor(config.Storage{FloorBytes: tc.bytes, FloorPercent: tc.percent}, tc.total)
		if got != tc.want {
			t.Errorf("floor of %d bytes or %d%% of %d = %d, want %d", tc.bytes, tc.percent, tc.total, got, tc.want)
		}
	}
}

func TestStatfsSpace(t *testing.T) {
	free, total, err := statfsSpace(t.TempDir())
	if err != nil || total == 0 || free > total {
		t.Fatalf("statfs of a temporary directory: free %d total %d: %v", free, total, err)
	}
	if _, _, err := statfsSpace(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Fatal("statfs of a missing directory gave no error")
	}
}

// degradedOf decodes the raw of an event stored in degraded mode.
func degradedOf(t *testing.T, rec store.Record) degradedRaw {
	t.Helper()
	var d degradedRaw
	dec := json.NewDecoder(bytes.NewReader(rec.Body.Raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&d); err != nil {
		t.Fatalf("raw of entry %d is not the degraded marker: %s (%v)", rec.Body.Seq, rec.Body.Raw, err)
	}
	return d
}

func sumOf(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestStorageLowEntersDegradedMode(t *testing.T) {
	e := newEnv(t)
	space := withSpace(e, 50*gib)
	o := &observer{}
	r := e.start(o)
	raw := fixture(t, "pretooluse_bash")
	r.send("claude-code", raw)
	whole := lastOfKind(t, r.records(), entry.KindEvent)
	if compact(t, whole.Body.Raw) != compact(t, raw) {
		t.Fatalf("raw above the floor = %s", whole.Body.Raw)
	}

	space.set(gib)
	r.waitFor("the storage-low finding", func() bool { return len(findingsOf(t, r.records(), ruleStorageLow)) == 1 })
	low := findingsOf(t, r.records(), ruleStorageLow)[0]
	if low.Severity != detect.Critical || low.Evidence != fmt.Sprintf("free=%d floor=%d total=%d", gib, 5*gib, 100*gib) ||
		!strings.Contains(low.Message, "1.0 GiB") || !strings.Contains(low.Message, "5.0 GiB") {
		t.Fatalf("finding %+v", low)
	}

	r.send("claude-code", raw)
	// A message that is no envelope is marked as such.
	junk := []byte("not an envelope at all")
	if reply := r.sendRaw(junk); !bytes.Equal(reply, []byte{client.Ack}) {
		t.Fatalf("reply %q", reply)
	}
	r.waitFor("the observer to see the three events", func() bool {
		o.mu.Lock()
		defer o.mu.Unlock()
		return len(o.seen) == 3
	})
	var evs []store.Record
	for _, rec := range r.records() {
		if rec.Body.Kind == entry.KindEvent {
			evs = append(evs, rec)
		}
	}
	if len(evs) != 3 {
		t.Fatalf("%d events", len(evs))
	}
	// The raw is replaced by its size and hash, to the letter.
	// The size and the hash are of the envelope's event value as it came.
	sent := bytes.TrimSpace(raw)
	want := fmt.Sprintf(`{"degraded":true,"size":%d,"sha256":%q}`, len(sent), sumOf(sent))
	if string(evs[1].Body.Raw) != want {
		t.Fatalf("degraded raw = %s, want %s", evs[1].Body.Raw, want)
	}
	// The norm is kept as it is above the floor.
	if !bytes.Equal(evs[1].Body.Norm, whole.Body.Norm) || norm(t, evs[1]).Command == "" {
		t.Fatalf("degraded norm = %s, want %s", evs[1].Body.Norm, whole.Body.Norm)
	}
	if evs[1].Body.Peer == nil || evs[1].Body.Harness != "claude-code" {
		t.Fatalf("degraded entry %+v", evs[1].Body)
	}
	if d := degradedOf(t, evs[2]); !d.Degraded || !d.Unparsed || d.Truncated || d.Size != len(junk) || d.SHA256 != sumOf(junk) {
		t.Fatalf("degraded marker of a message that is no envelope: %+v", d)
	}
	// Detection still sees the whole event.
	o.mu.Lock()
	cmds := slices.Clone(o.cmds)
	o.mu.Unlock()
	if cmds[1] != cmds[0] || cmds[0] == "" {
		t.Fatalf("the observer saw the commands %q; the degraded event lost its command", cmds)
	}

	// It is told once, however long it lasts.
	time.Sleep(100 * time.Millisecond)
	r.stop()
	if n := len(findingsOf(t, r.records(), ruleStorageLow)); n != 1 {
		t.Fatalf("%d storage-low findings, want one", n)
	}
	rep, err := verify.Run(verify.Options{Dir: e.cfg.StateDir, Roots: seal.Roots(e.root)})
	if err != nil || !rep.OK() {
		t.Fatalf("verify: %+v %v", rep, err)
	}

	// A restart below the floor starts degraded, and says so again.
	r = e.start()
	r.send("claude-code", raw)
	recs := r.records()
	if d := degradedOf(t, lastOfKind(t, recs, entry.KindEvent)); !d.Degraded || d.Size != len(sent) {
		t.Fatalf("first event after a restart below the floor: %+v", d)
	}
	if n := len(findingsOf(t, recs, ruleStorageLow)); n != 2 {
		t.Fatalf("%d storage-low findings after the restart, want two", n)
	}
}

func TestStorageRecovery(t *testing.T) {
	e := newEnv(t)
	space := withSpace(e, gib)
	r := e.start()
	raw := fixture(t, "stop")
	r.waitFor("the storage-low finding", func() bool { return len(findingsOf(t, r.records(), ruleStorageLow)) == 1 })
	r.send("claude-code", raw)
	if d := degradedOf(t, lastOfKind(t, r.records(), entry.KindEvent)); !d.Degraded {
		t.Fatalf("marker %+v", d)
	}

	// Just above the floor is not enough: the mode would flap.
	space.set(5*gib + 1)
	time.Sleep(100 * time.Millisecond)
	if n := len(findingsOf(t, r.records(), ruleStorageRecovered)); n != 0 {
		t.Fatalf("recovered at one byte above the floor")
	}
	space.set(50 * gib)
	r.waitFor("the storage-recovered finding", func() bool { return len(findingsOf(t, r.records(), ruleStorageRecovered)) == 1 })
	rec := findingsOf(t, r.records(), ruleStorageRecovered)[0]
	if rec.Severity != detect.Info || rec.Evidence != fmt.Sprintf("free=%d floor=%d total=%d", 50*gib, 5*gib, 100*gib) {
		t.Fatalf("finding %+v", rec)
	}
	r.send("claude-code", raw)
	if got := lastOfKind(t, r.records(), entry.KindEvent); compact(t, got.Body.Raw) != compact(t, raw) {
		t.Fatalf("raw after the recovery = %s", got.Body.Raw)
	}

	// And down again: a second storage-low.
	space.set(2 * gib)
	r.waitFor("the second storage-low finding", func() bool { return len(findingsOf(t, r.records(), ruleStorageLow)) == 2 })
	r.stop()
	var order []string
	for _, f := range findings(t, r.records()) {
		order = append(order, f.Rule)
	}
	if !slices.Equal(order, []string{ruleStorageLow, ruleStorageRecovered, ruleStorageLow}) {
		t.Fatalf("findings in order: %v", order)
	}
}

// TestLargeAppendChecksSpaceFirst: an event of more than 64 KiB is checked
// against the free space before it is written, without waiting for the
// next reading.
func TestLargeAppendChecksSpaceFirst(t *testing.T) {
	e := newEnv(t)
	// 100 KiB above the floor: fine for small events and for the readings.
	space := withSpace(e, 5*gib+100<<10)
	e.setup = func(d *Daemon) {
		d.space = space.read
		d.spaceEvery = time.Hour
		// A loaded machine may take longer than the 25 ms a hook is made
		// to wait; the wait itself is TestSpaceReadingNeverHoldsTheAck's.
		d.spaceWait = waitLimit
	}
	r := e.start()
	small := fixture(t, "stop")
	r.send("claude-code", small)
	if got := lastOfKind(t, r.records(), entry.KindEvent); compact(t, got.Body.Raw) != compact(t, small) {
		t.Fatalf("small event: raw = %s", got.Body.Raw)
	}
	big := bashHook(t, "echo "+strings.Repeat("a", 200<<10))
	r.send("claude-code", big)
	recs := r.records()
	if d := degradedOf(t, lastOfKind(t, recs, entry.KindEvent)); !d.Degraded || d.Size != len(big) || d.SHA256 != sumOf(big) {
		t.Fatalf("large event that does not fit above the floor: %+v", d)
	}
	low := findingsOf(t, recs, ruleStorageLow)
	if len(low) != 1 || !strings.Contains(low[0].Message, "an entry of") {
		t.Fatalf("storage-low findings %+v", low)
	}
	// The finding comes before the event it was raised for.
	kindsNow := kinds(recs)
	if i := slices.Index(kindsNow, entry.KindFinding); i < 0 || kindsNow[len(kindsNow)-1] != entry.KindEvent || i != len(kindsNow)-2 {
		t.Fatalf("kinds %v, want the finding right before the degraded event", kindsNow)
	}
}

// ackedWithoutTheFilesystem fails when acks waited for a reading of the
// free space that never comes. An ack that waits for one is slow every
// time, so the typical ack is held to the bound of a machine at rest. One
// ack alone can be slow for the machine's reasons, a runner that shares
// its processors for one, so the slowest is held only to a time no
// scheduler takes and a wait for the reading would.
func ackedWithoutTheFilesystem(t *testing.T, acks []time.Duration) {
	t.Helper()
	slices.Sort(acks)
	typical, slowest := acks[len(acks)/2], acks[len(acks)-1]
	if bound := timingtest.Scale(t, 300*time.Millisecond); typical > bound {
		t.Fatalf("the typical ack took %v while the filesystem did not answer, bound %v", typical, bound)
	}
	if slowest > 10*time.Second {
		t.Fatalf("the slowest ack took %v while the filesystem did not answer", slowest)
	}
}

// TestSpaceReadingNeverHoldsTheAck: a filesystem that does not answer keeps
// no hook waiting, at start or before a large event.
func TestSpaceReadingNeverHoldsTheAck(t *testing.T) {
	e := newEnv(t)
	space := withSpace(e, 50*gib)
	space.block = make(chan struct{})
	t.Cleanup(func() { close(space.block) })
	e.setup = func(d *Daemon) {
		d.space = space.read
		d.spaceEvery = 10 * time.Millisecond
		d.spaceStartWait = 50 * time.Millisecond
	}
	r := e.start()
	big := bashHook(t, "echo "+strings.Repeat("a", 200<<10))
	var acks []time.Duration
	for range 20 {
		start := time.Now()
		r.send("claude-code", big)
		acks = append(acks, time.Since(start))
	}
	ackedWithoutTheFilesystem(t, acks)
	if !strings.Contains(r.logs.String(), "free space") {
		t.Fatalf("log = %q", r.logs.String())
	}
	if n := countKind(r.records(), entry.KindEvent); n != 20 {
		t.Fatalf("%d events stored of 20", n)
	}
}

func TestSpaceReadErrorKeepsTheMode(t *testing.T) {
	e := newEnv(t)
	space := withSpace(e, 50*gib)
	space.err = errors.New("injected: statfs failed")
	r := e.start()
	r.waitFor("the error to be logged", func() bool {
		return strings.Contains(r.logs.String(), "read free space of "+e.cfg.StateDir+": injected: statfs failed")
	})
	r.send("claude-code", fixture(t, "stop"))
	time.Sleep(100 * time.Millisecond)
	r.stop()
	if n := strings.Count(r.logs.String(), "injected: statfs failed"); n != 1 {
		t.Fatalf("%d lines for the same error within 10s, want one", n)
	}
	if got := findings(t, r.records()); len(got) != 0 {
		t.Fatalf("findings %+v", got)
	}
}

func TestRefusedCountRecordedAfterWriteFailure(t *testing.T) {
	e := newEnv(t)
	e.cfg.HeartbeatSeconds = 3600
	f := withFaultyStore(e)
	r := e.start()
	before := len(e.records())
	attempts, _ := f.counts()
	t0 := time.Now().UTC()
	f.set("refuse")
	for range 3 {
		if reply := r.sendRaw(client.Envelope("claude-code", fixture(t, "stop"))); !bytes.Equal(reply, []byte{client.Ack}) {
			t.Fatalf("reply %q: a refused append must still be acked", reply)
		}
	}
	// A daemon entry that is not an event is refused as well.
	r.d.side <- sideDraft{Draft: store.Draft{Kind: entry.KindResume}}
	r.waitFor("the fourth attempt", func() bool {
		a, _ := f.counts()
		return a >= attempts+4
	})
	t1 := time.Now().UTC()
	if n := len(e.records()); n != before {
		t.Fatalf("%d entries written while the store refused", n-before)
	}
	logs := r.logs.String()
	if n := strings.Count(logs, "not stored"); n != 1 || !strings.Contains(logs, "event entry not stored: injected: disk full") {
		t.Fatalf("want exactly one refusal line within 10s, log: %q", logs)
	}

	f.set("")
	r.send("claude-code", fixture(t, "sessionend"))
	got := e.records()[before:]
	if !reflect.DeepEqual(kinds(got), []entry.Kind{entry.KindEvent, entry.KindRefused}) {
		t.Fatalf("after the store recovered: kinds %v, want the event and the refused entry", kinds(got))
	}
	var data refusedData
	dec := json.NewDecoder(bytes.NewReader(got[1].Body.Data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&data); err != nil {
		t.Fatalf("refused data %s: %v", got[1].Body.Data, err)
	}
	if data.Count != 4 || data.Events != 3 {
		t.Fatalf("refused data %+v, want 4 entries of which 3 events", data)
	}
	from, err1 := time.Parse(time.RFC3339Nano, data.From)
	to, err2 := time.Parse(time.RFC3339Nano, data.To)
	if err1 != nil || err2 != nil || from.Before(t0) || to.After(t1) || to.Before(from) {
		t.Fatalf("refused from %q to %q, want within %v and %v", data.From, data.To, t0, t1)
	}

	// The count starts again: nothing more is recorded for it.
	r.send("claude-code", fixture(t, "stop"))
	r.stop()
	if n := countKind(e.records(), entry.KindRefused); n != 1 {
		t.Fatalf("%d refused entries, want one", n)
	}
	rep, err := verify.Run(verify.Options{Dir: e.cfg.StateDir, Roots: seal.Roots(e.root)})
	if err != nil || !rep.OK() {
		t.Fatalf("verify: %+v %v", rep, err)
	}
}

// TestRefusedEntryThatFailsIsTriedAgain: when the refused entry itself is
// not written, the count is kept and nothing spins.
func TestRefusedEntryThatFailsIsTriedAgain(t *testing.T) {
	e := newEnv(t)
	e.cfg.HeartbeatSeconds = 3600
	f := withFaultyStore(e)
	r := e.start()
	f.set("refuse")
	r.sendRaw(client.Envelope("claude-code", fixture(t, "stop")))
	f.set("refuse-refused")
	a0, _ := f.counts()
	r.send("claude-code", fixture(t, "stop"))
	time.Sleep(200 * time.Millisecond)
	if a1, _ := f.counts(); a1-a0 != 2 {
		t.Fatalf("%d append attempts for one event and its refused entry, want 2", a1-a0)
	}
	f.set("")
	r.send("claude-code", fixture(t, "stop"))
	r.stop()
	recs := e.records()
	var data refusedData
	if err := json.Unmarshal(lastOfKind(t, recs, entry.KindRefused).Body.Data, &data); err != nil {
		t.Fatal(err)
	}
	if n := countKind(recs, entry.KindRefused); n != 1 || data.Count != 1 || data.Events != 1 {
		t.Fatalf("%d refused entries, the last %+v; want one that counts the one event", n, data)
	}
}

// oldLog writes a log of the given days before the daemon of e starts,
// one segment a day, the first day daysAgo days before now.
func oldLog(t *testing.T, e *env, daysAgo, days int) {
	t.Helper()
	// Half a day off the full days, so that no segment is at the cutoff.
	now := time.Now().Add(-time.Duration(daysAgo)*24*time.Hour + 12*time.Hour)
	st, _, err := store.Open(store.Options{Dir: e.cfg.StateDir, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	for range days {
		for range 3 {
			if _, err := st.Append(store.Draft{Kind: entry.KindHeartbeat}); err != nil {
				t.Fatal(err)
			}
		}
		now = now.Add(24 * time.Hour)
	}
	if _, err := st.Append(store.Draft{Kind: entry.KindDaemonStop}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
}

func segmentCount(t *testing.T, dir string) int {
	t.Helper()
	segs, err := store.ListSegments(dir)
	if err != nil {
		t.Fatal(err)
	}
	return len(segs)
}

func TestRetentionPrunesAtStart(t *testing.T) {
	e := newEnv(t)
	oldLog(t, e, 10, 5)
	// Days 10 to 6 ago, and the segment of day 5 ago with the stop entry.
	if n := segmentCount(t, e.cfg.StateDir); n != 6 {
		t.Fatalf("%d segments before the start", n)
	}
	e.cfg.RetentionDays = 7
	r := e.start()
	r.waitFor("the prune entry", func() bool { return countKind(r.records(), entry.KindPrune) == 1 })
	r.waitFor("the segments to be removed", func() bool { return segmentCount(t, e.cfg.StateDir) == 4 })
	var data store.PruneData
	if err := json.Unmarshal(lastOfKind(t, r.records(), entry.KindPrune).Body.Data, &data); err != nil {
		t.Fatal(err)
	}
	// The segments of 10, 9 and 8 days ago are older than 7 days.
	if len(data.Segments) != 3 || data.Segments[0].FirstSeq != 1 {
		t.Fatalf("prune data %+v", data)
	}
	r.send("claude-code", fixture(t, "stop"))
	r.stop()
	if !strings.Contains(r.logs.String(), "pruned 3 segments older than ") {
		t.Fatalf("log = %q", r.logs.String())
	}
	rep, err := verify.Run(verify.Options{Dir: e.cfg.StateDir, Roots: seal.Roots(e.root)})
	if err != nil || !rep.OK() || rep.FirstSeq != data.Segments[2].LastSeq+1 {
		t.Fatalf("verify: %+v %v", rep, err)
	}

	// Without retention nothing is pruned.
	e2 := newEnv(t)
	oldLog(t, e2, 10, 5)
	r2 := e2.start()
	r2.send("claude-code", fixture(t, "stop"))
	r2.stop()
	if n := segmentCount(t, e2.cfg.StateDir); n != 7 || countKind(e2.records(), entry.KindPrune) != 0 {
		t.Fatalf("%d segments and a prune entry with retention off", n)
	}
}

// TestRetentionTurnedOnByReload: a reload that sets retention_days prunes
// without waiting for the six hours.
func TestRetentionTurnedOnByReload(t *testing.T) {
	e := newEnv(t)
	oldLog(t, e, 10, 5)
	r := e.start()
	e.writeConfig("retention_days = 7\n")
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	r.waitFor("the prune entry", func() bool { return countKind(r.records(), entry.KindPrune) == 1 })
	r.waitFor("the segments to be removed", func() bool { return segmentCount(t, e.cfg.StateDir) == 4 })
}

// TestPruneFailureIsLoggedAndNothingRemoved: when the prune entry cannot be
// written, no segment is removed.
func TestPruneFailureIsLoggedAndNothingRemoved(t *testing.T) {
	e := newEnv(t)
	oldLog(t, e, 10, 5)
	e.cfg.RetentionDays = 7
	f := withFaultyStore(e)
	f.set("refuse-prune")
	r := e.start()
	r.waitFor("the failure to be logged", func() bool {
		return strings.Contains(r.logs.String(), "prune: nothing was removed: injected: prune refused")
	})
	if n := segmentCount(t, e.cfg.StateDir); n != 7 {
		t.Fatalf("%d segments after a prune that could not be recorded, want all 7", n)
	}
}

func dirBytes(t *testing.T, dir string) uint64 {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var n uint64
	for _, e := range ents {
		if fi, err := e.Info(); err == nil {
			n += uint64(fi.Size()) //nolint:gosec // a size is not negative
		}
	}
	return n
}

// TestEventsBelowTheLargeSizeDoNotOverrunTheFloor: the log itself uses up
// the free space, with events that are each below the size at which the
// space is read before a write, and no reading comes on its own. The daemon
// counts what it wrote since the last reading, reads again when that
// reaches the floor, and is in degraded mode within one event and what was
// in flight.
func TestEventsBelowTheLargeSizeDoNotOverrunTheFloor(t *testing.T) {
	e := newEnv(t)
	const total, room = 100 * gib, 20 << 20
	floor := spaceFloor(e.cfg.Storage, total)
	var reads atomic.Int64
	e.setup = func(d *Daemon) {
		// The free space is 20 MiB above the floor, less what is in the
		// state directory.
		d.space = func(string) (uint64, uint64, error) {
			reads.Add(1)
			used := dirBytes(t, e.cfg.StateDir)
			if used > floor+room {
				return 0, total, nil
			}
			return floor + room - used, total, nil
		}
		d.spaceEvery = time.Hour
		d.spaceWait = waitLimit
	}
	r := e.start()
	raw := bashHook(t, "echo "+strings.Repeat("a", 31<<10))
	if len(raw) >= largeAppend/2+4096 {
		t.Fatalf("event of %d bytes; the test needs one whose entry stays below %d", len(raw), largeAppend)
	}
	var stop atomic.Bool
	var senders sync.WaitGroup
	const parallel = 16
	for range parallel {
		senders.Go(func() {
			for !stop.Load() {
				if err := client.Send(r.cfg.IngestSocket(), "claude-code", raw, 5*time.Second); err != nil {
					t.Errorf("send: %v", err)
					return
				}
			}
		})
	}
	r.waitFor("the storage-low finding", func() bool { return len(findingsOf(t, r.records(), ruleStorageLow)) > 0 })
	stop.Store(true)
	senders.Wait()
	r.stop()

	// What was written before the daemon said so, by the size of the
	// entries up to the finding.
	var before, whole, degraded uint64
	seen := false
	for _, rec := range r.records() {
		size := uint64(len(rec.Line.Encode()) + 1) //nolint:gosec // a length is not negative
		if rec.Body.Kind == entry.KindFinding && findingOf(t, rec).Rule == ruleStorageLow {
			seen = true
		}
		if !seen {
			before += size
		}
		if rec.Body.Kind == entry.KindEvent {
			if strings.Contains(string(rec.Body.Raw), `"degraded":true`) {
				degraded++
				if !seen {
					t.Fatalf("entry %d is degraded before the finding", rec.Body.Seq)
				}
			} else {
				whole++
				if seen {
					t.Fatalf("entry %d has its raw after the finding", rec.Body.Seq)
				}
			}
		}
	}
	eventSize := uint64(2*len(raw) + 1024) //nolint:gosec // a length is not negative
	t.Logf("%d MiB of room above the floor; %d KiB written when storage-low was recorded (%d whole events, then %d degraded), with %d readings of the free space",
		room>>20, before>>10, whole, degraded, reads.Load())
	if before > room+eventSize {
		t.Fatalf("%d bytes were written before the daemon went degraded, more than the %d of room and one event of %d", before, room, eventSize)
	}
	if before < room-(parallel+1)*eventSize {
		t.Fatalf("the daemon went degraded after %d bytes, long before the %d of room were used", before, room)
	}
	// Reading the space only as the estimate reaches the floor takes a
	// handful of readings, not one for each event.
	if n := reads.Load(); n > 40 {
		t.Fatalf("%d readings of the free space for %d events", n, whole)
	}
}

// TestFloorIsKeptOnTheEstimateWhenTheFilesystemDoesNotAnswer: the space was
// read once and cannot be read again. When what was written since reaches
// the floor, the daemon goes degraded on that estimate, and says so.
func TestFloorIsKeptOnTheEstimateWhenTheFilesystemDoesNotAnswer(t *testing.T) {
	e := newEnv(t)
	space := withSpace(e, 5*gib+1<<20)
	e.setup = func(d *Daemon) {
		d.space = space.read
		d.spaceEvery = time.Hour
	}
	r := e.start()
	space.mu.Lock()
	space.block = make(chan struct{})
	space.mu.Unlock()
	t.Cleanup(func() { close(space.block) })
	raw := bashHook(t, "echo "+strings.Repeat("a", 20<<10))
	var acks []time.Duration
	for range 60 {
		start := time.Now()
		r.send("claude-code", raw)
		acks = append(acks, time.Since(start))
	}
	ackedWithoutTheFilesystem(t, acks)
	recs := r.records()
	low := findingsOf(t, recs, ruleStorageLow)
	if len(low) != 1 || !strings.Contains(low[0].Message, "is estimated at ") || !strings.HasSuffix(low[0].Evidence, " estimated") {
		t.Fatalf("storage-low findings %+v", low)
	}
	whole := 0
	for _, rec := range recs {
		if rec.Body.Kind == entry.KindEvent && !strings.Contains(string(rec.Body.Raw), `"degraded":true`) {
			whole++
		}
	}
	// A megabyte of room and events of some 41 KiB each: about 25 fit.
	if whole < 15 || whole > 27 {
		t.Fatalf("%d events were stored whole in 1 MiB of room", whole)
	}
}

// TestRetentionStalledIsAFinding: a segment whose age cannot be told stops
// retention there, and a finding says so, once a day.
func TestRetentionStalledIsAFinding(t *testing.T) {
	e := newEnv(t)
	oldLog(t, e, 10, 5)
	segs, err := store.ListSegments(e.cfg.StateDir)
	if err != nil || len(segs) != 6 {
		t.Fatalf("segments %v %v", segs, err)
	}
	if err := os.WriteFile(filepath.Join(e.cfg.StateDir, segs[1].Name), []byte("not an entry\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.cfg.RetentionDays = 7
	r := e.start()
	r.waitFor("the finding", func() bool { return len(findingsOf(t, r.records(), ruleRetentionStalled)) == 1 })
	f := findingsOf(t, r.records(), ruleRetentionStalled)[0]
	if f.Severity != detect.Medium || f.Evidence != segs[1].Name || !strings.Contains(f.Message, "segment "+segs[1].Name+" holds no entry with a seq and a time, so its age is not known") {
		t.Fatalf("finding %+v", f)
	}
	// Another look within the day adds a log line and no finding.
	e.writeConfig("retention_days = 6\n")
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	r.waitFor("the second look", func() bool { return strings.Count(r.logs.String(), "its age is not known") >= 2 })
	r.stop()
	if n := len(findingsOf(t, r.records(), ruleRetentionStalled)); n != 1 {
		t.Fatalf("%d retention-stalled findings within a day, want 1", n)
	}
	// The undatable segment has no header to start the log with, so the
	// one before it stays as well.
	if n := segmentCount(t, e.cfg.StateDir); n != 7 || countKind(r.records(), entry.KindPrune) != 0 {
		t.Fatalf("%d segments left", n)
	}
}
