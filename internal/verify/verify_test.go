package verify

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/keytest"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
)

type clock struct{ t time.Time }

func (c *clock) Now() time.Time          { return c.t }
func (c *clock) Advance(d time.Duration) { c.t = c.t.Add(d) }

func testRoot(b byte) seal.Key {
	var k seal.Key
	for i := range k {
		k[i] = b
	}
	return k
}

type testLog struct {
	t    *testing.T
	dir  string
	root seal.Key
	clk  *clock
	s    *store.Store
	n    int
}

func newLog(t *testing.T, segmentMaxBytes int64) *testLog {
	t.Helper()
	l := &testLog{
		t:    t,
		dir:  t.TempDir(),
		root: testRoot(0x11),
		clk:  &clock{t: time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)},
	}
	if err := store.Seed(l.dir, l.root); err != nil {
		t.Fatal(err)
	}
	l.open(segmentMaxBytes)
	return l
}

// prunedAt is a log pruned up to first: its first entry is a segment
// header at first, in the chain of root, and four more entries follow, the
// last of them the prune entry.
func prunedAt(t *testing.T, root seal.Key, first uint64) *forged {
	t.Helper()
	f := forgeLog(t, first, seal.At(root, first))
	f.add(entry.KindSegmentHeader, headerData(t, ref(root, 0, 1)))
	for range 3 {
		f.add(entry.KindHeartbeat, "")
	}
	f.pruned()
	return f
}

func (l *testLog) open(segmentMaxBytes int64) []store.RecoveryNote {
	l.t.Helper()
	s, notes, err := store.Open(store.Options{Dir: l.dir, Now: l.clk.Now, SegmentMaxBytes: segmentMaxBytes})
	if err != nil {
		l.t.Fatal(err)
	}
	l.s = s
	return notes
}

func (l *testLog) add(kind entry.Kind) entry.Body {
	l.t.Helper()
	d := store.Draft{Kind: kind}
	if kind == entry.KindEvent {
		l.n++
		d.Harness = "claude-code"
		d.Norm = json.RawMessage(`{"event":"tool_pre","n":` + strconv.Itoa(l.n) + `}`)
	}
	b, err := l.s.Append(d)
	if err != nil {
		l.t.Fatal(err)
	}
	l.clk.Advance(time.Second)
	return b
}

func (l *testLog) events(n int) []entry.Body {
	l.t.Helper()
	var out []entry.Body
	for range n {
		out = append(out, l.add(entry.KindEvent))
	}
	return out
}

func (l *testLog) rekey(next seal.Key) {
	l.t.Helper()
	if err := l.s.Rekey(store.OfferNext(l.s, next)); err != nil {
		l.t.Fatal(err)
	}
	l.clk.Advance(time.Second)
}

func (l *testLog) close() {
	l.t.Helper()
	if err := l.s.Close(); err != nil {
		l.t.Fatal(err)
	}
}

func (l *testLog) verify(roots ...seal.Key) Report {
	l.t.Helper()
	r, err := Run(Options{Dir: l.dir, Roots: keytest.Held(l.dir, roots...), Now: l.clk.Now})
	if err != nil {
		l.t.Fatal(err)
	}
	return r
}

func records(t *testing.T, dir string) []store.Record {
	t.Helper()
	var out []store.Record
	for rec, err := range store.Read(dir) {
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, rec)
	}
	return out
}

func ts(t *testing.T, b entry.Body) time.Time {
	t.Helper()
	v, err := time.Parse(time.RFC3339Nano, b.TS)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func assertChainOK(t *testing.T, r Report) {
	t.Helper()
	if !r.ChainOK || r.ChainBreakSeq != 0 || r.ChainBreak != "" || r.BreakCount != 0 || len(r.Breaks) != 0 {
		t.Fatalf("chain not OK: break at %d (%s), %d breaks", r.ChainBreakSeq, r.ChainBreak, r.BreakCount)
	}
}

func assertMACsOK(t *testing.T, r Report) {
	t.Helper()
	if !r.MACChecked || !r.MACOK || r.MACBadSeq != 0 || r.BadMACCount != 0 || len(r.BadMACs) != 0 || r.MACUncheckedFrom != 0 {
		t.Fatalf("MACs not all checked and OK: checked %v ok %v bad %v unchecked from %d",
			r.MACChecked, r.MACOK, r.BadMACs, r.MACUncheckedFrom)
	}
}

func TestCleanLogVerifies(t *testing.T) {
	l := newLog(t, 700)
	bodies := l.events(25)
	l.close()
	recs := records(t, l.dir)
	if segs, _ := filepath.Glob(filepath.Join(l.dir, "*.jsonl")); len(segs) < 3 {
		t.Fatalf("test needs several segments, got %v", segs)
	}

	r := l.verify(l.root)
	if !r.OK() {
		t.Fatalf("clean log does not verify: %+v", r)
	}
	assertChainOK(t, r)
	assertMACsOK(t, r)
	last := recs[len(recs)-1].Body
	if r.Entries != uint64(len(recs)) || r.FirstSeq != 1 || r.LastSeq != last.Seq {
		t.Fatalf("entries %d first %d last %d, want %d 1 %d", r.Entries, r.FirstSeq, r.LastSeq, len(recs), last.Seq)
	}
	if !r.FirstTS.Equal(ts(t, bodies[0])) || !r.LastTS.Equal(ts(t, bodies[len(bodies)-1])) {
		t.Fatalf("times %v..%v, want %v..%v", r.FirstTS, r.LastTS, bodies[0].TS, bodies[len(bodies)-1].TS)
	}
	if want := l.clk.Now().Sub(r.LastTS); r.LastAge != want {
		t.Fatalf("LastAge = %v, want %v", r.LastAge, want)
	}
	if len(r.Gaps) != 0 || len(r.Rekeys) != 0 {
		t.Fatalf("gaps %v rekeys %v, want none", r.Gaps, r.Rekeys)
	}
}

func TestWithoutRootsSkipsMACs(t *testing.T) {
	l := newLog(t, 0)
	l.events(4)
	l.close()
	r := l.verify()
	if r.MACChecked {
		t.Fatal("MACChecked is true without roots")
	}
	if !r.OK() {
		t.Fatalf("OK() = false without roots on a clean log: %+v", r)
	}
	if r.Entries != 5 || len(r.BadMACs) != 0 || r.MACBadSeq != 0 {
		t.Fatalf("report = %+v", r)
	}
}

func TestGapAfterSuspendIsClean(t *testing.T) {
	l := newLog(t, 0)
	l.events(2)
	suspend := l.add(entry.KindSuspend)
	l.clk.Advance(10 * time.Minute)
	resume := l.add(entry.KindResume)
	l.events(1)
	stop := l.add(entry.KindDaemonStop)
	l.clk.Advance(time.Hour)
	start := l.add(entry.KindDaemonStart)
	l.close()

	r := l.verify(l.root)
	if !r.OK() {
		t.Fatalf("log does not verify: %+v", r)
	}
	want := []Gap{
		{AfterSeq: suspend.Seq, From: ts(t, suspend), To: ts(t, resume), Clean: true},
		{AfterSeq: stop.Seq, From: ts(t, stop), To: ts(t, start), Clean: true},
	}
	if !gapsEqual(r.Gaps, want) {
		t.Fatalf("gaps = %+v, want %+v", r.Gaps, want)
	}
}

func TestGapWithoutMarkerIsUnclean(t *testing.T) {
	l := newLog(t, 0)
	l.events(2)
	a := l.add(entry.KindHeartbeat)
	l.clk.Advance(3*DefaultHeartbeat - time.Second)
	b := l.add(entry.KindEvent)
	l.clk.Advance(3*DefaultHeartbeat - time.Second + time.Nanosecond)
	c := l.add(entry.KindEvent)
	l.close()
	if ts(t, b).Sub(ts(t, a)) != 3*DefaultHeartbeat {
		t.Fatal("test setup: first pause must be exactly three heartbeats")
	}

	r := l.verify(l.root)
	if !r.OK() {
		t.Fatalf("a gap must not fail verification: %+v", r)
	}
	want := []Gap{{AfterSeq: b.Seq, From: ts(t, b), To: ts(t, c), Clean: false}}
	if !gapsEqual(r.Gaps, want) {
		t.Fatalf("gaps = %+v, want %+v", r.Gaps, want)
	}

	short, err := Run(Options{Dir: l.dir, Heartbeat: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if len(short.Gaps) != 2 || short.Gaps[0].AfterSeq != a.Seq || short.Gaps[1].AfterSeq != b.Seq {
		t.Fatalf("with a 10s heartbeat gaps = %+v, want after %d and %d", short.Gaps, a.Seq, b.Seq)
	}
}

func TestBackwardsClockIsNotAGapOrBreak(t *testing.T) {
	l := newLog(t, 0)
	l.events(3)
	l.clk.Advance(-time.Hour)
	later := l.events(3)
	l.close()
	r := l.verify(l.root)
	if !r.OK() {
		t.Fatalf("log does not verify: %+v", r)
	}
	assertChainOK(t, r)
	if len(r.Gaps) != 0 {
		t.Fatalf("gaps = %+v, want none", r.Gaps)
	}
	if len(r.ClockSteps) != 1 || r.ClockStepCount != 1 {
		t.Fatalf("clock steps = %+v (%d), want the one-hour step back", r.ClockSteps, r.ClockStepCount)
	}
	if !r.LastTS.Equal(ts(t, later[2])) || !r.LastTS.Before(r.FirstTS) {
		t.Fatalf("LastTS = %v, want the last entry's time %s, before FirstTS %v", r.LastTS, later[2].TS, r.FirstTS)
	}
}

// TestSegmentsRemovedWithoutAPruneEntryFail: every segment starts with a
// sealed header, so removing the oldest files, which takes no key, leaves a
// log that starts like a pruned one. Retention records what it removes, and
// a log that starts late with no such record does not pass.
func TestSegmentsRemovedWithoutAPruneEntryFail(t *testing.T) {
	l := newLog(t, 700)
	l.events(25)
	l.close()
	segs, err := filepath.Glob(filepath.Join(l.dir, "*.jsonl"))
	if err != nil || len(segs) < 4 {
		t.Fatalf("test needs at least four segments: %v %v", segs, err)
	}
	slices.Sort(segs)
	for _, p := range segs[:2] {
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	first := records(t, l.dir)[0].Body
	want := fmt.Sprintf("the log starts at seq %d in %s, after %s, which no prune entry in the log lists", first.Seq, filepath.Base(segs[2]), filepath.Base(segs[1]))
	for name, r := range map[string]Report{"with the key": l.verify(l.root), "without a key": l.verify()} {
		if r.OK() || r.BreakCount != 1 || r.ChainBreakSeq != first.Seq || !strings.Contains(r.ChainBreak, want) {
			t.Fatalf("%s: OK %v, breaks %q, want one that says %q", name, r.OK(), reasons(r), want)
		}
		if r.FirstSeq != first.Seq || !r.FirstTS.Equal(ts(t, first)) {
			t.Fatalf("%s: history starts at seq %d %v, want %d %s", name, r.FirstSeq, r.FirstTS, first.Seq, first.TS)
		}
	}
}

// TestPrunedPrefixVerifiesFromFirstPresentSeq: what retention removes is
// accounted for, also once the segment that held its prune entry is itself
// pruned.
func TestPrunedPrefixVerifiesFromFirstPresentSeq(t *testing.T) {
	l := newLog(t, 0)
	prune := func() {
		t.Helper()
		l.events(5)
		l.nextDay()
		l.events(5)
		if removed, err := l.s.Prune(l.clk.Now().Add(-time.Hour)); err != nil || len(removed) == 0 {
			t.Fatalf("prune removed %v: %v", removed, err)
		}
	}
	for round := range 3 {
		prune()
		first := records(t, l.dir)[0].Body
		r := l.verify(l.root)
		if !r.OK() || r.LastPrune == nil {
			t.Fatalf("round %d: pruned log does not verify: breaks %q, last prune %v", round, reasons(r), r.LastPrune)
		}
		assertChainOK(t, r)
		assertMACsOK(t, r)
		if first.Seq < 3 || r.FirstSeq != first.Seq || !r.FirstTS.Equal(ts(t, first)) {
			t.Fatalf("round %d: history starts at seq %d %v, want %d %s, past seq 2", round, r.FirstSeq, r.FirstTS, first.Seq, first.TS)
		}
	}
	l.close()
}

func TestRekeyedLogNeedsBothRoots(t *testing.T) {
	l := newLog(t, 0)
	r2, r3 := testRoot(0x22), testRoot(0x33)
	// With the first segment's header and the header each new chain starts
	// with, the rekey entries are at seq 3 and 7.
	l.events(1)
	l.rekey(r2)
	l.events(2)
	l.rekey(r3)
	l.events(2)
	l.close()

	all := l.verify(l.root, r2, r3)
	if !all.OK() {
		t.Fatalf("rekeyed log does not verify with every root: %+v", all)
	}
	assertMACsOK(t, all)
	if !slices.Equal(all.Rekeys, []uint64{3, 7}) {
		t.Fatalf("rekeys = %v, want [3 7]", all.Rekeys)
	}

	for _, tc := range []struct {
		name      string
		roots     []seal.Key
		unchecked uint64
	}{
		{"first root only", []seal.Key{l.root}, 4},
		{"first two roots", []seal.Key{l.root, r2}, 8},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := l.verify(tc.roots...)
			if !r.MACChecked || !r.MACOK || len(r.BadMACs) != 0 {
				t.Fatalf("MACs past the last root must be unchecked, not bad: %+v", r)
			}
			if r.MACUncheckedFrom != tc.unchecked {
				t.Fatalf("MACUncheckedFrom = %d, want %d", r.MACUncheckedFrom, tc.unchecked)
			}
			if r.OK() {
				t.Fatal("OK() = true although no root verifies the last chain")
			}
		})
	}

	t.Run("wrong middle root", func(t *testing.T) {
		r := l.verify(l.root, testRoot(0x99), r3)
		if r.OK() || !r.MACOK || r.BadMACCount != 0 || r.MACUncheckedFrom != 4 || !slices.Equal(r.UnusedRoots, []int{1}) {
			t.Fatalf("OK %v MACOK %v bad MACs %v unchecked from %d unused roots %v, want a failure with the middle chain unchecked from 4, nothing bad and the second root unused",
				r.OK(), r.MACOK, r.BadMACs, r.MACUncheckedFrom, r.UnusedRoots)
		}
		want := []KeyChain{{Start: 1, End: 3, State: ChainVerified}, {Start: 4, End: 7, State: ChainUnchecked}, {Start: 8, End: 10, State: ChainVerified}}
		if !slices.Equal(r.KeyChains, want) {
			t.Fatalf("key chains = %+v, want %+v: the third root still checks 8 to 10", r.KeyChains, want)
		}
		assertChainOK(t, r)
	})
}

func TestWrongRootLeavesTheChainUnchecked(t *testing.T) {
	l := newLog(t, 0)
	l.events(3)
	l.close()
	r := l.verify(testRoot(0x99))
	if r.OK() || !r.MACChecked || !r.MACOK || r.BadMACCount != 0 || r.MACUncheckedFrom != 1 || !slices.Equal(r.UnusedRoots, []int{0}) {
		t.Fatalf("OK %v MACOK %v bad MACs %v unchecked from %d unused roots %v, want a failure with the chain unchecked from 1: the root is not its root",
			r.OK(), r.MACOK, r.BadMACs, r.MACUncheckedFrom, r.UnusedRoots)
	}
	if want := []KeyChain{{Start: 1, End: 4, State: ChainUnchecked}}; !slices.Equal(r.KeyChains, want) {
		t.Fatalf("key chains = %+v, want %+v", r.KeyChains, want)
	}
	assertChainOK(t, r)
}

func TestEmptyLogVerifies(t *testing.T) {
	l := newLog(t, 0)
	l.close()
	r := l.verify(l.root)
	if !r.OK() || r.Entries != 0 || r.LastAge != 0 || !r.LastTS.IsZero() {
		t.Fatalf("empty log report = %+v", r)
	}
}

func TestRunEnvironmentErrors(t *testing.T) {
	if _, err := Run(Options{}); err == nil {
		t.Fatal("Run without a directory succeeded")
	}
	if _, err := Run(Options{Dir: filepath.Join(t.TempDir(), "absent")}); err == nil {
		t.Fatal("Run on a missing directory succeeded")
	}
}

func TestDefaultsApply(t *testing.T) {
	l := newLog(t, 0)
	a := l.add(entry.KindEvent)
	l.clk.Advance(2 * time.Minute)
	l.add(entry.KindEvent)
	l.clk.Advance(3*DefaultHeartbeat + time.Second)
	b := l.add(entry.KindEvent)
	l.close()
	if DefaultHeartbeat != 60*time.Second {
		t.Fatalf("DefaultHeartbeat = %v, want 60s", DefaultHeartbeat)
	}
	before := time.Now()
	r, err := Run(Options{Dir: l.dir, Heartbeat: -1})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Gaps) != 1 || r.Gaps[0].AfterSeq != b.Seq-1 {
		t.Fatalf("gaps = %+v, want one before seq %d (after %d)", r.Gaps, b.Seq, a.Seq)
	}
	if floor := before.Sub(r.LastTS); r.LastAge < floor {
		t.Fatalf("LastAge = %v, want at least %v from the real clock", r.LastAge, floor)
	}
}

func TestKeyAheadRecoveryIsABreak(t *testing.T) {
	l := newLog(t, 0)
	l.events(2)
	l.close()
	if err := seal.SaveState(filepath.Join(l.dir, store.KeyFileName), seal.State{Seq: 7, Key: seal.At(l.root, 7)}); err != nil {
		t.Fatal(err)
	}
	notes := l.open(0)
	if len(notes) != 1 || notes[0].Rule != store.RuleKeyLogMismatch {
		t.Fatalf("notes = %+v", notes)
	}
	l.events(2)
	l.close()

	r := l.verify(l.root)
	if r.OK() || r.ChainBreakSeq != 7 || !strings.Contains(r.ChainBreak, "seq 7 follows seq 3") {
		t.Fatalf("break at %d (%s), want seq 7 after seq 3", r.ChainBreakSeq, r.ChainBreak)
	}
	assertMACsOK(t, r)
}

func TestDamagedTailIsReportedAsBreak(t *testing.T) {
	l := newLog(t, 0)
	l.events(1)
	l.close()
	segs, err := filepath.Glob(filepath.Join(l.dir, "*.jsonl"))
	if err != nil || len(segs) != 1 {
		t.Fatalf("segments = %v %v", segs, err)
	}
	f, err := os.OpenFile(segs[0], os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("garbage\n"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	notes := l.open(0)
	if len(notes) == 0 || notes[0].Rule != store.RuleLogCorrupt {
		t.Fatalf("notes = %+v, want log-corrupt first", notes)
	}
	after := l.events(2)
	l.close()

	r, err := Run(Options{Dir: l.dir, Roots: seal.Roots(l.root), Now: l.clk.Now})
	if err != nil {
		t.Fatalf("a damaged line must be reported, not returned as an error: %v", err)
	}
	if r.OK() || r.ChainOK {
		t.Fatal("log with a damaged line verifies")
	}
	name := filepath.Base(segs[0])
	if r.ChainBreakSeq != 3 || !strings.Contains(r.ChainBreak, name+" line 3") || !strings.Contains(r.ChainBreak, "cannot be read") {
		t.Fatalf("break at %d (%s), want seq 3 naming %s line 3", r.ChainBreakSeq, r.ChainBreak, name)
	}
	if r.BreakCount != 1 {
		t.Fatalf("breaks = %+v, want only the damaged line", r.Breaks)
	}
	assertMACsOK(t, r)
	if r.Entries != 5 || r.LastSeq != after[1].Seq {
		t.Fatalf("entries %d last %d, want 5 entries ending at %d", r.Entries, r.LastSeq, after[1].Seq)
	}
}

func gapsEqual(a, b []Gap) bool {
	return slices.EqualFunc(a, b, func(x, y Gap) bool {
		return x.AfterSeq == y.AfterSeq && x.From.Equal(y.From) && x.To.Equal(y.To) && x.Clean == y.Clean
	})
}

func TestHonestLogStartingAtLargeSeqVerifiesWithinBudget(t *testing.T) {
	const first = 50001
	l := prunedAt(t, testRoot(0x11), first)
	root := testRoot(0x11)
	for _, budget := range []uint64{first - 1, 0} {
		r, err := Run(Options{Dir: l.dir, Roots: seal.Roots(root), MaxRatchet: budget})
		if err != nil {
			t.Fatal(err)
		}
		if !r.OK() || r.FirstSeq != first {
			t.Fatalf("budget %d: OK %v first seq %d, want a verified log from %d: %+v", budget, r.OK(), r.FirstSeq, uint64(first), r)
		}
		assertMACsOK(t, r)
	}
	r, err := Run(Options{Dir: l.dir, Roots: seal.Roots(root), MaxRatchet: first - 2})
	if err != nil {
		t.Fatal(err)
	}
	if r.OK() || r.MACBudgetExhaustedAt != first || !r.ChainOK {
		t.Fatalf("one step short of the budget: OK %v exhausted at %d chain OK %v", r.OK(), r.MACBudgetExhaustedAt, r.ChainOK)
	}
	if DefaultMaxRatchet != 1<<28 {
		t.Fatalf("DefaultMaxRatchet = %d, want 1<<28", DefaultMaxRatchet)
	}
}

func TestMissingEntriesBehindUnreadableLineAreCounted(t *testing.T) {
	l := newLog(t, 0)
	l.events(25)
	l.close()
	path := filepath.Join(l.dir, "20261219-000000000001.jsonl")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(string(raw), "\n")
	damaged := strings.Join(lines[:10], "") + "garbage\n" + strings.Join(lines[20:], "")
	if err := os.WriteFile(path, []byte(damaged), 0o640); err != nil {
		t.Fatal(err)
	}
	r := l.verify(l.root)
	if r.BreakCount != 2 || r.ChainBreakSeq != 11 {
		t.Fatalf("breaks = %+v, want the unreadable line and the missing entries", r.Breaks)
	}
	if b := r.Breaks[1]; b.Seq != 21 || !strings.Contains(b.Reason, "9 entries are missing") {
		t.Fatalf("second break = %+v, want seq 21 with 9 entries missing", b)
	}
	assertMACsOK(t, r)

	t.Run("backwards after an unreadable line", func(t *testing.T) {
		back := strings.Join(lines[:10], "") + "garbage\n" + lines[4] + strings.Join(lines[10:], "")
		if err := os.WriteFile(path, []byte(back), 0o640); err != nil {
			t.Fatal(err)
		}
		r := l.verify(l.root)
		if r.BreakCount < 2 || r.Breaks[1].Seq != 5 || !strings.Contains(r.Breaks[1].Reason, "seq 5 follows seq 10") ||
			strings.Contains(r.Breaks[1].Reason, "missing") {
			t.Fatalf("breaks = %+v, want seq 5 after seq 10 reported without a missing count", r.Breaks)
		}
	})
}

func TestSeqZeroEntryIsABreakNotABadMAC(t *testing.T) {
	l := newLog(t, 0)
	l.events(5)
	l.close()
	path := filepath.Join(l.dir, "20261219-000000000001.jsonl")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	zero, err := entry.Seal(entry.Body{Seq: 0, TS: "2026-12-19T10:00:03.500000000Z", Kind: entry.KindHeartbeat}, l.root)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(string(raw), "\n")
	damaged := strings.Join(lines[:3], "") + string(zero.Encode()) + "\n" + strings.Join(lines[3:], "")
	if err := os.WriteFile(path, []byte(damaged), 0o640); err != nil {
		t.Fatal(err)
	}
	r := l.verify(l.root)
	if r.ChainOK || r.BreakCount != 1 || r.SeqZeroEntries != 1 || !strings.Contains(r.ChainBreak, "seq 0") {
		t.Fatalf("chain OK %v breaks %+v seq-zero entries %d", r.ChainOK, r.Breaks, r.SeqZeroEntries)
	}
	if !r.MACOK || r.BadMACCount != 0 || r.MACBadSeq != 0 {
		t.Fatalf("a seq 0 entry was MAC-checked: bad %v", r.BadMACs)
	}
	if r.Entries != 7 || r.FirstSeq != 1 || r.LastSeq != 6 {
		t.Fatalf("entries %d first %d last %d", r.Entries, r.FirstSeq, r.LastSeq)
	}
}

func TestClockStepBackThenForwardIsNotAGap(t *testing.T) {
	l := newLog(t, 0)
	before := l.events(3)
	l.clk.Advance(-time.Hour)
	l.events(2)
	l.clk.Advance(time.Hour)
	l.events(2)
	l.clk.Advance(10 * time.Minute)
	prev := l.add(entry.KindHeartbeat)
	l.clk.Advance(10 * time.Minute)
	after := l.add(entry.KindEvent)
	l.close()

	r := l.verify(l.root)
	if !r.OK() {
		t.Fatalf("log does not verify: %+v", r)
	}
	want := []Gap{{AfterSeq: prev.Seq, From: ts(t, prev), To: ts(t, after)}}
	if len(r.Gaps) != 2 || !gapsEqual(r.Gaps[1:], want) {
		t.Fatalf("gaps = %+v, want only the two real pauses after the correction", r.Gaps)
	}
	if !r.Gaps[0].From.After(ts(t, before[2])) {
		t.Fatalf("first gap %+v is measured from before the correction", r.Gaps[0])
	}
}

func TestFarFutureEntryIsReportedAsClockStep(t *testing.T) {
	l := newLog(t, 0)
	l.events(2)
	before := l.add(entry.KindHeartbeat)
	l.clk.Advance(30 * 24 * time.Hour)
	future := l.add(entry.KindEvent)
	l.clk.Advance(-30 * 24 * time.Hour)
	back := l.add(entry.KindEvent)
	l.clk.Advance(2 * time.Hour)
	l.events(1)
	l.close()

	r := l.verify(l.root)
	if !r.OK() {
		t.Fatalf("a clock step must not fail verification: %+v", r)
	}
	want := []ClockStep{{AfterSeq: future.Seq, From: ts(t, future), To: ts(t, back)}}
	if !slices.EqualFunc(r.ClockSteps, want, func(x, y ClockStep) bool {
		return x.AfterSeq == y.AfterSeq && x.From.Equal(y.From) && x.To.Equal(y.To)
	}) {
		t.Fatalf("clock steps = %+v, want %+v", r.ClockSteps, want)
	}
	if len(r.Gaps) != 1 || r.Gaps[0].AfterSeq != before.Seq || !r.Gaps[0].To.Equal(ts(t, future)) {
		t.Fatalf("gaps = %+v, want only the forward jump to the far-future entry; the 2h pause after the step is hidden", r.Gaps)
	}
}

func TestOnlySteppingBackMoreThanThreeHeartbeatsIsAClockStep(t *testing.T) {
	l := newLog(t, 0)
	l.events(2)
	l.clk.Advance(-3*DefaultHeartbeat - time.Second)
	exact := l.add(entry.KindEvent)
	l.clk.Advance(-3*DefaultHeartbeat - time.Second - time.Nanosecond)
	over := l.add(entry.KindEvent)
	l.close()
	if ts(t, exact).Sub(ts(t, over)) <= 3*DefaultHeartbeat {
		t.Fatal("test setup: second step must exceed three heartbeats")
	}

	r := l.verify(l.root)
	if len(r.ClockSteps) != 1 || r.ClockStepCount != 1 || r.ClockSteps[0].AfterSeq != exact.Seq || !r.ClockSteps[0].To.Equal(ts(t, over)) {
		t.Fatalf("clock steps = %+v, want only the step to seq %d", r.ClockSteps, over.Seq)
	}
	step := r.ClockSteps[0]
	if !step.From.Equal(ts(t, exact)) || step.From.Sub(step.To) != 3*DefaultHeartbeat+time.Nanosecond {
		t.Fatalf("step %+v: want From at seq %d and a size of three heartbeats plus 1ns", step, exact.Seq)
	}
}

func TestClockStepsAreListedUpToALimit(t *testing.T) {
	l := newLog(t, 0)
	l.events(1)
	// Each step back is followed by a return to the latest time, so the
	// clock never crosses midnight and no segment header shifts the seqs.
	for range maxListed + 5 {
		l.clk.Advance(-3*DefaultHeartbeat - 2*time.Second)
		l.add(entry.KindEvent)
		l.clk.Advance(3*DefaultHeartbeat + time.Second)
		l.add(entry.KindEvent)
	}
	l.close()

	r := l.verify(l.root)
	if !r.OK() {
		t.Fatalf("clock steps must not fail verification: %+v", r)
	}
	if r.ClockStepCount != maxListed+5 || len(r.ClockSteps) != maxListed {
		t.Fatalf("clock step count %d listed %d, want %d and %d", r.ClockStepCount, len(r.ClockSteps), maxListed+5, maxListed)
	}
	// The first segment's header is seq 1 and the first event seq 2.
	if r.ClockSteps[0].AfterSeq != 2 || r.ClockSteps[maxListed-1].AfterSeq != 2*maxListed || len(r.Gaps) != 0 {
		t.Fatalf("listed steps run from seq %d to %d with gaps %+v, want the first %d steps and no gaps",
			r.ClockSteps[0].AfterSeq, r.ClockSteps[maxListed-1].AfterSeq, r.Gaps, maxListed)
	}
}
