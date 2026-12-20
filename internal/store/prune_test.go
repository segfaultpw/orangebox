package store_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
)

const day = 24 * time.Hour

// dayLog writes a log one day at a time; each new day starts a segment.
type dayLog struct {
	*rekeyLog
	s *store.Store
	// keys are the roots of the chains, in order.
	keys  []seal.Key
	start time.Time
}

func newDayLog(t *testing.T) *dayLog {
	t.Helper()
	l := newRekeyLog(t)
	s, _ := l.open()
	return &dayLog{rekeyLog: l, s: s, keys: []seal.Key{l.root}, start: l.now}
}

func (d *dayLog) nextDay() { d.now = d.now.Add(day) }

func (d *dayLog) add(n int) {
	d.t.Helper()
	d.events(d.s, n)
}

func (d *dayLog) rekey() {
	d.t.Helper()
	k := key(byte(0x30 + len(d.keys)))
	if err := d.s.Rekey(k); err != nil {
		d.t.Fatal(err)
	}
	d.keys = append(d.keys, k)
}

func (d *dayLog) close() {
	d.t.Helper()
	if err := d.s.Close(); err != nil {
		d.t.Fatal(err)
	}
}

// midnight is the start of day n of the log, counted from 0.
func (d *dayLog) midnight(n int) time.Time {
	return d.start.Truncate(day).Add(time.Duration(n) * day)
}

func (d *dayLog) segments() []string {
	d.t.Helper()
	segs, err := store.ListSegments(d.dir)
	if err != nil {
		d.t.Fatal(err)
	}
	names := make([]string, len(segs))
	for i, sg := range segs {
		names[i] = sg.Name
	}
	return names
}

func (d *dayLog) records() []store.Record {
	d.t.Helper()
	var out []store.Record
	for rec, err := range store.Read(d.dir) {
		if err != nil {
			d.t.Fatal(err)
		}
		out = append(out, rec)
	}
	return out
}

func (d *dayLog) prune(olderThan time.Time) []string {
	d.t.Helper()
	removed, err := d.s.Prune(olderThan)
	if err != nil {
		d.t.Fatalf("Prune: %v", err)
	}
	return removed
}

// sixDays is a log of six days and three key chains: days 0 and 1 in the
// first chain, a rekey as day 2 starts, days 2 and 3 in the second, a rekey
// as day 4 starts, days 4 and 5 in the third. Day 5 is the active segment.
func sixDays(t *testing.T) *dayLog {
	t.Helper()
	d := newDayLog(t)
	for n := range 6 {
		if n > 0 {
			d.nextDay()
		}
		if n == 2 || n == 4 {
			d.rekey()
		}
		d.add(3)
	}
	if got := len(d.segments()); got != 6 {
		t.Fatalf("%d segments, want one a day for six days", got)
	}
	return d
}

func headerOf(t *testing.T, rec store.Record) store.SegmentHeader {
	t.Helper()
	if rec.Body.Kind != entry.KindSegmentHeader {
		t.Fatalf("entry %d is a %s, want a segment header", rec.Body.Seq, rec.Body.Kind)
	}
	h, chained, err := store.ParseSegmentHeader(rec.Body.Data)
	if err != nil || !chained {
		t.Fatalf("header %d: %s (chained %v, %v)", rec.Body.Seq, rec.Body.Data, chained, err)
	}
	return h
}

func TestPruneRemovesOldSegmentsAndLogsIt(t *testing.T) {
	d := sixDays(t)
	before := d.segments()
	recsBefore := d.records()
	cutoff := d.midnight(2)
	removed := d.prune(cutoff)
	if !slices.Equal(removed, before[:2]) {
		t.Fatalf("removed %v, want the two oldest segments %v", removed, before[:2])
	}
	if got := d.segments(); !slices.Equal(got, before[2:]) {
		t.Fatalf("segments left %v, want %v", got, before[2:])
	}
	recs := d.records()
	last := recs[len(recs)-1]
	if last.Body.Kind != entry.KindPrune || last.Segment != before[5] {
		t.Fatalf("last entry is a %s in %s, want the prune entry in the active segment", last.Body.Kind, last.Segment)
	}
	var data store.PruneData
	dec := json.NewDecoder(strings.NewReader(string(last.Body.Data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&data); err != nil {
		t.Fatalf("prune data %s: %v", last.Body.Data, err)
	}
	// Day 0 holds three events; day 1 a header and three events.
	want := store.PruneData{
		Cutoff: "2026-12-21T00:00:00.000000000Z",
		Segments: []store.PrunedSegment{
			{Name: before[0], FirstSeq: 1, LastSeq: 3},
			{Name: before[1], FirstSeq: 4, LastSeq: 7},
		},
	}
	if data.Cutoff != want.Cutoff || !slices.Equal(data.Segments, want.Segments) {
		t.Fatalf("prune data %+v, want %+v", data, want)
	}
	if first := recs[0]; first.Body.Seq != 8 || first.Body.Kind != entry.KindSegmentHeader {
		t.Fatalf("history starts with %s at seq %d, want the header at 8", first.Body.Kind, first.Body.Seq)
	}
	if len(recs) != len(recsBefore)-7+1 {
		t.Fatalf("%d entries after the prune, had %d", len(recs), len(recsBefore))
	}

	// Nothing more is old enough: no entry, nothing removed.
	if again := d.prune(cutoff); len(again) != 0 || len(d.records()) != len(recs) {
		t.Fatalf("second prune removed %v and left %d entries, want nothing new", again, len(d.records()))
	}
	// The store goes on in the same segment and the log verifies.
	d.add(1)
	d.close()
	if rep := d.verify(d.keys...); !rep.OK() || len(rep.UnusedRoots) != 0 || rep.FirstSeq != 8 {
		t.Fatalf("verify after prune: %+v", rep)
	}
}

func TestPruneNeverTouchesActiveSegment(t *testing.T) {
	d := sixDays(t)
	before := d.segments()
	// Everything is older than a cutoff in the far future.
	removed := d.prune(d.now.Add(1000 * day))
	if !slices.Equal(removed, before[:5]) {
		t.Fatalf("removed %v, want every segment but the active one", removed)
	}
	if got := d.segments(); !slices.Equal(got, before[5:]) {
		t.Fatalf("segments left %v, want only the active one %v", got, before[5:])
	}
	d.add(2)
	d.close()
	if rep := d.verify(d.keys[2]); !rep.OK() || len(rep.UnusedRoots) != 0 {
		t.Fatalf("verify with the last chain's key: %+v", rep)
	}

	t.Run("a log of one segment", func(t *testing.T) {
		d := newDayLog(t)
		d.add(3)
		if removed := d.prune(d.now.Add(1000 * day)); len(removed) != 0 {
			t.Fatalf("removed %v from a log of one segment", removed)
		}
		if recs := d.records(); len(recs) != 3 {
			t.Fatalf("%d entries, want the three events and no prune entry", len(recs))
		}
		d.close()
	})

	t.Run("the plan may not name it", func(t *testing.T) {
		d := sixDays(t)
		active := d.segments()[5]
		err := d.s.RecordPrune(store.PrunePlan{Cutoff: d.now, Segments: []store.PrunedSegment{{Name: active, FirstSeq: 1, LastSeq: 2}}})
		if err == nil || !strings.Contains(err.Error(), "is the active one") {
			t.Fatalf("RecordPrune of the active segment: %v", err)
		}
		d.close()
	})
}

// TestPruneKeepsSegmentsNewerThanTheCutoff: the list of segments to remove
// stops at the first that holds an entry at or after the cutoff, even when
// the clock stepped back within the day so that its last entry is older.
func TestPruneKeepsSegmentsNewerThanTheCutoff(t *testing.T) {
	d := newDayLog(t)
	d.add(2)
	d.now = d.midnight(1).Add(23 * time.Hour)
	d.add(1)
	d.now = d.midnight(1).Add(time.Hour)
	d.add(1)
	d.now = d.midnight(2)
	d.add(1)
	d.now = d.midnight(3)
	d.add(1)
	before := d.segments()
	if len(before) != 4 {
		t.Fatalf("segments %v", before)
	}
	removed := d.prune(d.midnight(1).Add(12 * time.Hour))
	if !slices.Equal(removed, before[:1]) {
		t.Fatalf("removed %v, want only %v: the next segment holds an entry newer than the cutoff", removed, before[:1])
	}
	d.close()
}

func TestPlanPruneStopsWhenCancelled(t *testing.T) {
	d := sixDays(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	plan, err := store.PlanPrune(ctx, d.dir, d.now.Add(day))
	if !errors.Is(err, context.Canceled) || len(plan.Segments) != 0 {
		t.Fatalf("cancelled plan: %+v %v", plan, err)
	}
	d.close()
}

// TestPruneEntryIsWrittenBeforeAnythingIsRemoved: a crash after the prune
// entry leaves the listed segments in place. The log verifies as it is,
// and the next prune lists and removes them.
func TestPruneEntryIsWrittenBeforeAnythingIsRemoved(t *testing.T) {
	d := sixDays(t)
	before := d.segments()
	plan, err := store.PlanPrune(context.Background(), d.dir, d.midnight(2))
	if err != nil || len(plan.Segments) != 2 {
		t.Fatalf("plan: %+v %v", plan, err)
	}
	if err := d.s.RecordPrune(plan); err != nil {
		t.Fatal(err)
	}
	store.Crash(d.s)
	if got := d.segments(); !slices.Equal(got, before) {
		t.Fatalf("segments after the crash %v, want all of %v", got, before)
	}
	if rep := d.verify(d.keys...); !rep.OK() || rep.FirstSeq != 1 || len(rep.UnusedRoots) != 0 {
		t.Fatalf("verify between the entry and the removal: %+v", rep)
	}
	d.s, _ = d.open()
	if removed := d.prune(d.midnight(2)); !slices.Equal(removed, before[:2]) {
		t.Fatalf("the next prune removed %v, want %v", removed, before[:2])
	}
	d.close()
	prunes := 0
	for _, rec := range d.records() {
		if rec.Body.Kind == entry.KindPrune {
			prunes++
		}
	}
	if prunes != 2 {
		t.Fatalf("%d prune entries, want the one before the crash and the one that removed", prunes)
	}
	if rep := d.verify(d.keys...); !rep.OK() || rep.FirstSeq != 8 {
		t.Fatalf("verify after the second prune: %+v", rep)
	}
}

func TestRemovePrunedOnlyUnlinksSegments(t *testing.T) {
	dir := t.TempDir()
	keep := filepath.Join(dir, "keep")
	if err := os.WriteFile(keep, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(dir, "20260101-000000000001.jsonl")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"keep", "../keep", "seal.key"} {
		removed, err := store.RemovePruned(dir, store.PrunePlan{Segments: []store.PrunedSegment{{Name: name}}})
		if err == nil || len(removed) != 0 {
			t.Fatalf("RemovePruned(%q) = %v, %v; want a refusal", name, removed, err)
		}
	}
	// A directory at a segment's name is not removed.
	removed, err := store.RemovePruned(dir, store.PrunePlan{Segments: []store.PrunedSegment{{Name: filepath.Base(sub)}}})
	if err == nil || len(removed) != 0 || !present(sub) {
		t.Fatalf("RemovePruned of a directory = %v, %v", removed, err)
	}
	// A segment that is already gone is passed over.
	removed, err = store.RemovePruned(dir, store.PrunePlan{Segments: []store.PrunedSegment{{Name: "20260102-000000000009.jsonl"}}})
	if err != nil || len(removed) != 0 {
		t.Fatalf("RemovePruned of a missing segment = %v, %v", removed, err)
	}
	if !present(keep) {
		t.Fatal("a file that is no segment was removed")
	}
}

func TestSegmentHeadersNameTheirChain(t *testing.T) {
	d := sixDays(t)
	d.close()
	var got []store.SegmentHeader
	var rekeys []uint64
	for _, rec := range d.records() {
		switch rec.Body.Kind {
		case entry.KindSegmentHeader:
			got = append(got, headerOf(t, rec))
		case entry.KindRekey:
			rekeys = append(rekeys, rec.Body.Seq)
		}
	}
	if len(rekeys) != 2 || len(got) != 5 {
		t.Fatalf("rekeys %v headers %+v", rekeys, got)
	}
	segs := d.segments()
	want := []store.SegmentHeader{
		{PrevSegment: segs[0], ChainStart: 1, Chain: 0},
		// The header of the day a rekey starts is written before the rekey
		// entry, so it is still in the chain before.
		{PrevSegment: segs[1], ChainStart: 1, Chain: 0},
		{PrevSegment: segs[2], ChainStart: rekeys[0] + 1, Chain: 1},
		{PrevSegment: segs[3], ChainStart: rekeys[0] + 1, Chain: 1},
		{PrevSegment: segs[4], ChainStart: rekeys[1] + 1, Chain: 2},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("headers\n%+v\nwant\n%+v", got, want)
	}

	// A store that starts on this log names the same chain: from the
	// newest header alone, and from the rekey entry after a header.
	for name, cut := range map[string]int{"header last": 0, "rekey after the header": 1} {
		t.Run(name, func(t *testing.T) {
			d := sixDays(t)
			wantStart, wantOrd := rekeys[1]+1, uint64(2)
			if cut == 1 {
				// A third rekey in the active segment, after its header.
				d.rekey()
				seq, _, _ := d.s.Last()
				wantStart, wantOrd = seq+1, 3
			}
			d.close()
			d.s, _ = d.open()
			d.nextDay()
			d.add(1)
			d.close()
			recs := d.records()
			h := headerOf(t, recs[len(recs)-2])
			if h.ChainStart != wantStart || h.Chain != wantOrd {
				t.Fatalf("header after a restart names chain %d from seq %d, want %d from %d", h.Chain, h.ChainStart, wantOrd, wantStart)
			}
			if rep := d.verify(d.keys...); !rep.OK() || len(rep.UnusedRoots) != 0 {
				t.Fatalf("verify: %+v", rep)
			}
		})
	}
}

func TestParseSegmentHeader(t *testing.T) {
	h, chained, err := store.ParseSegmentHeader(json.RawMessage(`{"prev_segment":"a.jsonl","chain_start":12,"chain":2}`))
	if err != nil || !chained || h != (store.SegmentHeader{PrevSegment: "a.jsonl", ChainStart: 12, Chain: 2}) {
		t.Fatalf("%+v %v %v", h, chained, err)
	}
	// A header written before the chain fields existed.
	h, chained, err = store.ParseSegmentHeader(json.RawMessage(`{"prev_segment":"a.jsonl"}`))
	if err != nil || chained || h.PrevSegment != "a.jsonl" {
		t.Fatalf("old header: %+v %v %v", h, chained, err)
	}
	if _, _, err := store.ParseSegmentHeader(json.RawMessage(`[]`)); err == nil {
		t.Fatal("a header that is no object was read")
	}
}

func TestPrunedLogStillVerifies(t *testing.T) {
	t.Run("within the first chain", func(t *testing.T) {
		d := sixDays(t)
		if removed := d.prune(d.midnight(1)); len(removed) != 1 {
			t.Fatalf("removed %v", removed)
		}
		d.close()
		rep := d.verify(d.keys...)
		if !rep.OK() || len(rep.UnusedRoots) != 0 || len(rep.PrunedRoots) != 0 || rep.FirstSeq != 4 || rep.FirstChainStart != 1 || rep.FirstChainOrdinal != 0 {
			t.Fatalf("verify: %+v", rep)
		}
	})

	// pastOneRekey prunes days 0 to 2, and with them the whole first chain
	// and the first rekey entry.
	pastOneRekey := func(t *testing.T) *dayLog {
		t.Helper()
		d := sixDays(t)
		if removed := d.prune(d.midnight(3)); len(removed) != 3 {
			t.Fatalf("removed %v", removed)
		}
		d.close()
		return d
	}

	t.Run("past one rekey with every key", func(t *testing.T) {
		d := pastOneRekey(t)
		rep := d.verify(d.keys...)
		if !rep.OK() || len(rep.UnusedRoots) != 0 || !slices.Equal(rep.PrunedRoots, []int{0}) || rep.FirstChainOrdinal != 1 {
			t.Fatalf("verify: %+v", rep)
		}
		first := d.records()[0]
		if h := headerOf(t, first); rep.FirstChainStart != h.ChainStart || h.Chain != 1 || rep.FirstSeq != first.Body.Seq {
			t.Fatalf("report starts in chain %d from %d at seq %d, header %+v at %d", rep.FirstChainOrdinal, rep.FirstChainStart, rep.FirstSeq, h, first.Body.Seq)
		}
		// The order of the keys and a second copy of one change nothing.
		rep = d.verify(d.keys[2], d.keys[0], d.keys[1], d.keys[0])
		if !rep.OK() || len(rep.UnusedRoots) != 0 || !slices.Equal(rep.PrunedRoots, []int{1, 3}) {
			t.Fatalf("verify with the keys in another order: %+v", rep)
		}
	})

	t.Run("past one rekey with the surviving chains' keys", func(t *testing.T) {
		d := pastOneRekey(t)
		rep := d.verify(d.keys[1], d.keys[2])
		if !rep.OK() || len(rep.UnusedRoots) != 0 || len(rep.PrunedRoots) != 0 {
			t.Fatalf("verify: %+v", rep)
		}
	})

	t.Run("a key of a present chain is still needed", func(t *testing.T) {
		d := pastOneRekey(t)
		rep := d.verify(d.keys[0], d.keys[2])
		if rep.OK() || rep.MACUncheckedFrom == 0 || !slices.Equal(rep.UnusedRoots, []int{0}) || len(rep.PrunedRoots) != 0 {
			t.Fatalf("verify without the first present chain's key: %+v", rep)
		}
	})

	t.Run("more unmatched keys than pruned chains", func(t *testing.T) {
		d := pastOneRekey(t)
		rep := d.verify(d.keys[0], key(0x77), d.keys[1], d.keys[2])
		if !slices.Equal(rep.UnusedRoots, []int{0, 1}) || len(rep.PrunedRoots) != 0 {
			t.Fatalf("verify with a key of another log: unused %v pruned %v", rep.UnusedRoots, rep.PrunedRoots)
		}
	})

	t.Run("cut back with every key", func(t *testing.T) {
		d := pastOneRekey(t)
		// The newest two segments hold the second rekey entry and the
		// whole third chain.
		segs := d.segments()
		for _, name := range segs[len(segs)-2:] {
			if err := os.Remove(d.path(name)); err != nil {
				t.Fatal(err)
			}
		}
		rep := d.verify(d.keys...)
		if !slices.Equal(rep.UnusedRoots, []int{0, 2}) || len(rep.PrunedRoots) != 0 {
			t.Fatalf("cut-back log: unused %v pruned %v, want the pruned chain's key and the cut chain's key both unmatched", rep.UnusedRoots, rep.PrunedRoots)
		}
	})

	t.Run("cut back without pruning", func(t *testing.T) {
		d := sixDays(t)
		d.close()
		segs := d.segments()
		for _, name := range segs[len(segs)-2:] {
			if err := os.Remove(d.path(name)); err != nil {
				t.Fatal(err)
			}
		}
		rep := d.verify(d.keys...)
		if !slices.Equal(rep.UnusedRoots, []int{2}) || len(rep.PrunedRoots) != 0 {
			t.Fatalf("cut-back log: unused %v pruned %v", rep.UnusedRoots, rep.PrunedRoots)
		}
	})

	t.Run("the first entry left must be a segment header", func(t *testing.T) {
		d := pastOneRekey(t)
		first := d.segments()[0]
		raw, err := os.ReadFile(d.path(first))
		if err != nil {
			t.Fatal(err)
		}
		_, rest, ok := strings.Cut(string(raw), "\n")
		if !ok {
			t.Fatalf("segment %s has one line", first)
		}
		if err := os.WriteFile(d.path(first), []byte(rest), 0o600); err != nil {
			t.Fatal(err)
		}
		rep := d.verify(d.keys...)
		if rep.OK() || rep.ChainOK || !strings.Contains(rep.ChainBreak, "with an entry that is not a segment header") {
			t.Fatalf("verify of a log whose header was removed: %+v", rep)
		}
		// Without the header nothing accounts for the first chain's key.
		if len(rep.PrunedRoots) != 0 {
			t.Fatalf("pruned roots %v", rep.PrunedRoots)
		}
	})
}

// TestLostRekeyIsNotCountedAsAChain: a rekey whose key was lost starts no
// chain, and the headers after it say so, also when the store crashes right
// after the start that found it. A log pruned past that rekey entry then
// verifies with the first key.
func TestLostRekeyIsNotCountedAsAChain(t *testing.T) {
	for _, crash := range []bool{false, true} {
		name := "clean"
		if crash {
			name = "crash after the start"
		}
		t.Run(name, func(t *testing.T) {
			l := newRekeyLog(t)
			l.crashAt(2)
			if err := os.Remove(l.path(store.NextKeyFileName)); err != nil {
				t.Fatal(err)
			}
			s, _ := l.open()
			if crash {
				store.Crash(s)
				var notes []store.RecoveryNote
				s, notes = l.open()
				for _, n := range notes {
					if n.Rule == store.RuleRekeyIncomplete {
						t.Fatalf("the second start found the lost rekey again: %+v", notes)
					}
				}
			}
			d := &dayLog{rekeyLog: l, s: s, keys: []seal.Key{l.root}, start: l.now}
			d.add(2)
			d.nextDay()
			d.add(2)
			d.nextDay()
			d.rekey()
			d.add(2)
			d.nextDay()
			d.add(1)

			var headers []store.SegmentHeader
			for _, rec := range d.records() {
				if rec.Body.Kind == entry.KindSegmentHeader {
					headers = append(headers, headerOf(t, rec))
				}
			}
			if len(headers) != 4 {
				t.Fatalf("headers %+v", headers)
			}
			for i, h := range headers[:3] {
				if h.ChainStart != 1 || h.Chain != 0 {
					t.Fatalf("header %d names chain %d from seq %d; the lost rekey started no chain", i, h.Chain, h.ChainStart)
				}
			}
			if h := headers[3]; h.Chain != 1 || h.ChainStart <= rekeySeq+1 {
				t.Fatalf("header after the rekey that took effect: %+v", h)
			}
			if rep := d.verify(d.keys...); !rep.OK() || rep.RekeyNotInEffect != rekeySeq || len(rep.UnusedRoots) != 0 {
				t.Fatalf("verify before the prune: %+v", rep)
			}

			// Day 0 holds the lost rekey entry in one segment and the
			// header the start wrote in another.
			if removed := d.prune(d.midnight(1)); len(removed) != 2 {
				t.Fatalf("removed %v", removed)
			}
			d.close()
			rep := d.verify(d.keys...)
			if !rep.OK() || rep.RekeyNotInEffect != 0 || len(rep.UnusedRoots) != 0 || rep.FirstChainOrdinal != 0 {
				t.Fatalf("verify after pruning past the lost rekey: %+v", rep)
			}
		})
	}
}

// sealedLine is one line of a segment with a valid hash. Its MAC is of no
// key of the log, which the planning of a prune does not look at.
func sealedLine(t *testing.T, b entry.Body) string {
	t.Helper()
	line, err := entry.Seal(b, key(0x99))
	if err != nil {
		t.Fatal(err)
	}
	return string(line.Encode()) + "\n"
}

// TestPruneLeavesAHeaderThatNamesItsChainFirst: a segment whose header was
// written before headers named their chain cannot become the first of the
// log, because verify would not know which key seals it. It goes together
// with the segments before it once the segment after it can be first.
func TestPruneLeavesAHeaderThatNamesItsChainFirst(t *testing.T) {
	d := sixDays(t)
	segs := d.segments()
	// The second day's header is replaced by one without the chain fields.
	raw, err := os.ReadFile(d.path(segs[1]))
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(raw), "\n")
	old := sealedLine(t, entry.Body{Seq: 4, TS: "2026-12-20T10:00:00.000000000Z", Kind: entry.KindSegmentHeader, Data: json.RawMessage(`{"prev_segment":"` + segs[0] + `"}`)})
	if err := os.WriteFile(d.path(segs[1]), []byte(old+rest), 0o600); err != nil {
		t.Fatal(err)
	}
	plan, err := store.PlanPrune(context.Background(), d.dir, d.midnight(1))
	if err != nil || len(plan.Segments) != 0 {
		t.Fatalf("plan that would leave the old header first: %+v %v", plan, err)
	}
	plan, err = store.PlanPrune(context.Background(), d.dir, d.midnight(2))
	if err != nil || len(plan.Segments) != 2 {
		t.Fatalf("plan that takes the old header along: %+v %v", plan, err)
	}
	d.close()
}

// TestPruneStopsAtASegmentWhoseAgeIsNotKnown: a segment with no usable
// entry is not removed, nor is anything after it, and the error says so.
func TestPruneStopsAtASegmentWhoseAgeIsNotKnown(t *testing.T) {
	d := sixDays(t)
	segs := d.segments()
	if err := os.WriteFile(d.path(segs[1]), []byte("not an entry\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	removed, err := d.s.Prune(d.midnight(4))
	if err == nil || !strings.Contains(err.Error(), "segment "+segs[1]+" holds no entry with a seq and a time, so its age is not known; it and the segments after it were not pruned") {
		t.Fatalf("Prune: %v", err)
	}
	// The first segment cannot go alone either: the damaged one after it
	// has no header to start the log with.
	if len(removed) != 0 || len(d.segments()) != 6 {
		t.Fatalf("removed %v", removed)
	}
	d.close()
}
