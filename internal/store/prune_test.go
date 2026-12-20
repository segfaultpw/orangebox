package store_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
	"github.com/segfaultpw/orangebox/internal/verify"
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
	d.appendEvents(d.s, n)
}

func (d *dayLog) rekey() {
	d.t.Helper()
	k := key(byte(0x30 + len(d.keys)))
	if err := d.s.Rekey(store.OfferNext(d.s, k)); err != nil {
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
// Every day starts with a segment header and has three events, and a new
// chain starts in a segment of its own, so the log has eight segments: day
// 0 is seqs 1 to 4 and day 1 seqs 5 to 8; day 2 is a segment with the
// header 9 and the rekey entry 10, and one with seqs 11 to 14; day 3 is
// seqs 15 to 18; day 4 is a segment with the header 19 and the rekey entry
// 20, and one with seqs 21 to 24; day 5 is seqs 25 to 28.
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
	if got := len(d.segments()); got != 8 {
		t.Fatalf("%d segments, want one a day for six days and one more for each of the two rekeys", got)
	}
	return d
}

func headerOf(t *testing.T, rec store.Record) store.SegmentHeader {
	t.Helper()
	if rec.Body.Kind != entry.KindSegmentHeader {
		t.Fatalf("entry %d is a %s, want a segment header", rec.Body.Seq, rec.Body.Kind)
	}
	h, err := store.ParseSegmentHeader(rec.Body.Data)
	if err != nil || h.Chain == nil {
		t.Fatalf("header %d: %s (%v)", rec.Body.Seq, rec.Body.Data, err)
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
	if last.Body.Kind != entry.KindPrune || last.Segment != before[7] {
		t.Fatalf("last entry is a %s in %s, want the prune entry in the active segment", last.Body.Kind, last.Segment)
	}
	var data store.PruneData
	dec := json.NewDecoder(strings.NewReader(string(last.Body.Data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&data); err != nil {
		t.Fatalf("prune data %s: %v", last.Body.Data, err)
	}
	want := store.PruneData{
		Cutoff: "2026-12-21T00:00:00.000000000Z",
		Segments: []store.PrunedSegment{
			{Name: before[0], FirstSeq: 1, LastSeq: 4},
			{Name: before[1], FirstSeq: 5, LastSeq: 8},
		},
	}
	if data.Cutoff != want.Cutoff || !slices.Equal(data.Segments, want.Segments) {
		t.Fatalf("prune data %+v, want %+v", data, want)
	}
	if first := recs[0]; first.Body.Seq != 9 || first.Body.Kind != entry.KindSegmentHeader {
		t.Fatalf("history starts with %s at seq %d, want the header at 9", first.Body.Kind, first.Body.Seq)
	}
	if len(recs) != len(recsBefore)-8+1 {
		t.Fatalf("%d entries after the prune, had %d", len(recs), len(recsBefore))
	}

	// Nothing more is old enough: no entry, nothing removed.
	if again := d.prune(cutoff); len(again) != 0 || len(d.records()) != len(recs) {
		t.Fatalf("second prune removed %v and left %d entries, want nothing new", again, len(d.records()))
	}
	// The store goes on in the same segment and the log verifies.
	d.add(1)
	d.close()
	if rep := d.verify(d.keys...); !rep.OK() || len(rep.UnusedRoots) != 0 || rep.FirstSeq != 9 {
		t.Fatalf("verify after prune: %+v", rep)
	}
}

func TestPruneNeverTouchesActiveSegment(t *testing.T) {
	d := sixDays(t)
	before := d.segments()
	// Everything is older than a cutoff in the far future.
	removed := d.prune(d.now.Add(1000 * day))
	if !slices.Equal(removed, before[:7]) {
		t.Fatalf("removed %v, want every segment but the active one", removed)
	}
	if got := d.segments(); !slices.Equal(got, before[7:]) {
		t.Fatalf("segments left %v, want only the active one %v", got, before[7:])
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
		if recs := d.records(); len(recs) != 4 {
			t.Fatalf("%d entries, want the header and the three events and no prune entry", len(recs))
		}
		d.close()
	})

	t.Run("the plan may not name it", func(t *testing.T) {
		d := sixDays(t)
		active := d.segments()[7]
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
	if rep := d.verify(d.keys...); !rep.OK() || rep.FirstSeq != 9 {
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

// refs are the chains of d as the headers are to name them: the chain of
// each key, starting after the rekey entry that started it.
func (d *dayLog) refs(rekeys ...uint64) []store.ChainRef {
	d.t.Helper()
	if len(rekeys) != len(d.keys)-1 {
		d.t.Fatalf("%d rekey entries for %d keys", len(rekeys), len(d.keys))
	}
	out := []store.ChainRef{{Ordinal: 0, Start: 1, Tag: store.ChainTag(d.keys[0], 0)}}
	for i, seq := range rekeys {
		ord := uint64(i + 1) //nolint:gosec // an index is not negative
		out = append(out, store.ChainRef{Ordinal: ord, Start: seq + 1, Tag: store.ChainTag(d.keys[i+1], ord)})
	}
	return out
}

func TestChainTag(t *testing.T) {
	root := key(0x11)
	// The tag comes from the tag key of the root, which is neither the
	// root nor the state that seals the chain.
	tag := store.ChainTag(root, 3)
	if want := seal.ChainTag(seal.TagKey(root), 3); tag != want || len(tag) != 64 {
		t.Fatalf("tag %s, want %s", tag, want)
	}
	for name, other := range map[string]string{
		"another root":            store.ChainTag(key(0x12), 3),
		"another ordinal":         store.ChainTag(root, 4),
		"the root as the tag key": seal.ChainTag(root, 3),
		"the seal start state":    seal.ChainTag(seal.Start(root), 3),
	} {
		if other == tag {
			t.Errorf("%s gives the same tag", name)
		}
	}
}

func TestChainOffer(t *testing.T) {
	root := key(0x22)
	o := store.OfferChain(root, 2)
	if o.Start != seal.Start(root) || o.Ordinal != 2 || o.Tag != store.ChainTag(root, 2) {
		t.Fatalf("offer %+v", o)
	}
	enc := o.Encode()
	if len(enc) != store.OfferSize || store.OfferSize != 76 || string(enc[:4]) != "OBXP" {
		t.Fatalf("encoded offer: %d bytes, %q", len(enc), enc[:4])
	}
	// The layout is fixed: magic, ordinal, seal start state, tag.
	want := append([]byte("OBXP"), 0, 0, 0, 0, 0, 0, 0, 2)
	want = append(want, o.Start[:]...)
	if tag, _ := hex.DecodeString(o.Tag); !bytes.Equal(enc, append(want, tag...)) {
		t.Fatalf("encoded offer %x", enc)
	}
	// The root and its tag key are not in what goes to the daemon.
	tagKey := seal.TagKey(root)
	if bytes.Contains(enc, root[:]) || bytes.Contains(enc, tagKey[:]) {
		t.Fatal("the encoded offer holds the root key or the tag key")
	}
	back, err := store.DecodeOffer(enc)
	if err != nil || !reflect.DeepEqual(back, o) {
		t.Fatalf("decoded %+v, %v", back, err)
	}
	for name, bad := range map[string][]byte{
		"empty":           nil,
		"another magic":   append([]byte("OBX1"), enc[4:]...),
		"a tag cut short": enc[:len(enc)-1],
		"a byte too many": append(slices.Clone(enc), 0),
		"no tag":          enc[:store.OfferSize-32],
	} {
		if _, err := store.DecodeOffer(bad); err == nil {
			t.Errorf("%s was decoded", name)
		}
	}
}

// TestRekeyNeedsAnOfferForItsChain: the store takes a new chain only with
// the tag for the ordinal the chain gets. The seq the chain starts at is
// the store's to settle, so an offer made any number of entries ago is
// still good.
func TestRekeyNeedsAnOfferForItsChain(t *testing.T) {
	l := newRekeyLog(t)
	s, _ := l.open()
	l.appendEvents(s, 2)
	ord, known := s.NextChain()
	if ord != 1 || !known {
		t.Fatalf("next chain %d (known %v), want chain 1", ord, known)
	}
	offer := store.OfferChain(l.next, 1)
	for name, tc := range map[string]struct {
		offer store.ChainOffer
		want  string
	}{
		"another ordinal":      {store.OfferChain(l.next, 2), "the key was prepared for chain 2, and the next chain of this log is chain 1"},
		"the chain it is in":   {store.OfferChain(l.next, 0), "the key was prepared for chain 0, and the next chain of this log is chain 1"},
		"an offer without tag": {store.ChainOffer{Start: seal.Start(l.next), Ordinal: 1}, "the key was prepared without the tag of its chain"},
		"a tag that is no tag": {store.ChainOffer{Start: seal.Start(l.next), Ordinal: 1, Tag: "abc"}, "the key was prepared without the tag of its chain"},
	} {
		err := s.Rekey(tc.offer)
		if !errors.Is(err, store.ErrRekeyNotStarted) || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: %v", name, err)
		}
		if present(l.path(store.NextKeyFileName)) {
			t.Fatalf("%s: a temporary key file was left", name)
		}
	}
	// Five thousand entries later the offer made before them is taken.
	l.appendEvents(s, 5000)
	if err := s.Rekey(offer); err != nil {
		t.Fatal(err)
	}
	// Used once, it is not taken again: the log is a chain further.
	if err := s.Rekey(offer); !errors.Is(err, store.ErrRekeyNotStarted) || !strings.Contains(err.Error(), "the key was prepared for chain 1, and the next chain of this log is chain 2") {
		t.Fatalf("the same offer again: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if rep := l.verify(l.root, l.next); !rep.OK() || len(rep.UnusedRoots) != 0 {
		t.Fatalf("verify: %+v", rep)
	}
}

func TestSegmentHeadersNameTheirChain(t *testing.T) {
	d := sixDays(t)
	d.close()
	var got []store.SegmentHeader
	var rekeys []store.Record
	for _, rec := range d.records() {
		switch rec.Body.Kind {
		case entry.KindSegmentHeader:
			got = append(got, headerOf(t, rec))
		case entry.KindRekey:
			rekeys = append(rekeys, rec)
		}
	}
	if len(rekeys) != 2 || rekeys[0].Body.Seq != 10 || rekeys[1].Body.Seq != 20 || len(got) != 8 {
		t.Fatalf("rekeys %v headers %+v", rekeys, got)
	}
	segs := d.segments()
	c := d.refs(10, 20)
	want := []store.SegmentHeader{
		// The first segment of a log has a header as well.
		{PrevSegment: "", Chain: &c[0]},
		{PrevSegment: segs[0], Chain: &c[0]},
		// The header of the day a rekey starts is written before the rekey
		// entry, so it is still in the chain before. The chain the rekey
		// starts begins with a header of its own, in a new segment.
		{PrevSegment: segs[1], Chain: &c[0]},
		{PrevSegment: segs[2], Chain: &c[1], Earlier: c[:1]},
		{PrevSegment: segs[3], Chain: &c[1], Earlier: c[:1]},
		{PrevSegment: segs[4], Chain: &c[1], Earlier: c[:1]},
		{PrevSegment: segs[5], Chain: &c[2], Earlier: c[:2]},
		{PrevSegment: segs[6], Chain: &c[2], Earlier: c[:2]},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("headers\n%s\nwant\n%s", asJSON(t, got), asJSON(t, want))
	}
	// The first entry of the log, to the letter.
	recs := d.records()
	first := recs[0]
	if first.Body.Seq != 1 || string(first.Body.Data) != `{"prev_segment":"","chain":{"ordinal":0,"start":1,"tag":"`+c[0].Tag+`"}}` {
		t.Fatalf("first entry: seq %d %s", first.Body.Seq, first.Body.Data)
	}
	// Each rekey entry names the chain it starts, and the entry after it
	// is that chain's header, sealed with the chain's seal start state.
	for i, rec := range rekeys {
		wantData := fmt.Sprintf(`{"next_seq":%d,"chain":{"ordinal":%d,"start":%d,"tag":%q}}`, rec.Body.Seq+1, i+1, rec.Body.Seq+1, c[i+1].Tag)
		if string(rec.Body.Data) != wantData {
			t.Fatalf("rekey entry %d: %s, want %s", rec.Body.Seq, rec.Body.Data, wantData)
		}
		next := recs[rec.Body.Seq]
		if next.Body.Kind != entry.KindSegmentHeader || next.Segment == rec.Segment || !next.Line.MACOK(seal.Start(d.keys[i+1])) {
			t.Fatalf("the entry after the rekey at %d is a %s in %s", rec.Body.Seq, next.Body.Kind, next.Segment)
		}
	}

	// A store that starts on this log lists the same chains: from the
	// newest header alone, right after a rekey, and after a prune has
	// removed the segments the earlier chains were in.
	for _, name := range []string{"header last", "after a rekey", "pruned"} {
		t.Run(name, func(t *testing.T) {
			d := sixDays(t)
			rekeySeqs := []uint64{10, 20}
			switch name {
			case "after a rekey":
				d.rekey()
				seq, _, _ := d.s.Last()
				rekeySeqs = append(rekeySeqs, seq-1)
			case "pruned":
				if removed := d.prune(d.midnight(5)); len(removed) != 7 {
					t.Fatalf("removed %v", removed)
				}
			}
			d.close()
			d.s, _ = d.open()
			d.nextDay()
			d.add(1)
			d.close()
			recs := d.records()
			c := d.refs(rekeySeqs...)
			h := headerOf(t, recs[len(recs)-2])
			if n := len(c) - 1; !reflect.DeepEqual(h.Chain, &c[n]) || !slices.Equal(h.Earlier, c[:n]) {
				t.Fatalf("header after a restart: %s, want chain %+v after %+v", recs[len(recs)-2].Body.Data, c[n], c[:n])
			}
			if rep := d.verify(d.keys...); !rep.OK() || len(rep.UnusedRoots) != 0 {
				t.Fatalf("verify: %+v", rep)
			}
		})
	}
}

func asJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestParseSegmentHeader(t *testing.T) {
	tag := strings.Repeat("ab", 32)
	h, err := store.ParseSegmentHeader(json.RawMessage(`{"prev_segment":"a.jsonl","chain":{"ordinal":1,"start":12,"tag":"` + tag + `"},"earlier":[{"ordinal":0,"start":1,"tag":"` + tag + `"}]}`))
	want := store.SegmentHeader{PrevSegment: "a.jsonl", Chain: &store.ChainRef{Ordinal: 1, Start: 12, Tag: tag}, Earlier: []store.ChainRef{{Ordinal: 0, Start: 1, Tag: tag}}}
	if err != nil || !reflect.DeepEqual(h, want) {
		t.Fatalf("%+v %v", h, err)
	}
	// A header of a store that lost its chains names none.
	h, err = store.ParseSegmentHeader(json.RawMessage(`{"prev_segment":"a.jsonl"}`))
	if err != nil || h.Chain != nil || h.PrevSegment != "a.jsonl" {
		t.Fatalf("header without a chain: %+v %v", h, err)
	}
	for _, bad := range []string{`[]`, `{"prev_segment":"a","chain_start":1}`, `{"prev_segment":"a","chain":3}`} {
		if _, err := store.ParseSegmentHeader(json.RawMessage(bad)); err == nil {
			t.Errorf("%s was read as a header", bad)
		}
	}
	d, err := store.ParseRekey(json.RawMessage(`{"next_seq":12,"chain":{"ordinal":1,"start":12,"tag":"` + tag + `"}}`))
	if err != nil || d.NextSeq != 12 || d.Chain == nil || *d.Chain != (store.ChainRef{Ordinal: 1, Start: 12, Tag: tag}) {
		t.Fatalf("rekey data %+v %v", d, err)
	}
	if _, err := store.ParseRekey(json.RawMessage(`{"next_seq":12,"key":"x"}`)); err == nil {
		t.Error("rekey data with an unknown field was read")
	}
}

// TestStoreWithoutItsChains: a key file past seq 1 with no log beside it is
// what deleting every segment leaves. The store records on, with headers
// and rekey entries that name no chain, and such a log does not verify.
func TestStoreWithoutItsChains(t *testing.T) {
	l := newRekeyLog(t)
	if err := seal.SaveState(l.path(store.KeyFileName), seal.State{Seq: 40, Key: seal.At(l.root, 40)}); err != nil {
		t.Fatal(err)
	}
	s, _ := l.open()
	l.appendEvents(s, 2)
	if err := s.Rekey(store.OfferNext(s, l.next)); err != nil {
		t.Fatal(err)
	}
	l.now = l.now.Add(day)
	l.appendEvents(s, 1)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	d := &dayLog{rekeyLog: l}
	var kinds []string
	for _, rec := range d.records() {
		switch rec.Body.Kind {
		case entry.KindSegmentHeader:
			h, err := store.ParseSegmentHeader(rec.Body.Data)
			if err != nil || h.Chain != nil || h.Earlier != nil {
				t.Fatalf("header %d: %s %v", rec.Body.Seq, rec.Body.Data, err)
			}
		case entry.KindRekey:
			if string(rec.Body.Data) != `{"next_seq":44}` {
				t.Fatalf("rekey entry: %s", rec.Body.Data)
			}
		}
		kinds = append(kinds, string(rec.Body.Kind))
	}
	// The chain a rekey starts gets a segment of its own, and so does the
	// next day.
	if strings.Join(kinds, ",") != "segment_header,event,event,rekey,segment_header,segment_header,event" {
		t.Fatalf("kinds %v", kinds)
	}
	rep := l.verify(l.root, l.next)
	if rep.OK() || rep.ChainBreakSeq != 40 || !strings.Contains(rep.ChainBreak, "the first entry of the log, does not name its key chain") {
		t.Fatalf("verify: %+v", rep)
	}
}

func prunedChains(rep verify.Report) []verify.PrunedRoot { return rep.PrunedRoots }

func TestPrunedLogStillVerifies(t *testing.T) {
	t.Run("within the first chain", func(t *testing.T) {
		d := sixDays(t)
		if removed := d.prune(d.midnight(1)); len(removed) != 1 {
			t.Fatalf("removed %v", removed)
		}
		d.close()
		rep := d.verify(d.keys...)
		if !rep.OK() || len(rep.UnusedRoots) != 0 || len(rep.PrunedRoots) != 0 || rep.FirstSeq != 5 || rep.FirstChain != d.refs(10, 20)[0] || len(rep.EarlierChains) != 0 {
			t.Fatalf("verify: %+v", rep)
		}
	})

	// past prunes the days before day n: with 3 the whole first chain and
	// the first rekey entry go, four segments, with 5 the second chain as
	// well, seven segments.
	past := func(t *testing.T, n int) *dayLog {
		t.Helper()
		d := sixDays(t)
		if removed := d.prune(d.midnight(n)); len(removed) != map[int]int{3: 4, 5: 7}[n] {
			t.Fatalf("removed %v", removed)
		}
		d.close()
		return d
	}

	t.Run("past one rekey with every key", func(t *testing.T) {
		d := past(t, 3)
		c := d.refs(10, 20)
		rep := d.verify(d.keys...)
		if !rep.OK() || len(rep.UnusedRoots) != 0 || !slices.Equal(prunedChains(rep), []verify.PrunedRoot{{Root: 0, Chain: 0}}) ||
			rep.FirstChain != c[1] || !slices.Equal(rep.EarlierChains, c[:1]) || rep.FirstSeq != 15 {
			t.Fatalf("verify: %+v", rep)
		}
		// The order of the keys and a second copy of one change nothing.
		rep = d.verify(d.keys[2], d.keys[0], d.keys[1], d.keys[0])
		if !rep.OK() || len(rep.UnusedRoots) != 0 || !slices.Equal(prunedChains(rep), []verify.PrunedRoot{{Root: 1, Chain: 0}, {Root: 3, Chain: 0}}) {
			t.Fatalf("verify with the keys in another order: %+v", rep)
		}
	})

	t.Run("past one rekey with the surviving chains' keys", func(t *testing.T) {
		d := past(t, 3)
		rep := d.verify(d.keys[1], d.keys[2])
		if !rep.OK() || len(rep.UnusedRoots) != 0 || len(rep.PrunedRoots) != 0 {
			t.Fatalf("verify: %+v", rep)
		}
	})

	t.Run("past two rekeys", func(t *testing.T) {
		d := past(t, 5)
		c := d.refs(10, 20)
		for name, tc := range map[string]struct {
			roots  []seal.Key
			pruned []verify.PrunedRoot
		}{
			"every key":             {d.keys, []verify.PrunedRoot{{Root: 0, Chain: 0}, {Root: 1, Chain: 1}}},
			"only the present key":  {d.keys[2:], nil},
			"one pruned chain's":    {[]seal.Key{d.keys[2], d.keys[1]}, []verify.PrunedRoot{{Root: 1, Chain: 1}}},
			"the other, and a copy": {[]seal.Key{d.keys[0], d.keys[2], d.keys[0]}, []verify.PrunedRoot{{Root: 0, Chain: 0}, {Root: 2, Chain: 0}}},
		} {
			rep := d.verify(tc.roots...)
			if !rep.OK() || len(rep.UnusedRoots) != 0 || !slices.Equal(prunedChains(rep), tc.pruned) || rep.FirstChain != c[2] || !slices.Equal(rep.EarlierChains, c[:2]) {
				t.Fatalf("%s: unused %v pruned %v: %+v", name, rep.UnusedRoots, rep.PrunedRoots, rep)
			}
		}
	})

	t.Run("a key of a present chain is still needed", func(t *testing.T) {
		d := past(t, 3)
		rep := d.verify(d.keys[0], d.keys[2])
		if rep.OK() || rep.MACUncheckedFrom == 0 || len(rep.UnusedRoots) != 0 || !slices.Equal(prunedChains(rep), []verify.PrunedRoot{{Root: 0, Chain: 0}}) {
			t.Fatalf("verify without the first present chain's key: %+v", rep)
		}
	})

	t.Run("a key of another log is not a pruned chain's", func(t *testing.T) {
		d := past(t, 3)
		rep := d.verify(d.keys[0], key(0x77), d.keys[1], d.keys[2])
		if !slices.Equal(rep.UnusedRoots, []int{1}) || !slices.Equal(prunedChains(rep), []verify.PrunedRoot{{Root: 0, Chain: 0}}) {
			t.Fatalf("with every key and one of another log: unused %v pruned %v", rep.UnusedRoots, rep.PrunedRoots)
		}
		// Not even in the place of the pruned chain's own key.
		rep = d.verify(key(0x77), d.keys[1], d.keys[2])
		if !slices.Equal(rep.UnusedRoots, []int{0}) || len(rep.PrunedRoots) != 0 {
			t.Fatalf("with a key of another log in place of the pruned chain's: unused %v pruned %v", rep.UnusedRoots, rep.PrunedRoots)
		}
	})

	t.Run("cut back", func(t *testing.T) {
		d := past(t, 3)
		// The newest two segments are the whole third chain; the rekey
		// entry that started it is the last entry left.
		segs := d.segments()
		for _, name := range segs[len(segs)-2:] {
			if err := os.Remove(d.path(name)); err != nil {
				t.Fatal(err)
			}
		}
		rep := d.verify(d.keys...)
		if !slices.Equal(rep.UnusedRoots, []int{2}) || !slices.Equal(prunedChains(rep), []verify.PrunedRoot{{Root: 0, Chain: 0}}) {
			t.Fatalf("every key: unused %v pruned %v, want the cut chain's key unmatched", rep.UnusedRoots, rep.PrunedRoots)
		}
		// The cut chain's key is not excused by a pruned chain whose key
		// was left out.
		rep = d.verify(d.keys[1], d.keys[2])
		if !slices.Equal(rep.UnusedRoots, []int{1}) || len(rep.PrunedRoots) != 0 {
			t.Fatalf("without the pruned chain's key: unused %v pruned %v", rep.UnusedRoots, rep.PrunedRoots)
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
		d := past(t, 3)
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
		// Without the header nothing says the first chain was pruned.
		if len(rep.PrunedRoots) != 0 || !slices.Contains(rep.UnusedRoots, 0) {
			t.Fatalf("unused %v pruned %v", rep.UnusedRoots, rep.PrunedRoots)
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
			// The rekey entry is followed by the new chain's header.
			second, _, _ := d.s.Last()
			second--
			d.add(2)
			d.nextDay()
			d.add(1)

			first := store.ChainRef{Ordinal: 0, Start: 1, Tag: store.ChainTag(l.root, 0)}
			// The chain that took effect is chain 1, as the lost one would
			// have been.
			took := store.ChainRef{Ordinal: 1, Start: second + 1, Tag: store.ChainTag(d.keys[1], 1)}
			var headers []store.SegmentHeader
			for _, rec := range d.records() {
				if rec.Body.Kind == entry.KindSegmentHeader {
					headers = append(headers, headerOf(t, rec))
				}
			}
			// The first header, the one the start after the lost rekey
			// wrote, two days' headers, then the header of the chain that
			// took effect and the last day's.
			if len(headers) != 6 {
				t.Fatalf("headers %+v", headers)
			}
			for i, h := range headers[:4] {
				if *h.Chain != first || len(h.Earlier) != 0 {
					t.Fatalf("header %d names chain %+v after %+v; the lost rekey started no chain", i, *h.Chain, h.Earlier)
				}
			}
			for _, h := range headers[4:] {
				if *h.Chain != took || !slices.Equal(h.Earlier, []store.ChainRef{first}) {
					t.Fatalf("header after the rekey that took effect: %+v after %+v", *h.Chain, h.Earlier)
				}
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
			if !rep.OK() || rep.RekeyNotInEffect != 0 || len(rep.UnusedRoots) != 0 || rep.FirstChain != first {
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

// TestPruneLeavesAHeaderThatNamesItsChainFirst: a segment whose header
// names no chain cannot become the first of the log, because verify would
// not know which key seals it. It goes together with the segments before it
// once the segment after it can be first.
func TestPruneLeavesAHeaderThatNamesItsChainFirst(t *testing.T) {
	d := sixDays(t)
	segs := d.segments()
	// The second day's header is replaced by one that names no chain.
	raw, err := os.ReadFile(d.path(segs[1]))
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(raw), "\n")
	bare := sealedLine(t, entry.Body{Seq: 5, TS: "2026-12-20T10:00:00.000000000Z", Kind: entry.KindSegmentHeader, Data: json.RawMessage(`{"prev_segment":"` + segs[0] + `"}`)})
	if err := os.WriteFile(d.path(segs[1]), []byte(bare+rest), 0o600); err != nil {
		t.Fatal(err)
	}
	plan, err := store.PlanPrune(context.Background(), d.dir, d.midnight(1))
	if err != nil || len(plan.Segments) != 0 {
		t.Fatalf("plan that would leave the bare header first: %+v %v", plan, err)
	}
	plan, err = store.PlanPrune(context.Background(), d.dir, d.midnight(2))
	if err != nil || len(plan.Segments) != 2 {
		t.Fatalf("plan that takes the bare header along: %+v %v", plan, err)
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
	if !errors.Is(err, store.ErrUndatable) || !strings.Contains(err.Error(), "segment "+segs[1]+" holds no entry with a seq and a time, so its age is not known; it and the segments after it were not pruned") {
		t.Fatalf("Prune: %v", err)
	}
	// The first segment cannot go alone either: the damaged one after it
	// has no header to start the log with.
	if len(removed) != 0 || len(d.segments()) != 8 {
		t.Fatalf("removed %v", removed)
	}
	d.close()
}

// TestPruneRemovesNothingUntilItsEntryIsOnDisk: when the prune entry cannot
// be synced, no segment is removed. Otherwise a power loss could leave a
// log that lost its oldest segments with nothing on record to say so.
func TestPruneRemovesNothingUntilItsEntryIsOnDisk(t *testing.T) {
	d := sixDays(t)
	before := d.segments()
	boom := errors.New("injected: sync failed")
	failing := true
	store.SetDatasync(d.s, func(*os.File) error {
		if failing {
			return boom
		}
		return nil
	})
	removed, err := d.s.Prune(d.midnight(2))
	if !errors.Is(err, boom) || !strings.Contains(err.Error(), "is written but not synced, so nothing was removed") {
		t.Fatalf("Prune with a failing sync: %v", err)
	}
	if len(removed) != 0 || !slices.Equal(d.segments(), before) {
		t.Fatalf("removed %v, segments left %v", removed, d.segments())
	}
	plan, err := store.PlanPrune(context.Background(), d.dir, d.midnight(2))
	if err != nil || len(plan.Segments) != 2 {
		t.Fatalf("plan: %+v %v", plan, err)
	}
	if err := d.s.RecordPrune(plan); !errors.Is(err, boom) {
		t.Fatalf("RecordPrune with a failing sync: %v", err)
	}
	// Once the disk takes it, the next prune removes them.
	failing = false
	if removed := d.prune(d.midnight(2)); !slices.Equal(removed, before[:2]) {
		t.Fatalf("removed %v after the sync works again", removed)
	}
	d.close()
}
