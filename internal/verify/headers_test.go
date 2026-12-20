package verify

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/keytest"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
)

func ref(root seal.Key, ordinal, start uint64) store.ChainRef {
	return store.ChainRef{Ordinal: ordinal, Start: start, Tag: store.ChainTag(root, ordinal)}
}

// headerData is the data of a segment header that names chain after the
// chains of earlier.
func headerData(t *testing.T, chain store.ChainRef, earlier ...store.ChainRef) string {
	t.Helper()
	b, err := json.Marshal(store.SegmentHeader{PrevSegment: "gone.jsonl", Chain: &chain, Earlier: earlier})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// header appends a segment header entry with the given data, as someone
// who holds the current key can.
func (l *testLog) header(data string) entry.Body {
	l.t.Helper()
	b, err := l.s.Append(store.Draft{Kind: entry.KindSegmentHeader, Data: json.RawMessage(data)})
	if err != nil {
		l.t.Fatal(err)
	}
	l.clk.Advance(time.Second)
	return b
}

func (l *testLog) nextDay() { l.clk.Advance(24 * time.Hour) }

// forged is a log written line by line, without the store: what someone
// who holds a key state can leave in an empty directory.
type forged struct {
	t    *testing.T
	dir  string
	name string
	seq  uint64
	key  seal.Key
	prev string
	now  time.Time
	buf  []byte
}

// forgeLog starts a log whose first entry has seq and is sealed with key.
func forgeLog(t *testing.T, seq uint64, key seal.Key) *forged {
	t.Helper()
	return &forged{
		t: t, dir: t.TempDir(), name: fmt.Sprintf("20261219-%012d.jsonl", seq),
		seq: seq, key: key, now: time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC),
	}
}

// add writes one entry and ratchets the key, or takes next as the key of
// the entry after it.
func (f *forged) add(kind entry.Kind, data string, next ...seal.Key) uint64 {
	f.t.Helper()
	body := entry.Body{Seq: f.seq, TS: f.now.Format("2006-01-02T15:04:05.000000000Z07:00"), Prev: f.prev, Kind: kind}
	if data != "" {
		body.Data = json.RawMessage(data)
	}
	line, err := entry.Seal(body, f.key)
	if err != nil {
		f.t.Fatal(err)
	}
	f.buf = append(append(f.buf, line.Encode()...), '\n')
	f.prev, f.key = line.Hash, seal.Next(f.key)
	if len(next) > 0 {
		f.key = next[0]
	}
	f.seq++
	f.now = f.now.Add(time.Second)
	if err := os.WriteFile(filepath.Join(f.dir, f.name), f.buf, 0o600); err != nil {
		f.t.Fatal(err)
	}
	return body.Seq
}

// pruned appends the prune entry that accounts for a log whose first header
// names gone.jsonl before it, as headerData makes them: retention leaves
// one, and so does a forger who holds a key state.
func (f *forged) pruned() uint64 {
	f.t.Helper()
	return f.add(entry.KindPrune, asJSON(f.t, store.PruneData{
		Cutoff:   "2026-12-01T00:00:00.000000000Z",
		Segments: []store.PrunedSegment{{Name: "gone.jsonl", FirstSeq: 1, LastSeq: 1}},
	}))
}

func (f *forged) verify(roots ...seal.Key) Report {
	f.t.Helper()
	r, err := Run(Options{Dir: f.dir, Roots: keytest.Held(f.dir, roots...), Now: func() time.Time { return f.now }})
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

func prunedOf(r Report) string { return fmt.Sprint(r.PrunedRoots) }

// TestFirstHeaderNamesTheChainTheLogStartsIn: a log pruned past a rekey
// starts with a header at seq 50 in chain 1, which started at seq 40.
func TestFirstHeaderNamesTheChainTheLogStartsIn(t *testing.T) {
	first, second := testRoot(0x11), testRoot(0x22)
	c0, c1 := ref(first, 0, 1), ref(second, 1, 40)
	f := forgeLog(t, 50, seal.At(second, 11))
	f.add(entry.KindSegmentHeader, headerData(t, c1, c0))
	f.add(entry.KindHeartbeat, "")
	f.pruned()

	r := f.verify(second)
	if !r.OK() || r.FirstSeq != 50 || r.FirstChain != c1 || !slices.Equal(r.EarlierChains, []store.ChainRef{c0}) || len(r.UnusedRoots) != 0 || len(r.PrunedRoots) != 0 {
		t.Fatalf("verify with the chain's key: %+v", r)
	}
	assertChains(t, r, KeyChain{Start: 50, End: 52, State: ChainVerified})

	// The ratchet costs the distance from the chain's start, not from seq 1.
	if r, err := Run(Options{Dir: f.dir, Roots: []seal.Root{{Key: second, Chain: 1}}, MaxRatchet: 10}); err != nil || !r.OK() {
		t.Fatalf("budget of the distance from the chain's start: %+v %v", r, err)
	}
	if r, err := Run(Options{Dir: f.dir, Roots: []seal.Root{{Key: second, Chain: 1}}, MaxRatchet: 9}); err != nil || r.OK() || r.MACBudgetExhaustedAt != 50 {
		t.Fatalf("one step short: %+v %v", r, err)
	}

	// The pruned chain's key is known by its tag, and no other key is.
	if r := f.verify(first, second); !r.OK() || len(r.UnusedRoots) != 0 || prunedOf(r) != "[{0 0}]" {
		t.Fatalf("verify with the pruned chain's key: %+v", r)
	}
	if r := f.verify(testRoot(0x33), second, first); !slices.Equal(r.UnusedRoots, []int{0}) || prunedOf(r) != "[{2 0}]" {
		t.Fatalf("a key of another log beside the pruned chain's: unused %v pruned %v", r.UnusedRoots, r.PrunedRoots)
	}
	if r := f.verify(testRoot(0x33), second); !slices.Equal(r.UnusedRoots, []int{0}) || len(r.PrunedRoots) != 0 {
		t.Fatalf("a key of another log in place of the pruned chain's: unused %v pruned %v", r.UnusedRoots, r.PrunedRoots)
	}
	// The pruned chain's key is known as such even when the run fails for
	// want of the present chain's key, and when the ratchet budget runs
	// out: the tag needs neither.
	if r := f.verify(first); r.OK() || len(r.UnusedRoots) != 0 || prunedOf(r) != "[{0 0}]" {
		t.Fatalf("verify with only the pruned chain's key: %+v", r)
	}
	if r, err := Run(Options{Dir: f.dir, Roots: seal.Roots(first, testRoot(0x33), second), MaxRatchet: 9}); err != nil || r.OK() || r.MACBudgetExhaustedAt != 50 ||
		!slices.Equal(r.UnusedRoots, []int{1, 2}) || prunedOf(r) != "[{0 0}]" {
		t.Fatalf("with the budget exhausted: %+v %v", r, err)
	}
	// A key that seals the chain the log starts in is that chain's key
	// only: it is not also taken for a pruned chain's.
	if r := f.verify(second, second); !r.OK() || len(r.UnusedRoots) != 0 || len(r.PrunedRoots) != 0 {
		t.Fatalf("the present chain's key twice: %+v", r)
	}
}

func TestUnusableFirstHeaderIsABreak(t *testing.T) {
	first, second := testRoot(0x11), testRoot(0x22)
	c0, c1 := ref(first, 0, 1), ref(second, 1, 40)
	tag := c1.Tag
	for name, tc := range map[string]struct {
		data, want string
	}{
		"start after the header":  {headerData(t, ref(second, 1, 51), c0), "names seq 51 as the start of its key chain, which is not at or before it"},
		"start zero":              {headerData(t, ref(second, 0, 0)), "names key chain 0 starting at seq 0: chain 0, and only it, starts at seq 1"},
		"chain 0 not at seq 1":    {headerData(t, ref(second, 0, 40)), "chain 0, and only it, starts at seq 1"},
		"later chain at seq 1":    {headerData(t, ref(second, 1, 1), c0), "chain 0, and only it, starts at seq 1"},
		"no chain before chain 1": {headerData(t, c1), "names key chain 1 but lists 0 chains before it"},
		"a chain too many before": {headerData(t, c1, c0, ref(first, 1, 20)), "names key chain 1 but lists 2 chains before it"},
		"chains out of order":     {headerData(t, ref(second, 2, 40), ref(first, 1, 20), c0), "lists key chain 1 where chain 0 belongs"},
		"a chain listed twice":    {headerData(t, ref(second, 2, 40), c0, c0), "lists key chain 0 as starting at seq 1, which is not before the start of the chain after it, seq 1"},
		"starts not increasing":   {headerData(t, ref(second, 3, 40), c0, ref(first, 1, 30), ref(first, 2, 30)), "lists key chain 1 as starting at seq 30, which is not before the start of the chain after it, seq 30"},
		"a start past its own":    {headerData(t, ref(second, 2, 40), c0, ref(first, 1, 40)), "lists key chain 1 as starting at seq 40, which is not before the start of the chain after it, seq 40"},
		"a tag that is no tag":    {`{"prev_segment":"a","chain":{"ordinal":1,"start":40,"tag":"abc"},"earlier":[` + asJSON(t, c0) + `]}`, "gives key chain 1 a tag that is not 64 hex digits"},
		"an earlier tag in capitals": {`{"prev_segment":"a","chain":` + asJSON(t, c1) + `,"earlier":[{"ordinal":0,"start":1,"tag":"` + strings.ToUpper(c0.Tag) + `"}]}`,
			"lists a chain before its own that gives key chain 0 a tag that is not 64 hex digits"},
		"no chain":           {`{"prev_segment":"a"}`, "the first entry of the log, does not name its key chain"},
		"not an object":      {`[1]`, "cannot be read, so the key chain the log starts in is not known"},
		"the fields of old":  {`{"prev_segment":"a","chain_start":40,"chain":1}`, "cannot be read"},
		"an unknown field":   {`{"prev_segment":"a","chain":{"ordinal":1,"start":40,"tag":"` + tag + `","x":1}}`, "cannot be read"},
		"a negative ordinal": {`{"prev_segment":"a","chain":{"ordinal":-1,"start":40,"tag":"` + tag + `"}}`, "cannot be read"},
	} {
		t.Run(name, func(t *testing.T) {
			f := forgeLog(t, 50, seal.At(second, 11))
			f.add(entry.KindSegmentHeader, tc.data)
			f.add(entry.KindHeartbeat, "")
			for _, roots := range [][]seal.Key{nil, {second, first}} {
				r := f.verify(roots...)
				if r.OK() || r.ChainOK || r.ChainBreakSeq != 50 || !strings.Contains(r.ChainBreak, tc.want) {
					t.Fatalf("with %d keys: break %q at %d, want one that says %q", len(roots), r.ChainBreak, r.ChainBreakSeq, tc.want)
				}
				if r.FirstChain != (store.ChainRef{}) || len(r.EarlierChains) != 0 || len(r.PrunedRoots) != 0 {
					t.Fatalf("an unusable header was used: %+v", r)
				}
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

func TestLogThatDoesNotStartWithAHeaderIsABreak(t *testing.T) {
	root := testRoot(0x11)
	for _, seq := range []uint64{1, 9} {
		f := forgeLog(t, seq, seal.At(root, seq))
		f.add(entry.KindHeartbeat, "")
		f.add(entry.KindHeartbeat, "")
		for _, roots := range [][]seal.Key{nil, {root}} {
			r := f.verify(roots...)
			want := fmt.Sprintf("the log starts at seq %d in %s with an entry that is not a segment header", seq, f.name)
			if r.OK() || r.ChainBreakSeq != seq || !strings.Contains(r.ChainBreak, want) {
				t.Fatalf("start at seq %d with %d keys: %+v", seq, len(roots), r)
			}
		}
	}
}

// TestStaleKeyStateCannotPassForThePresent: someone copied the key file
// while chain 1 was in force, at seq 9. The log was rekeyed after that, so
// the copy seals nothing the daemon wrote since. They delete every segment
// and write a log of their own from seq 9 on, in chain 1, whose tags they
// read from the real log before they deleted it. With every key given, the
// key of chain 2 must not find a place.
func TestStaleKeyStateCannotPassForThePresent(t *testing.T) {
	k0, k1, k2 := testRoot(0x11), testRoot(0x22), testRoot(0x33)
	// The real log: chain 1 started at seq 5 and chain 2 at seq 14.
	c0, c1, c2 := ref(k0, 0, 1), ref(k1, 1, 5), ref(k2, 2, 14)
	stolen := seal.At(k1, 5) // the key of seq 9
	all := []seal.Key{k0, k1, k2}
	for name, tc := range map[string]struct {
		data string
		// want is in the chain break, or empty when the header itself
		// holds and the leftover key gives the cut away.
		want string
	}{
		"the header as it was":           {headerData(t, c1, c0), ""},
		"the ordinal raised by one":      {headerData(t, store.ChainRef{Ordinal: 2, Start: 5, Tag: c1.Tag}, c0, store.ChainRef{Ordinal: 1, Start: 3, Tag: c1.Tag}), "key number 2 verifies the entries from seq 9 on, but it is not the key of chain 2, which the log says they are in"},
		"chain 2's ordinal and tag":      {headerData(t, store.ChainRef{Ordinal: 2, Start: 5, Tag: c2.Tag}, c0, c1), "lists key chain 1 as starting at seq 5, which is not before the start of the chain after it, seq 5"},
		"chain 2's own name":             {headerData(t, c2, c0, c1), "names seq 14 as the start of its key chain, which is not at or before it"},
		"chain 2 among the pruned":       {headerData(t, c1, c0, c2), "names key chain 1 but lists 2 chains before it"},
		"chain 2 in place of chain 0":    {headerData(t, c1, c2), "lists key chain 2 where chain 0 belongs: the chains before its own must be chains 0 to 0 in order"},
		"chain 2 as chain 0":             {headerData(t, c1, store.ChainRef{Ordinal: 0, Start: 1, Tag: c2.Tag}), ""},
		"as chain 3 after chains 0 to 2": {headerData(t, store.ChainRef{Ordinal: 3, Start: 5, Tag: c1.Tag}, c0, store.ChainRef{Ordinal: 1, Start: 2, Tag: c1.Tag}, c2), "lists key chain 2 as starting at seq 14, which is not before the start of the chain after it, seq 5"},
		"as chain 3 with chain 2 moved":  {headerData(t, store.ChainRef{Ordinal: 3, Start: 5, Tag: c1.Tag}, c0, store.ChainRef{Ordinal: 1, Start: 2, Tag: c1.Tag}, store.ChainRef{Ordinal: 2, Start: 4, Tag: c2.Tag}), "key number 2 verifies the entries from seq 9 on, but it is not the key of chain 3, which the log says they are in"},
	} {
		t.Run(name, func(t *testing.T) {
			f := forgeLog(t, 9, stolen)
			f.add(entry.KindSegmentHeader, tc.data)
			f.add(entry.KindHeartbeat, "")
			f.pruned()
			r := f.verify(all...)
			// Chain 2's key seals nothing here. It finds a place only as
			// the pruned chain 2 it is, which takes a present chain of a
			// higher ordinal, and for that ordinal the stolen state has no
			// tag: a tag is of a root and an ordinal together. Listed
			// under another ordinal its tag matches nothing.
			if name == "as chain 3 with chain 2 moved" {
				if r.OK() || !strings.Contains(prunedOf(r), "{2 ") {
					t.Fatalf("chain 2 listed as pruned under its own ordinal: OK %v, pruned %v", r.OK(), r.PrunedRoots)
				}
			} else if !slices.Contains(r.UnusedRoots, 2) || strings.Contains(prunedOf(r), "{2 ") {
				t.Fatalf("the key of the chain that was cut: unused %v pruned %v", r.UnusedRoots, r.PrunedRoots)
			}
			// With a header that can be read, the stolen key verifies the
			// entries it sealed: only the tags give the forgery away.
			if r.FirstChain.Start == 5 && (r.BadMACCount != 0 || r.MACUncheckedFrom != 0) {
				t.Fatalf("the stolen key does not verify its own entries: %+v", r)
			}
			if tc.want == "" {
				if !r.OK() {
					t.Fatalf("break %q", r.ChainBreak)
				}
				return
			}
			if r.OK() || !strings.Contains(strings.Join(reasons(r), "\n"), tc.want) {
				t.Fatalf("breaks %q, want one that says %q", reasons(r), tc.want)
			}
		})
	}
}

func reasons(r Report) []string {
	out := make([]string, len(r.Breaks))
	for i, b := range r.Breaks {
		out[i] = b.Reason
	}
	return out
}

// TestHeaderThatMisnamesItsChainIsABreak: whoever holds the current key
// can append a segment header, and one that does not fit the headers and
// rekey entries before it is reported without any key.
func TestHeaderThatMisnamesItsChainIsABreak(t *testing.T) {
	r2 := testRoot(0x22)
	// The log is: the first header, two events, a day's header at seq 4, an
	// event, a rekey at seq 6, the header of chain 1 in its own segment at
	// seq 7, an event, then the header under test at seq 9.
	root := testRoot(0x11)
	c0, c1 := ref(root, 0, 1), ref(r2, 1, 7)
	other := ref(testRoot(0x44), 1, 7)
	for name, tc := range map[string]struct {
		data, want string
	}{
		"the chain the log is in":   {headerData(t, c1, c0), ""},
		"another tag for its chain": {headerData(t, other, c0), "names key chain 1 starting at seq 7, which is neither the chain of the segment header before it nor one a rekey entry since then started"},
		"another start":             {headerData(t, ref(r2, 1, 6), c0), "neither the chain of the segment header before it nor one a rekey entry since then started"},
		"a chain further on":        {headerData(t, ref(r2, 2, 7), c0, ref(r2, 1, 3)), "names key chain 2 starting at seq 7, which is neither"},
		"another tag for chain 0":   {headerData(t, c1, ref(testRoot(0x44), 0, 1)), "lists other chains before its own than the segment header before it, for the same chain"},
		// The chain a rekey starts begins with its own header, so a later
		// header that names the chain before fits nothing.
		"the chain before the rekey": {headerData(t, c0), "names key chain 0 starting at seq 1, which is neither the chain of the segment header before it nor one a rekey entry since then started"},
		"start after itself":         {headerData(t, ref(r2, 1, 10), c0), "names seq 10 as the start of its key chain, which is not at or before it"},
		"no chain named":             {`{"prev_segment":"a"}`, "the segment header at seq 9 in 20261220-000000000007.jsonl does not name its key chain"},
		"not a header's data":        {`"x"`, "the segment header at seq 9 in 20261220-000000000007.jsonl cannot be read"},
	} {
		t.Run(name, func(t *testing.T) {
			l := newLog(t, 0)
			l.events(2)
			l.nextDay()
			l.events(1)
			l.rekey(r2)
			l.events(1)
			if b := l.header(tc.data); b.Seq != 9 {
				t.Fatalf("header at seq %d", b.Seq)
			}
			l.events(1)
			l.close()
			r, err := Run(Options{Dir: l.dir, Now: l.clk.Now})
			if err != nil {
				t.Fatal(err)
			}
			if tc.want == "" {
				if !r.OK() {
					t.Fatalf("a header that fits is a break: %q", r.ChainBreak)
				}
				return
			}
			if r.OK() || r.BreakCount != 1 || r.ChainBreakSeq != 9 || !strings.Contains(r.ChainBreak, tc.want) {
				t.Fatalf("break %q at %d (%d breaks), want one that says %q", r.ChainBreak, r.ChainBreakSeq, r.BreakCount, tc.want)
			}
		})
	}

	// For the same chain the list before it must stay as it was.
	t.Run("a list that changes", func(t *testing.T) {
		l := newLog(t, 0)
		l.events(1)
		l.rekey(r2)
		l.nextDay()
		l.events(1)
		seq, _, _ := l.s.Last()
		// The day's header at seq-1 names chain 1 after chain 0.
		b := l.header(headerData(t, ref(r2, 1, 4), ref(testRoot(0x44), 0, 1)))
		l.close()
		r := l.verify()
		if seq != 6 || b.Seq != 7 || r.OK() || r.ChainBreakSeq != b.Seq || !strings.Contains(r.ChainBreak, "lists other chains before its own than the segment header before it, for the same chain") {
			t.Fatalf("break %q at %d", r.ChainBreak, r.ChainBreakSeq)
		}
	})

	// A header whose tag was edited where it lies fails by its hash.
	t.Run("a tag edited in the file", func(t *testing.T) {
		l := newLog(t, 0)
		l.events(1)
		l.nextDay()
		l.events(1)
		l.close()
		segs, err := store.ListSegments(l.dir)
		if err != nil || len(segs) != 2 {
			t.Fatalf("segments %v %v", segs, err)
		}
		path := filepath.Join(l.dir, segs[1].Name)
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		edited := strings.Replace(string(raw), c0.Tag, other.Tag, 1)
		if edited == string(raw) {
			t.Fatal("the test did not find the tag")
		}
		if err := os.WriteFile(path, []byte(edited), 0o600); err != nil {
			t.Fatal(err)
		}
		r := l.verify(l.root)
		if r.OK() || r.ChainBreakSeq != 3 || !strings.Contains(strings.Join(reasons(r), "\n"), "entry 3 in "+segs[1].Name+" does not match its hash") {
			t.Fatalf("breaks %q", reasons(r))
		}
	})
}

// TestRekeyEntryThatMisnamesItsChainIsABreak: a rekey entry names the
// chain it starts, which must be the next one, starting right after it.
func TestRekeyEntryThatMisnamesItsChainIsABreak(t *testing.T) {
	root, r2 := testRoot(0x11), testRoot(0x22)
	// The first header at seq 1, an event, the rekey entry under test at
	// seq 3, written by hand: the key does not change.
	for name, tc := range map[string]struct {
		data, want string
	}{
		"no chain":           {`{"next_seq":4}`, "the rekey entry at seq 3 in 20261219-000000000001.jsonl does not name the key chain it starts"},
		"not rekey data":     {`{"next":4}`, "the rekey entry at seq 3 in 20261219-000000000001.jsonl cannot be read"},
		"a start further on": {asJSON(t, store.RekeyData{NextSeq: 4, Chain: ptr(ref(r2, 1, 5))}), "names seq 5 as the start of the chain it starts, which is not the seq after it"},
		"another next seq":   {asJSON(t, store.RekeyData{NextSeq: 5, Chain: ptr(ref(r2, 1, 4))}), "names seq 4 as the start of the chain it starts, which is not the seq after it"},
		"chain 0 again":      {asJSON(t, store.RekeyData{NextSeq: 4, Chain: ptr(store.ChainRef{Ordinal: 0, Start: 4, Tag: ref(r2, 0, 4).Tag})}), "chain 0, and only it, starts at seq 1"},
		"a chain skipped":    {asJSON(t, store.RekeyData{NextSeq: 4, Chain: ptr(ref(r2, 2, 4))}), "names key chain 2, which does not follow chain 0 of the segment header before it"},
		"a tag that is none": {`{"next_seq":4,"chain":{"ordinal":1,"start":4,"tag":"zz"}}`, "gives key chain 1 a tag that is not 64 hex digits"},
	} {
		t.Run(name, func(t *testing.T) {
			f := forgeLog(t, 1, seal.Start(root))
			f.add(entry.KindSegmentHeader, asJSON(t, store.SegmentHeader{Chain: ptr(ref(root, 0, 1))}))
			f.add(entry.KindHeartbeat, "")
			f.add(entry.KindRekey, tc.data)
			f.add(entry.KindHeartbeat, "")
			r := f.verify()
			if r.OK() || r.BreakCount != 1 || r.ChainBreakSeq != 3 || !strings.Contains(r.ChainBreak, tc.want) {
				t.Fatalf("break %q at %d (%d breaks), want one that says %q", r.ChainBreak, r.ChainBreakSeq, r.BreakCount, tc.want)
			}
		})
	}
}

func ptr[T any](v T) *T { return &v }

// TestChainsAreCheckedAgainstTheKeysThatSealThem: with the keys, every
// chain the log holds must carry the tag of the key that verifies it, and
// every header must name the chain of the key that seals it.
func TestChainsAreCheckedAgainstTheKeysThatSealThem(t *testing.T) {
	root, r2 := testRoot(0x11), testRoot(0x22)
	c0 := ref(root, 0, 1)

	// rekeyed is: the first header, an event, a rekey entry at seq 3 that
	// names chain as the one it starts, and two entries sealed by r2.
	rekeyed := func(t *testing.T, first, chain store.ChainRef) *forged {
		t.Helper()
		f := forgeLog(t, 1, seal.Start(root))
		f.add(entry.KindSegmentHeader, asJSON(t, store.SegmentHeader{Chain: &first}))
		f.add(entry.KindHeartbeat, "")
		f.add(entry.KindRekey, asJSON(t, store.RekeyData{NextSeq: 4, Chain: &chain}), seal.Start(r2))
		f.add(entry.KindHeartbeat, "")
		f.add(entry.KindHeartbeat, "")
		return f
	}

	t.Run("the tags of the keys", func(t *testing.T) {
		f := rekeyed(t, c0, ref(r2, 1, 4))
		if r := f.verify(root, r2); !r.OK() || len(r.UnusedRoots) != 0 {
			t.Fatalf("an honest log: %+v", r)
		}
	})

	t.Run("a rekey entry with the tag of another key", func(t *testing.T) {
		f := rekeyed(t, c0, ref(testRoot(0x44), 1, 4))
		if r := f.verify(); !r.OK() {
			t.Fatalf("without keys the tag cannot be told: %q", r.ChainBreak)
		}
		r := f.verify(root, r2)
		if r.OK() || r.ChainBreakSeq != 4 || !strings.Contains(r.ChainBreak, "key number 2 verifies the entries from seq 4 on, but it is not the key of chain 1, which the log says they are in: the chain's tag does not come from that key") {
			t.Fatalf("break %q at %d", r.ChainBreak, r.ChainBreakSeq)
		}
	})

	t.Run("a first header with the tag of another key", func(t *testing.T) {
		f := rekeyed(t, ref(testRoot(0x44), 0, 1), ref(r2, 1, 4))
		r := f.verify(r2, root)
		if r.OK() || r.ChainBreakSeq != 1 || !strings.Contains(r.ChainBreak, "key number 2 verifies the entries from seq 1 on, but it is not the key of chain 0, which the log says they are in") {
			t.Fatalf("break %q at %d", r.ChainBreak, r.ChainBreakSeq)
		}
	})

	// The two headers the key-less check cannot tell apart, after a rekey
	// that took effect and after one whose key was lost.
	build := func(t *testing.T, lost bool, data func(rekey uint64) string) (*testLog, uint64) {
		t.Helper()
		l := newLog(t, 0)
		l.events(2)
		rekey := uint64(4)
		if lost {
			if seq := l.lostRekey(); seq != rekey {
				t.Fatalf("rekey at seq %d", seq)
			}
		} else {
			l.rekey(r2)
		}
		l.events(1)
		b := l.header(data(rekey))
		l.events(1)
		l.close()
		return l, b.Seq
	}
	before := func(uint64) string { return headerData(t, c0) }
	after := func(key seal.Key) func(uint64) string {
		return func(rekey uint64) string { return headerData(t, ref(key, 1, rekey+1), c0) }
	}

	t.Run("a rekey that took effect", func(t *testing.T) {
		l, _ := build(t, false, after(r2))
		if r := l.verify(l.root, r2); !r.OK() {
			t.Fatalf("the header of the new chain is a break: %q", r.ChainBreak)
		}
		// A header that names the chain before the rekey fits neither the
		// new chain's own header, which comes right after the rekey entry,
		// nor the key that seals it.
		l, seq := build(t, false, before)
		if r := l.verify(); r.OK() || r.ChainBreakSeq != seq {
			t.Fatalf("without keys: break %q at %d", r.ChainBreak, r.ChainBreakSeq)
		}
		r := l.verify(l.root, r2)
		if r.OK() || !strings.Contains(strings.Join(reasons(r), "\n"), "names key chain 0 starting at seq 1, but the key that seals it is that of chain 1 starting at seq 5") {
			t.Fatalf("breaks %q", reasons(r))
		}
	})

	t.Run("a rekey whose key was lost", func(t *testing.T) {
		l, _ := build(t, true, before)
		if r := l.verify(l.root); !r.OK() || r.RekeyNotInEffect != 4 {
			t.Fatalf("the header of the chain still in force is a break: %+v", r)
		}
		// The start that found the rekey without its key wrote a header
		// that names chain 0 after it, so a later header that names the
		// lost chain fits nothing, with or without the keys.
		l, seq := build(t, true, after(testRoot(0xEE)))
		if r := l.verify(); r.OK() || r.ChainBreakSeq != seq || !strings.Contains(r.ChainBreak, "names key chain 1 starting at seq 5, which is neither the chain of the segment header before it nor one a rekey entry since then started") {
			t.Fatalf("without keys: break %q at %d", r.ChainBreak, r.ChainBreakSeq)
		}
		r := l.verify(l.root)
		if r.OK() || !strings.Contains(strings.Join(reasons(r), "\n"), "names key chain 1 starting at seq 5, but the key that seals it is that of chain 0 starting at seq 1") {
			t.Fatalf("breaks %q", reasons(r))
		}
	})

	t.Run("a header with another tag for the right chain", func(t *testing.T) {
		l, seq := build(t, false, after(testRoot(0x44)))
		r := l.verify(l.root, r2)
		if r.OK() || r.ChainBreakSeq != seq || !strings.Contains(strings.Join(reasons(r), "\n"), "but the key that seals it is that of chain 1 starting at seq 5, with another tag") {
			t.Fatalf("breaks %q", reasons(r))
		}
	})

	// A rekey whose key was lost is not counted: the rekey that takes
	// effect after it starts chain 1 as well.
	t.Run("a lost rekey is not counted", func(t *testing.T) {
		l, r3, second := lostKeyLog(t, nil)
		r := l.verify(l.root, r3)
		if !r.OK() || r.RekeyNotInEffect == 0 {
			t.Fatalf("verify: %+v", r)
		}
		var named []uint64
		for _, rec := range records(t, l.dir) {
			if rec.Body.Kind == entry.KindRekey {
				d, err := store.ParseRekey(rec.Body.Data)
				if err != nil || d.Chain == nil {
					t.Fatalf("rekey entry %d: %s", rec.Body.Seq, rec.Body.Data)
				}
				named = append(named, d.Chain.Ordinal)
			}
		}
		if !slices.Equal(named, []uint64{1, 1}) || second == 0 {
			t.Fatalf("the rekey entries name the chains %v, want chain 1 twice", named)
		}
	})
}

// TestSealStartStateCannotRelabelOrHide: someone read a chain's seal start
// state from the disk, where it lies between init and the daemon's first
// start, or in the files of a rekey until the new chain's header is
// written. It seals that chain from its start, as any key state seals what
// comes after it. It computes no tag: the tag key is another derivation of
// the root, which is in no file. So the chain cannot be given another name,
// and with every key supplied a later chain cannot be hidden.
func TestSealStartStateCannotRelabelOrHide(t *testing.T) {
	k0, k1, k2 := testRoot(0x11), testRoot(0x22), testRoot(0x33)
	// The real log: chain 1 started at seq 5 and chain 2 at seq 14.
	c0, c1, c2 := ref(k0, 0, 1), ref(k1, 1, 5), ref(k2, 2, 14)
	all := []seal.Key{k0, k1, k2}
	s0, s1 := seal.Start(k0), seal.Start(k1)
	if s1 == k1 || s0 == k0 {
		t.Fatal("the seal start state is the root")
	}
	// What the holder of a start state can put where a tag belongs.
	guess := func(state seal.Key, ordinal, start uint64) store.ChainRef {
		return store.ChainRef{Ordinal: ordinal, Start: start, Tag: seal.ChainTag(state, ordinal)}
	}
	relabel := func(tag string) store.ChainRef { return store.ChainRef{Ordinal: 3, Start: 40, Tag: tag} }

	for name, tc := range map[string]struct {
		state seal.Key
		seq   uint64
		data  string
		// want is in a chain break; empty when the forged log holds up as
		// far as it goes and the leftover keys give it away.
		want string
		// passesFor are the keys of someone the forgery passes for: who
		// holds no key of a later chain.
		passesFor []seal.Key
	}{
		// The reviewer's r1 and r2: the present chain relabelled as chain
		// 3, above every real start, with the real chains listed as pruned.
		"r1, chain 1's state as chain 3, tag made with the state": {s1, 40, headerData(t, guess(s1, 3, 40), c0, c1, c2),
			"key number 2 verifies the entries from seq 40 on, but it is not the key of chain 3, which the log says they are in", nil},
		"r1, with chain 1's own tag":      {s1, 40, headerData(t, relabel(c1.Tag), c0, c1, c2), "but it is not the key of chain 3, which the log says they are in", nil},
		"r1, with chain 2's tag":          {s1, 40, headerData(t, relabel(c2.Tag), c0, c1, c2), "but it is not the key of chain 3, which the log says they are in", nil},
		"r1, tag made with a ratchet key": {s1, 40, headerData(t, guess(seal.Next(s1), 3, 40), c0, c1, c2), "but it is not the key of chain 3, which the log says they are in", nil},
		"r2, chain 0's state as chain 3":  {s0, 40, headerData(t, guess(s0, 3, 40), c0, c1, c2), "key number 1 verifies the entries from seq 40 on, but it is not the key of chain 3, which the log says they are in", nil},
		"r2, with chain 0's own tag":      {s0, 40, headerData(t, relabel(c0.Tag), c0, c1, c2), "but it is not the key of chain 3, which the log says they are in", nil},
		// Another start for the chain's own ordinal. The start is not under
		// the tag, so this holds as far as it goes, like the rewrite under
		// the true start below: the key of the chain it hides is left over.
		"chain 1 moved to seq 40": {s1, 40, headerData(t, store.ChainRef{Ordinal: 1, Start: 40, Tag: c1.Tag}, c0), "", []seal.Key{k0, k1}},
		"chain 1 moved to seq 3":  {s1, 3, headerData(t, store.ChainRef{Ordinal: 1, Start: 3, Tag: c1.Tag}, c0), "", []seal.Key{k0, k1}},
		// Chain 0 cannot be moved: it alone starts at seq 1, and nothing
		// else does.
		"chain 0 moved to seq 40":      {s0, 40, asJSON(t, store.SegmentHeader{Chain: &store.ChainRef{Ordinal: 0, Start: 40, Tag: c0.Tag}}), "names key chain 0 starting at seq 40: chain 0, and only it, starts at seq 1", nil},
		"chain 1 moved to seq 1":       {s1, 1, headerData(t, store.ChainRef{Ordinal: 1, Start: 1, Tag: c1.Tag}, c0), "chain 0, and only it, starts at seq 1", nil},
		"chain 1 under chain 2's name": {s1, 14, headerData(t, c2, c0, c1), "key number 2 verifies the entries from seq 14 on, but it is not the key of chain 2, which the log says they are in", nil},
		// The chain rewritten from its start under its own, true name. The
		// header holds: what gives the forgery away is the key of the chain
		// it hides.
		"chain 1 rewritten from its start": {s1, 5, headerData(t, c1, c0), "", []seal.Key{k0, k1}},
		"chain 0 rewritten from seq 1":     {s0, 1, asJSON(t, store.SegmentHeader{Chain: &c0}), "", []seal.Key{k0}},
	} {
		t.Run(name, func(t *testing.T) {
			f := forgeLog(t, tc.seq, tc.state)
			f.add(entry.KindSegmentHeader, tc.data)
			f.add(entry.KindHeartbeat, "")
			if tc.seq > 1 {
				f.pruned()
			} else {
				f.add(entry.KindHeartbeat, "")
			}
			r := f.verify(all...)
			// A header that breaks the rule of seq 1 is not used at all, so
			// nothing is checked under it.
			if unusable := strings.Contains(tc.want, "starts at seq 1"); !unusable && (r.BadMACCount != 0 || r.MACUncheckedFrom != 0) {
				t.Fatalf("the start state does not seal the forgery: %+v", r)
			}
			// With every key supplied the run fails: by the tag, or by the
			// keys of the chains that are not there.
			if tc.want != "" {
				if r.OK() || !strings.Contains(strings.Join(reasons(r), "\n"), tc.want) {
					t.Fatalf("breaks %q, want one that says %q", reasons(r), tc.want)
				}
				return
			}
			if !r.OK() || len(r.UnusedRoots) == 0 || !slices.Contains(r.UnusedRoots, 2) {
				t.Fatalf("every key: OK %v, unused %v, pruned %v; want the hidden chains' keys left over", r.OK(), r.UnusedRoots, r.PrunedRoots)
			}
			// This is the old limit of a cut tail and no more: it passes
			// only for someone who was never given a key of a later chain.
			if r := f.verify(tc.passesFor...); !r.OK() || len(r.UnusedRoots) != 0 {
				t.Fatalf("with the keys up to the forged chain: %+v", r)
			}
			if r := f.verify(append(slices.Clone(tc.passesFor), k2)...); len(r.UnusedRoots) != 1 {
				t.Fatalf("with one later key: unused %v", r.UnusedRoots)
			}
		})
	}
}
