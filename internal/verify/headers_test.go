package verify

import (
	"encoding/json"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
)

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

// startedAt is a log whose first entry is a segment header with the given
// data at seq, sealed by root ratcheted from chainStart: what a prune that
// removed everything before seq leaves.
func startedAt(t *testing.T, root seal.Key, chainStart, seq uint64, data string) *testLog {
	t.Helper()
	l := &testLog{t: t, dir: t.TempDir(), root: root, clk: &clock{t: time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)}}
	st := seal.State{Seq: seq, Key: seal.At(root, seq-chainStart+1)}
	if err := seal.SaveState(filepath.Join(l.dir, store.KeyFileName), st); err != nil {
		t.Fatal(err)
	}
	l.open(0)
	if b := l.header(data); b.Seq != seq {
		t.Fatalf("header at seq %d, want %d", b.Seq, seq)
	}
	l.events(2)
	return l
}

func TestFirstHeaderNamesTheChainTheLogStartsIn(t *testing.T) {
	second := testRoot(0x22)
	l := startedAt(t, second, 40, 50, `{"prev_segment":"gone.jsonl","chain_start":40,"chain":1}`)
	l.close()

	r := l.verify(second)
	if !r.OK() || r.FirstSeq != 50 || r.FirstChainStart != 40 || r.FirstChainOrdinal != 1 || len(r.UnusedRoots) != 0 || len(r.PrunedRoots) != 0 {
		t.Fatalf("verify with the chain's key: %+v", r)
	}
	assertChains(t, r, KeyChain{Start: 50, End: 52, State: ChainVerified})

	// The ratchet costs the distance from the chain's start, not from seq 1.
	if r, err := Run(Options{Dir: l.dir, Roots: []seal.Key{second}, MaxRatchet: 10}); err != nil || !r.OK() {
		t.Fatalf("budget of the distance from the chain's start: %+v %v", r, err)
	}
	if r, err := Run(Options{Dir: l.dir, Roots: []seal.Key{second}, MaxRatchet: 9}); err != nil || r.OK() || r.MACBudgetExhaustedAt != 50 {
		t.Fatalf("one step short: %+v %v", r, err)
	}

	// One chain was pruned, so one key more than the log's chains is
	// accounted for, and a second one is not.
	first := testRoot(0x11)
	if r := l.verify(first, second); !r.OK() || len(r.UnusedRoots) != 0 || !slices.Equal(r.PrunedRoots, []int{0}) {
		t.Fatalf("verify with the pruned chain's key: %+v", r)
	}
	if r := l.verify(first, second, testRoot(0x33)); !slices.Equal(r.UnusedRoots, []int{0, 2}) || len(r.PrunedRoots) != 0 {
		t.Fatalf("two unmatched keys for one pruned chain: unused %v pruned %v", r.UnusedRoots, r.PrunedRoots)
	}
	// With no chain verified nothing is accounted for.
	if r := l.verify(first); r.OK() || !slices.Equal(r.UnusedRoots, []int{0}) || len(r.PrunedRoots) != 0 {
		t.Fatalf("verify with only the pruned chain's key: %+v", r)
	}
}

func TestUnusableFirstHeaderIsABreak(t *testing.T) {
	for name, tc := range map[string]struct {
		data, want string
	}{
		"start after the header":    {`{"prev_segment":"a","chain_start":51,"chain":1}`, "names seq 51 as the start of its key chain, which is not at or before it"},
		"start zero":                {`{"prev_segment":"a","chain_start":0,"chain":0}`, "names seq 0 as the start of its key chain"},
		"first chain not at seq 1":  {`{"prev_segment":"a","chain_start":40,"chain":0}`, "the first chain, and only it, starts at seq 1"},
		"later chain at seq 1":      {`{"prev_segment":"a","chain_start":1,"chain":2}`, "the first chain, and only it, starts at seq 1"},
		"more chains than entries":  {`{"prev_segment":"a","chain_start":3,"chain":7}`, "before that many rekey entries fit"},
		"not an object":             {`[1]`, "cannot be read, so the key chain the log starts in is not known"},
		"a header of another shape": {`{"prev_segment":"a","chain_start":"x","chain":1}`, "cannot be read"},
	} {
		t.Run(name, func(t *testing.T) {
			l := startedAt(t, testRoot(0x22), 40, 50, tc.data)
			l.close()
			r := l.verify(testRoot(0x22), testRoot(0x11))
			if r.OK() || r.ChainOK || r.ChainBreakSeq != 50 || !strings.Contains(r.ChainBreak, tc.want) {
				t.Fatalf("break %q at %d, want one that says %q", r.ChainBreak, r.ChainBreakSeq, tc.want)
			}
			if r.FirstChainStart != 1 || r.FirstChainOrdinal != 0 || len(r.PrunedRoots) != 0 {
				t.Fatalf("an unusable header was used: %+v", r)
			}
		})
	}
}

func TestLogStartingPastSeqOneWithoutAHeaderIsABreak(t *testing.T) {
	l := &testLog{t: t, dir: t.TempDir(), root: testRoot(0x11), clk: &clock{t: time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)}}
	if err := seal.SaveState(filepath.Join(l.dir, store.KeyFileName), seal.State{Seq: 9, Key: seal.At(l.root, 9)}); err != nil {
		t.Fatal(err)
	}
	l.open(0)
	l.events(3)
	l.close()
	for _, roots := range [][]seal.Key{nil, {l.root}} {
		r := l.verify(roots...)
		if r.OK() || r.ChainBreakSeq != 9 || !strings.Contains(r.ChainBreak, "the log starts at seq 9 in 20261219-000000000009.jsonl with an entry that is not a segment header") {
			t.Fatalf("verify with %d keys: %+v", len(roots), r)
		}
	}
}

// TestHeaderThatMisnamesItsChainIsABreak: whoever holds the current key
// can append a segment header, and one that does not fit the headers and
// rekey entries before it is reported without any key.
func TestHeaderThatMisnamesItsChainIsABreak(t *testing.T) {
	// The log is: two events, a day's header, an event, a rekey at seq 5,
	// an event, then the header under test at seq 7.
	for name, tc := range map[string]struct {
		data, want string
	}{
		"start after itself":       {`{"prev_segment":"a","chain_start":8,"chain":1}`, "names seq 8 as the start of its key chain, which is not at or before it"},
		"first chain past seq 1":   {`{"prev_segment":"a","chain_start":6,"chain":0}`, "the first chain, and only it, starts at seq 1"},
		"more chains than rekeys":  {`{"prev_segment":"a","chain_start":6,"chain":2}`, "names key chain 2, but only 1 rekey entries follow chain 0"},
		"start at no rekey":        {`{"prev_segment":"a","chain_start":4,"chain":1}`, "names seq 4 as the start of key chain 1, but no rekey entry is at seq 3"},
		"no chain named any more":  {`{"prev_segment":"a"}`, "does not name its key chain, as the headers before it do"},
		"not a header's data":      {`"x"`, "the segment header at seq 7 in 20261220-000000000003.jsonl cannot be read"},
		"the chain the log was in": {`{"prev_segment":"a","chain_start":6,"chain":1}`, ""},
		// A rekey whose key was lost leaves the chain as it was, which no
		// one can tell without the keys.
		"the chain before the rekey": {`{"prev_segment":"a","chain_start":1,"chain":0}`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			l := newLog(t, 0)
			r2 := testRoot(0x22)
			l.events(2)
			l.nextDay()
			l.events(1)
			l.rekey(r2)
			l.events(1)
			if b := l.header(tc.data); b.Seq != 7 {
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
			if r.OK() || r.BreakCount != 1 || r.ChainBreakSeq != 7 || !strings.Contains(r.ChainBreak, tc.want) {
				t.Fatalf("break %q at %d (%d breaks), want one that says %q", r.ChainBreak, r.ChainBreakSeq, r.BreakCount, tc.want)
			}
		})
	}

	// A later header goes back to an earlier chain.
	t.Run("a chain before the last header's", func(t *testing.T) {
		l := newLog(t, 0)
		l.events(1)
		l.rekey(testRoot(0x22))
		l.nextDay()
		l.events(1)
		b := l.header(`{"prev_segment":"a","chain_start":1,"chain":0}`)
		l.close()
		r := l.verify()
		if r.OK() || r.ChainBreakSeq != b.Seq || !strings.Contains(r.ChainBreak, "names key chain 0 starting at seq 1, before chain 1 starting at seq 3 that the log was in") {
			t.Fatalf("break %q at %d", r.ChainBreak, r.ChainBreakSeq)
		}
	})
}

// TestHeaderIsCheckedAgainstTheKeyThatSealsIt: with the keys, a header must
// name the chain of the key that seals it. The two headers the key-less
// check cannot tell apart are told apart here.
func TestHeaderIsCheckedAgainstTheKeyThatSealsIt(t *testing.T) {
	build := func(t *testing.T, lost bool, data string) (*testLog, seal.Key, uint64) {
		t.Helper()
		l := newLog(t, 0)
		r2 := testRoot(0x22)
		l.events(2)
		if lost {
			if seq := l.lostRekey(); seq != 3 {
				t.Fatalf("rekey at seq %d", seq)
			}
		} else {
			l.rekey(r2)
		}
		l.events(1)
		b := l.header(data)
		l.events(1)
		l.close()
		return l, r2, b.Seq
	}
	const before, after = `{"prev_segment":"a","chain_start":1,"chain":0}`, `{"prev_segment":"a","chain_start":4,"chain":1}`

	t.Run("a rekey that took effect", func(t *testing.T) {
		l, r2, _ := build(t, false, after)
		if r := l.verify(l.root, r2); !r.OK() {
			t.Fatalf("the header of the new chain is a break: %q", r.ChainBreak)
		}
		l, r2, seq := build(t, false, before)
		r := l.verify(l.root, r2)
		if r.OK() || r.ChainBreakSeq != seq || !strings.Contains(r.ChainBreak, "names seq 1 as the start of its key chain, but the key that seals it started at seq 4") {
			t.Fatalf("break %q at %d", r.ChainBreak, r.ChainBreakSeq)
		}
	})

	t.Run("a rekey whose key was lost", func(t *testing.T) {
		l, _, _ := build(t, true, before)
		if r := l.verify(l.root); !r.OK() || r.RekeyNotInEffect != 3 {
			t.Fatalf("the header of the chain still in force is a break: %+v", r)
		}
		l, _, seq := build(t, true, after)
		r := l.verify(l.root)
		if r.OK() || r.ChainBreakSeq != seq || !strings.Contains(r.ChainBreak, "names seq 4 as the start of its key chain, but the key that seals it started at seq 1") {
			t.Fatalf("break %q at %d", r.ChainBreak, r.ChainBreakSeq)
		}
	})

	t.Run("the ordinal counts the rekeys that took effect", func(t *testing.T) {
		l := newLog(t, 0)
		r2 := testRoot(0x22)
		l.events(1)
		l.rekey(r2)
		l.events(1)
		b := l.header(`{"prev_segment":"a","chain_start":3,"chain":1}`)
		l.close()
		if r := l.verify(l.root, r2); !r.OK() {
			t.Fatalf("break %q", r.ChainBreak)
		}
		// Started past a pruned chain, the same header is chain 2.
		l = startedAt(t, testRoot(0x11), 40, 50, `{"prev_segment":"a","chain_start":40,"chain":1}`)
		l.rekey(r2)
		l.events(1)
		b = l.header(`{"prev_segment":"a","chain_start":54,"chain":1}`)
		l.close()
		r := l.verify(testRoot(0x11), r2)
		if r.OK() || r.ChainBreakSeq != b.Seq {
			t.Fatalf("a header that repeats the ordinal of the chain before: %+v", r)
		}
	})

	t.Run("a lost rekey is not counted", func(t *testing.T) {
		for chain, wantOK := range map[uint64]bool{1: true, 2: false} {
			l, r3, second := lostKeyLog(t, nil)
			l.open(0)
			b := l.header(`{"prev_segment":"a","chain_start":` + strconv.FormatUint(second+1, 10) + `,"chain":` + strconv.FormatUint(chain, 10) + `}`)
			l.close()
			// Without the keys both fit: two rekey entries are on record.
			if r := l.verify(); !r.OK() {
				t.Fatalf("chain %d without keys: %q", chain, r.ChainBreak)
			}
			r := l.verify(l.root, r3)
			if r.OK() != wantOK {
				t.Fatalf("chain %d with the keys: OK %v, break %q", chain, r.OK(), r.ChainBreak)
			}
			if !wantOK && (r.ChainBreakSeq != b.Seq || !strings.Contains(r.ChainBreak, "names key chain 2, but the keys make it chain 1")) {
				t.Fatalf("break %q at %d", r.ChainBreak, r.ChainBreakSeq)
			}
		}
	})
}
