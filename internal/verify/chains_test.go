package verify

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
)

// lostRekey appends a rekey entry whose key is then lost, and returns its
// seq: the new chain's segment, which the store starts with the rekey, is
// removed, the key file is put back on the first chain at the rekey entry,
// as a crash before the switch leaves it, and the temporary key file is not
// there. The store that starts on this goes on with the old chain ratcheted
// past the entry, and first writes a segment header, at the seq after the
// rekey entry, that says so. The log must still be in its first chain.
func (l *testLog) lostRekey() uint64 {
	l.t.Helper()
	l.rekey(testRoot(0xEE))
	l.close()
	l.dropLastSegment()
	seq, _, _ := l.s.Last()
	seq--
	st := seal.State{Seq: seq, Key: seal.At(l.root, seq)}
	if err := seal.SaveState(filepath.Join(l.dir, store.KeyFileName), st); err != nil {
		l.t.Fatal(err)
	}
	l.open(0)
	return seq
}

// dropLastSegment removes the newest segment of the log.
func (l *testLog) dropLastSegment() {
	l.t.Helper()
	segs, err := store.ListSegments(l.dir)
	if err != nil || len(segs) < 2 {
		l.t.Fatalf("segments %v %v", segs, err)
	}
	if err := os.Remove(filepath.Join(l.dir, segs[len(segs)-1].Name)); err != nil {
		l.t.Fatal(err)
	}
}

func (l *testLog) finding(rule string, ref uint64) entry.Body {
	l.t.Helper()
	data, err := json.Marshal(map[string]any{"rule": rule, "severity": "critical", "message": "m", "ref": ref})
	if err != nil {
		l.t.Fatal(err)
	}
	b, err := l.s.Append(store.Draft{Kind: entry.KindFinding, Data: data})
	if err != nil {
		l.t.Fatal(err)
	}
	return b
}

func assertChains(t *testing.T, r Report, want ...KeyChain) {
	t.Helper()
	if !slices.Equal(r.KeyChains, want) || r.KeyChainCount != uint64(len(want)) {
		t.Fatalf("key chains (%d)\n%+v\nwant\n%+v", r.KeyChainCount, r.KeyChains, want)
	}
}

// lostKeyLog is: the first header, an event, a rekey at seq 3 whose key is
// lost, the header the next start writes at seq 4, what noted appends, an
// event, a rekey at the returned seq to r3, three events.
func lostKeyLog(t *testing.T, noted func(l *testLog)) (l *testLog, r3 seal.Key, second uint64) {
	t.Helper()
	l = newLog(t, 0)
	r3 = testRoot(0x33)
	l.events(1)
	if got := l.lostRekey(); got != 3 {
		t.Fatalf("lost rekey at seq %d, want 3", got)
	}
	if noted != nil {
		noted(l)
	}
	l.events(1)
	l.rekey(r3)
	// The rekey entry is followed by the header of the new chain.
	second, _, _ = l.s.Last()
	second--
	l.events(3)
	l.close()
	return l, r3, second
}

// TestLostRekeyKeyCostsNoOtherChain: after a rekey whose key was lost, a
// later rekey's chain verifies with its own key, without a key or a
// placeholder for the lost one.
func TestLostRekeyKeyCostsNoOtherChain(t *testing.T) {
	l, r3, second := lostKeyLog(t, func(l *testLog) { l.finding(store.RuleRekeyIncomplete, 3) })
	if second != 7 {
		t.Fatalf("second rekey at seq %d, want 7", second)
	}
	r := l.verify(l.root, r3)
	if r.BadMACCount != 0 || r.MACUncheckedFrom != 0 || !r.OK() {
		t.Fatalf("bad MACs %v, unchecked from %d, OK %v; want every entry verified with the two keys held",
			r.BadMACs, r.MACUncheckedFrom, r.OK())
	}
	assertMACsOK(t, r)
}

func TestLostRekeyKeyIsReportedAsContinued(t *testing.T) {
	l, r3, _ := lostKeyLog(t, func(l *testLog) { l.finding(store.RuleRekeyIncomplete, 3) })
	want := []KeyChain{
		{Start: 1, End: 3, State: ChainVerified},
		{Start: 4, End: 7, State: ChainContinued, NotedSeq: 5},
		// The header of the chain's own segment and three events.
		{Start: 8, End: 11, State: ChainVerified},
	}
	for name, tc := range map[string]struct {
		roots  []seal.Key
		unused []int
	}{
		"oldest first":                     {roots: []seal.Key{l.root, r3}},
		"newest first":                     {roots: []seal.Key{r3, l.root}},
		"copies":                           {roots: []seal.Key{r3, l.root, r3, l.root, l.root}},
		"with the lost key":                {roots: []seal.Key{l.root, testRoot(0xEE), r3}, unused: []int{1}},
		"with unrelated keys and a copy":   {roots: []seal.Key{testRoot(0x77), r3, l.root, testRoot(0x77), r3}, unused: []int{0, 3}},
		"with an unrelated key at the end": {roots: []seal.Key{r3, l.root, testRoot(0x77)}, unused: []int{2}},
	} {
		t.Run(name, func(t *testing.T) {
			r := l.verify(tc.roots...)
			if !r.OK() || r.MACUncheckedFrom != 0 || r.RekeyNotInEffect != 3 || !slices.Equal(r.UnusedRoots, tc.unused) {
				t.Fatalf("OK %v unchecked from %d rekey not in effect %d unused roots %v: %+v", r.OK(), r.MACUncheckedFrom, r.RekeyNotInEffect, r.UnusedRoots, r)
			}
			assertMACsOK(t, r)
			assertChains(t, r, want...)
		})
	}

	t.Run("first key only", func(t *testing.T) {
		r := l.verify(l.root)
		if r.OK() || !r.MACOK || r.MACUncheckedFrom != 8 || len(r.UnusedRoots) != 0 {
			t.Fatalf("OK %v MACOK %v unchecked from %d unused roots %v, want a failure with only the last chain unchecked", r.OK(), r.MACOK, r.MACUncheckedFrom, r.UnusedRoots)
		}
		assertChains(t, r, want[0], want[1], KeyChain{Start: 8, End: 11, State: ChainUnchecked})
	})
	t.Run("last key only", func(t *testing.T) {
		r := l.verify(r3)
		if r.OK() || !r.MACOK || r.MACUncheckedFrom != 1 || r.RekeyNotInEffect != 0 {
			t.Fatalf("OK %v MACOK %v unchecked from %d, want a failure with the chains before the last unchecked", r.OK(), r.MACOK, r.MACUncheckedFrom)
		}
		// Without the first chain's key nothing shows that it continued.
		assertChains(t, r, KeyChain{Start: 1, End: 3, State: ChainUnchecked}, KeyChain{Start: 4, End: 7, State: ChainUnchecked, NotedSeq: 5}, want[2])
	})
}

// TestFindingAboutARekeyThatDidNotTakeEffect: the report names the finding
// of the rules the daemon uses for it, about the rekey entry, within the
// entries that follow it. With or without one the rekey is reported as not
// in effect.
func TestFindingAboutARekeyThatDidNotTakeEffect(t *testing.T) {
	for name, tc := range map[string]struct {
		noted    func(l *testLog)
		notedSeq uint64
	}{
		"no finding":          {noted: nil},
		"rekey-incomplete":    {noted: func(l *testLog) { l.finding(store.RuleRekeyIncomplete, 3) }, notedSeq: 5},
		"rekey-rejected":      {noted: func(l *testLog) { l.finding(ruleRekeyRejected, 3) }, notedSeq: 5},
		"another rule":        {noted: func(l *testLog) { l.finding(store.RuleTornTail, 3) }},
		"about another entry": {noted: func(l *testLog) { l.finding(store.RuleRekeyIncomplete, 2) }},
		// The header the start wrote is the first entry after the rekey.
		"last entry in reach":   {noted: func(l *testLog) { l.events(noteWindow - 2); l.finding(store.RuleRekeyIncomplete, 3) }, notedSeq: 3 + noteWindow},
		"first entry too late":  {noted: func(l *testLog) { l.events(noteWindow - 1); l.finding(store.RuleRekeyIncomplete, 3) }},
		"not a finding's data":  {noted: func(l *testLog) { l.add(entry.KindHeartbeat) }},
		"two findings, first":   {noted: func(l *testLog) { l.finding(store.RuleRekeyIncomplete, 3); l.finding(store.RuleRekeyIncomplete, 3) }, notedSeq: 5},
		"a later rekey's entry": {noted: func(l *testLog) { l.finding(store.RuleRekeyIncomplete, 7) }},
	} {
		t.Run(name, func(t *testing.T) {
			l, r3, second := lostKeyLog(t, tc.noted)
			r := l.verify(l.root, r3)
			if !r.OK() || r.RekeyNotInEffect != 3 {
				t.Fatalf("OK %v rekey not in effect %d, want OK and 3", r.OK(), r.RekeyNotInEffect)
			}
			assertChains(t, r,
				KeyChain{Start: 1, End: 3, State: ChainVerified},
				KeyChain{Start: 4, End: second, State: ChainContinued, NotedSeq: tc.notedSeq},
				KeyChain{Start: second + 1, End: second + 4, State: ChainVerified})
		})
	}
}

func TestRootsMatchChainsInAnyOrder(t *testing.T) {
	l := newLog(t, 0)
	r2, r3 := testRoot(0x22), testRoot(0x33)
	l.events(1)
	l.rekey(r2)
	l.events(2)
	l.rekey(r3)
	l.events(2)
	l.close()
	// Each new chain starts with the header of a segment of its own.
	want := []KeyChain{{Start: 1, End: 3, State: ChainVerified}, {Start: 4, End: 7, State: ChainVerified}, {Start: 8, End: 10, State: ChainVerified}}
	for _, roots := range [][]seal.Key{
		{l.root, r2, r3}, {l.root, r3, r2}, {r2, l.root, r3}, {r2, r3, l.root}, {r3, l.root, r2}, {r3, r2, l.root},
		{testRoot(0x99), r3, r2, testRoot(0x98), l.root},
	} {
		r := l.verify(roots...)
		if !r.OK() || len(r.UnusedRoots) != len(roots)-3 {
			t.Fatalf("roots %x: unused %v: %+v", roots, r.UnusedRoots, r)
		}
		assertMACsOK(t, r)
		assertChains(t, r, want...)
	}

	t.Run("middle key missing", func(t *testing.T) {
		r := l.verify(r3, l.root)
		if r.OK() || !r.MACOK || r.MACUncheckedFrom != 4 {
			t.Fatalf("OK %v MACOK %v unchecked from %d, want a failure with only the middle chain unchecked", r.OK(), r.MACOK, r.MACUncheckedFrom)
		}
		assertChains(t, r, want[0], KeyChain{Start: 4, End: 7, State: ChainUnchecked}, want[2])
	})
}

// TestAlteredChainStartIsBadNotUnchecked: an entry at the start of a chain
// that does not verify must not hide that the chain's key is held: it is
// bad, and the rest of the chain is checked.
func TestAlteredChainStartIsBadNotUnchecked(t *testing.T) {
	for _, tc := range []struct {
		name   string
		victim uint64
		want   []KeyChain
	}{
		{"first chain", 1, []KeyChain{{Start: 1, End: 3, State: ChainBad, BadSeq: 1}, {Start: 4, End: 8, State: ChainVerified}}},
		{"chain after a rekey", 4, []KeyChain{{Start: 1, End: 3, State: ChainVerified}, {Start: 4, End: 8, State: ChainBad, BadSeq: 4}}},
		{"two entries", 5, []KeyChain{{Start: 1, End: 3, State: ChainVerified}, {Start: 4, End: 8, State: ChainBad, BadSeq: 4}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLog(t, 0)
			r2 := testRoot(0x22)
			l.events(1)
			l.rekey(r2)
			l.events(4)
			l.close()
			// The first chain is seqs 1 to 3 in the first segment; the
			// second starts at seq 4 with the header of its own segment.
			segs, err := store.ListSegments(l.dir)
			if err != nil || len(segs) != 2 || segs[1].First != 4 {
				t.Fatalf("segments %v %v", segs, err)
			}
			paths := []string{filepath.Join(l.dir, segs[0].Name), filepath.Join(l.dir, segs[1].Name)}
			lines := [][][]byte{readLines(t, paths[0]), readLines(t, paths[1])}
			at := func(seq uint64) *[]byte {
				if seq < 4 {
					return &lines[0][seq-1]
				}
				return &lines[1][seq-4]
			}
			wantBad := []uint64{tc.victim}
			if tc.victim == 5 {
				wantBad = []uint64{4, 5}
			}
			donor, _ := parseLine(t, *at(7))
			for _, seq := range wantBad {
				line, _ := parseLine(t, *at(seq))
				line.MAC = donor.MAC
				*at(seq) = line.Encode()
			}
			writeLines(t, paths[0], lines[0])
			writeLines(t, paths[1], lines[1])

			r := l.verify(r2, l.root)
			if r.OK() || r.MACUncheckedFrom != 0 || !slices.Equal(r.BadMACs, wantBad) || r.MACBadSeq != wantBad[0] || r.BadMACCount != uint64(len(wantBad)) {
				t.Fatalf("OK %v unchecked from %d bad %v (first %d, %d), want only %v bad", r.OK(), r.MACUncheckedFrom, r.BadMACs, r.MACBadSeq, r.BadMACCount, wantBad)
			}
			assertChains(t, r, tc.want...)
			assertChainOK(t, r)
		})
	}
}

// TestReplayedEntryInAContinuedChainIsBad: an entry from before a rekey
// that did not take effect, copied after it, verifies under the key that
// continued. It is bad all the same, as it is after a rekey that did.
func TestReplayedEntryInAContinuedChainIsBad(t *testing.T) {
	l := newLog(t, 0)
	l.events(1)
	l.lostRekey()
	l.events(2)
	l.close()
	// The start after the lost rekey began a new segment at seq 4.
	segs, err := store.ListSegments(l.dir)
	if err != nil || len(segs) != 2 {
		t.Fatalf("segments %v %v", segs, err)
	}
	replayed := readLines(t, filepath.Join(l.dir, segs[0].Name))[1]
	path := filepath.Join(l.dir, segs[1].Name)
	writeLines(t, path, append(readLines(t, path), slices.Clone(replayed)))

	r := l.verify(l.root)
	if r.OK() || !slices.Equal(r.BadMACs, []uint64{2}) {
		t.Fatalf("OK %v bad MACs %v, want the replayed seq 2 bad", r.OK(), r.BadMACs)
	}
	assertChains(t, r, KeyChain{Start: 1, End: 3, State: ChainVerified}, KeyChain{Start: 4, End: 2, State: ChainBad, BadSeq: 2})
}

func TestRekeyAsLastEntryOpensNoChain(t *testing.T) {
	l := newLog(t, 0)
	l.events(1)
	l.rekey(testRoot(0x22))
	l.close()
	// The new chain's segment, which holds its header, is cut off.
	l.dropLastSegment()
	r := l.verify(l.root)
	if !r.OK() || r.MACUncheckedFrom != 0 {
		t.Fatalf("OK %v unchecked from %d; no entry follows the rekey", r.OK(), r.MACUncheckedFrom)
	}
	assertChains(t, r, KeyChain{Start: 1, End: 3, State: ChainVerified})
}

// TestEveryRootTriedPaysForThePrunedStart: the ratchet to the first seq of
// a pruned log is charged to the budget once for each root tried.
func TestEveryRootTriedPaysForThePrunedStart(t *testing.T) {
	const first = 50001
	l := prunedAt(t, testRoot(0x11), first)
	roots := []seal.Root{{Key: testRoot(0x99), Chain: 1}, {Key: testRoot(0x11)}}
	r, err := Run(Options{Dir: l.dir, Roots: roots, MaxRatchet: 2 * (first - 1)})
	if err != nil {
		t.Fatal(err)
	}
	if !r.OK() {
		t.Fatalf("budget for two roots: %+v", r)
	}
	assertMACsOK(t, r)
	assertChains(t, r, KeyChain{Start: first, End: first + 4, State: ChainVerified})

	r, err = Run(Options{Dir: l.dir, Roots: roots, MaxRatchet: 2*(first-1) - 1})
	if err != nil {
		t.Fatal(err)
	}
	if r.OK() || r.MACBudgetExhaustedAt != first || r.MACUncheckedFrom != 0 || len(r.KeyChains) != 0 || r.KeyChainCount != 0 {
		t.Fatalf("one step short: OK %v exhausted at %d unchecked from %d chains %+v", r.OK(), r.MACBudgetExhaustedAt, r.MACUncheckedFrom, r.KeyChains)
	}
}

func TestKeyChainsAreListedUpToALimit(t *testing.T) {
	l := newLog(t, 0)
	roots := []seal.Key{l.root}
	for i := range maxListed + 3 {
		var k seal.Key
		copy(k[:], fmt.Sprintf("root %d", i))
		roots = append(roots, k)
		l.rekey(k)
		l.events(1)
	}
	l.close()
	slices.Reverse(roots)
	r := l.verify(roots...)
	if !r.OK() || r.KeyChainCount != maxListed+4 || len(r.KeyChains) != maxListed {
		t.Fatalf("OK %v, %d chains, %d listed; want %d and %d", r.OK(), r.KeyChainCount, len(r.KeyChains), maxListed+4, maxListed)
	}
	assertMACsOK(t, r)
	r = l.verify(roots[:len(roots)-2]...)
	if !r.MACOK || r.MACUncheckedFrom != 1 {
		t.Fatalf("without the first two keys: MACOK %v unchecked from %d", r.MACOK, r.MACUncheckedFrom)
	}
}
