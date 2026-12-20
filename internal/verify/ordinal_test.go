package verify

import (
	"strings"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
)

func (f *forged) run(roots ...seal.Root) Report {
	f.t.Helper()
	r, err := Run(Options{Dir: f.dir, Roots: roots, Now: func() time.Time { return f.now }})
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

// TestLeakedRootCannotSealALaterChain: the owner holds k0, from init, and
// k1, from a rekey made because k0 may have been seen. Whoever learned k0
// and can write the log directory replaces the log with one sealed from k0,
// names it chain 2, whose tag k0 computes, and lists the real chain 1, whose
// tag is public, as pruned. Every key the owner holds would be accounted
// for, were k0 not held as the key of chain 0.
func TestLeakedRootCannotSealALaterChain(t *testing.T) {
	k0, k1 := testRoot(0x11), testRoot(0x22)
	realChain1 := ref(k1, 1, 5)
	for name, chain0 := range map[string]store.ChainRef{
		"chain 0 listed with its real tag":  ref(k0, 0, 1),
		"chain 0 listed with a made-up tag": {Ordinal: 0, Start: 1, Tag: strings.Repeat("ab", 32)},
	} {
		t.Run(name, func(t *testing.T) {
			f := forgeLog(t, 40, seal.Start(k0))
			f.add(entry.KindSegmentHeader, headerData(t, ref(k0, 2, 40), chain0, realChain1))
			f.add(entry.KindEvent, "")
			f.add(entry.KindEvent, "")
			for order, roots := range map[string][]seal.Root{
				"oldest first": {{Key: k0}, {Key: k1, Chain: 1}},
				"newest first": {{Key: k1, Chain: 1}, {Key: k0}},
			} {
				r := f.run(roots...)
				if r.OK() || !strings.Contains(strings.Join(reasons(r), "\n"), "which the log says are in chain 2, but it is the key of chain 0") {
					t.Fatalf("%s: OK %v, breaks %v, unused %v, pruned %v", order, r.OK(), reasons(r), r.UnusedRoots, r.PrunedRoots)
				}
			}
			// The same log is what k0 held as the key of chain 2 verifies:
			// the ordinal the owner holds is what tells the two apart.
			if r := f.run(seal.Root{Key: k0, Chain: 2}, seal.Root{Key: k1, Chain: 1}); !r.OK() || len(r.UnusedRoots) != 0 {
				t.Fatalf("held as chain 2: OK %v, breaks %v, unused %v", r.OK(), reasons(r), r.UnusedRoots)
			}
		})
	}
}

// TestLeakedRootCannotRestartItsOwnChain: sealed as chain 0 again, the
// forged log leaves the later key with nothing to verify.
func TestLeakedRootCannotRestartItsOwnChain(t *testing.T) {
	k0, k1 := testRoot(0x11), testRoot(0x22)
	f := forgeLog(t, 1, seal.Start(k0))
	f.add(entry.KindSegmentHeader, asJSON(t, store.SegmentHeader{Chain: &store.ChainRef{Ordinal: 0, Start: 1, Tag: store.ChainTag(k0, 0)}}))
	f.add(entry.KindEvent, "")
	r := f.run(seal.Root{Key: k0}, seal.Root{Key: k1, Chain: 1})
	if !r.OK() || len(r.UnusedRoots) != 1 || r.UnusedRoots[0] != 1 {
		t.Fatalf("OK %v, breaks %v, unused %v; want the key of chain 1 left over", r.OK(), reasons(r), r.UnusedRoots)
	}
}

// TestRootHeldForAnotherChain: on an honest log, a key verifies only as the
// key of the chain it was printed for, sealing or pruned.
func TestRootHeldForAnotherChain(t *testing.T) {
	l := newLog(t, 0)
	l.events(3)
	next := testRoot(0x22)
	l.rekey(next)
	l.events(3)
	l.close()
	run := func(roots ...seal.Root) Report {
		t.Helper()
		r, err := Run(Options{Dir: l.dir, Roots: roots, Now: l.clk.Now})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := run(seal.Root{Key: next, Chain: 1}, seal.Root{Key: l.root}); !r.OK() || len(r.UnusedRoots) != 0 {
		t.Fatalf("each key held for its chain: OK %v, breaks %v, unused %v", r.OK(), reasons(r), r.UnusedRoots)
	}
	for name, roots := range map[string][]seal.Root{
		"the first key held as chain 1":  {{Key: l.root, Chain: 1}, {Key: next, Chain: 1}},
		"the second key held as chain 0": {{Key: l.root}, {Key: next}},
		"the second key held as chain 2": {{Key: l.root}, {Key: next, Chain: 2}},
	} {
		if r := run(roots...); r.OK() || !strings.Contains(strings.Join(reasons(r), "\n"), "but it is the key of chain") {
			t.Fatalf("%s: OK %v, breaks %v", name, r.OK(), reasons(r))
		}
	}

	k0, k1 := testRoot(0x11), testRoot(0x33)
	f := forgeLog(t, 5, seal.Start(k1))
	f.add(entry.KindSegmentHeader, headerData(t, ref(k1, 1, 5), ref(k0, 0, 1)))
	f.add(entry.KindEvent, "")
	if r := f.run(seal.Root{Key: k1, Chain: 1}, seal.Root{Key: k0}); !r.OK() || len(r.UnusedRoots) != 0 || len(r.PrunedRoots) != 1 {
		t.Fatalf("a pruned chain's key held for it: OK %v, breaks %v, unused %v, pruned %v", r.OK(), reasons(r), r.UnusedRoots, r.PrunedRoots)
	}
	// A root computes its tag for any ordinal: listed under the ordinal it
	// is not held for, it is no pruned chain's key.
	g := forgeLog(t, 9, seal.Start(k1))
	g.add(entry.KindSegmentHeader, headerData(t, ref(k1, 2, 9), ref(k0, 0, 1), ref(k0, 1, 5)))
	g.add(entry.KindEvent, "")
	third := testRoot(0x44)
	if r := g.run(seal.Root{Key: k1, Chain: 2}, seal.Root{Key: k0}, seal.Root{Key: third, Chain: 1}); len(r.UnusedRoots) != 1 || r.UnusedRoots[0] != 2 || len(r.PrunedRoots) != 1 || r.PrunedRoots[0].Chain != 0 {
		t.Fatalf("unused %v, pruned %v; want the key held for chain 1 left over", r.UnusedRoots, r.PrunedRoots)
	}
}
