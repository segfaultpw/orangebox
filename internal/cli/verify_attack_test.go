package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/keytest"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
)

// world is a log written a day at a time, with the keys of its chains in
// order, for the cases an attacker or a retention run can leave behind.
type world struct {
	t    *testing.T
	dir  string
	now  time.Time
	st   *store.Store
	keys []seal.Key
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, dir: t.TempDir(), now: time.Date(2026, 11, 1, 10, 0, 0, 0, time.UTC)}
	w.keys = []seal.Key{seedKey(t, w.dir)}
	w.open()
	return w
}

func (w *world) open() {
	w.t.Helper()
	st, _, err := store.Open(store.Options{Dir: w.dir, Now: func() time.Time { return w.now }})
	if err != nil {
		w.t.Fatal(err)
	}
	w.st = st
}

func (w *world) draft(d store.Draft) entry.Body {
	w.t.Helper()
	b, err := w.st.Append(d)
	if err != nil {
		w.t.Fatal(err)
	}
	w.now = w.now.Add(time.Second)
	return b
}

func (w *world) add(n int) {
	w.t.Helper()
	for i := range n {
		w.draft(store.Draft{Kind: entry.KindEvent, Norm: json.RawMessage(fmt.Sprintf(`{"n":%d}`, i))})
	}
}

// day ends the day with a daemon_stop, so that the night is a clean gap,
// and moves the clock to the next morning.
func (w *world) day() {
	w.t.Helper()
	w.draft(store.Draft{Kind: entry.KindDaemonStop})
	w.now = w.now.Truncate(24 * time.Hour).Add(34 * time.Hour)
}

func (w *world) rekey() {
	w.t.Helper()
	k, err := seal.NewRoot()
	if err != nil {
		w.t.Fatal(err)
	}
	if err := w.st.Rekey(store.OfferNext(w.st, k)); err != nil {
		w.t.Fatal(err)
	}
	w.keys = append(w.keys, k)
}

func (w *world) close() {
	w.t.Helper()
	if err := w.st.Close(); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) segs() []string {
	w.t.Helper()
	segs, err := store.ListSegments(w.dir)
	if err != nil {
		w.t.Fatal(err)
	}
	names := make([]string, len(segs))
	for i, sg := range segs {
		names[i] = sg.Name
	}
	return names
}

func (w *world) remove(names ...string) {
	w.t.Helper()
	for _, n := range names {
		if err := os.Remove(filepath.Join(w.dir, n)); err != nil {
			w.t.Fatal(err)
		}
	}
}

// prune removes the segments of the days before the last n.
func (w *world) prune(keepDays int) {
	w.t.Helper()
	if _, err := w.st.Prune(w.now.Truncate(24 * time.Hour).Add(-time.Duration(keepDays-1) * 24 * time.Hour)); err != nil {
		w.t.Fatal(err)
	}
}

// days is a log of n days with a rekey as each of rekeyDays starts.
func days(t *testing.T, n int, rekeyDays ...int) *world {
	t.Helper()
	w := newWorld(t)
	for d := range n {
		if d > 0 {
			w.day()
		}
		for _, r := range rekeyDays {
			if r == d {
				w.rekey()
			}
		}
		w.add(3)
	}
	return w
}

// verifyKeys runs orangebox verify on dir with keys, or without one.
func verifyKeys(t *testing.T, dir string, keys ...seal.Key) (int, string) {
	t.Helper()
	args := []string{"verify", "--dir", dir, "--no-key"}
	if len(keys) > 0 {
		args = []string{"verify", "--dir", dir, "--key-file", keyFile(t, keytest.Codes(dir, keys...)...)}
	}
	code, out, errs := runMain(args, nil)
	if errs != "" {
		t.Fatalf("verify wrote to stderr: %q", errs)
	}
	return code, out
}

// expect runs verify and checks its exit status and that the report has
// every text of has and none of lacks.
func expect(t *testing.T, name, dir string, keys []seal.Key, code int, has, lacks []string) {
	t.Helper()
	got, out := verifyKeys(t, dir, keys...)
	if got != code {
		t.Errorf("%s: exit %d, want %d\n%s", name, got, code, out)
		return
	}
	for _, h := range has {
		if !strings.Contains(out, h) {
			t.Errorf("%s: report lacks %q\n%s", name, h, out)
		}
	}
	for _, l := range lacks {
		if strings.Contains(out, l) {
			t.Errorf("%s: report has %q\n%s", name, l, out)
		}
	}
}

const (
	nothing = " matches nothing in this log"
	pruned  = ", which was pruned"
)

func keyOf(n int, chain int) string {
	return fmt.Sprintf("key number %d is the key of chain %d, which was pruned", n, chain)
}

// TestVerifyPrunedAndCutLogs: six days, rekeyed as days 2 and 4 start, so
// k0 seals days 0 and 1, k1 days 2 and 3, k2 days 4 and 5.
func TestVerifyPrunedAndCutLogs(t *testing.T) {
	w := days(t, 6, 2, 4)
	w.prune(3) // days 0 to 2 go, and with them the first chain and the first rekey entry
	w.close()
	k := w.keys
	expect(t, "pruned past one rekey, every key", w.dir, k, 0, []string{"Signatures:  OK (", keyOf(1, 0)}, []string{nothing})
	expect(t, "pruned, the keys of what is left", w.dir, k[1:], 0, []string{"Signatures:  OK ("}, []string{nothing, pruned})
	other, err := seal.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	expect(t, "pruned, every key and one of another log", w.dir, append([]seal.Key{other}, k...), 1, []string{"key number 1" + nothing, keyOf(2, 0)}, nil)
	expect(t, "pruned, a key of another log in place of the pruned chain's", w.dir, []seal.Key{other, k[1], k[2]}, 1, []string{"key number 1" + nothing}, []string{pruned})

	s := w.segs()
	w.remove(s[len(s)-2:]...) // the second rekey entry and the whole third chain
	expect(t, "pruned and cut past the newest rekey, every key", w.dir, k, 1, []string{"key number 3" + nothing, keyOf(1, 0)}, nil)
	expect(t, "the same, the pruned chain's key left out", w.dir, []seal.Key{k[1], k[2]}, 1, []string{"key number 2" + nothing}, []string{pruned})
	expect(t, "the same, newest key first", w.dir, []seal.Key{k[2], k[1]}, 1, []string{"key number 1" + nothing}, []string{pruned})

	w2 := days(t, 6, 2, 4)
	w2.close()
	s = w2.segs()
	w2.remove(s[len(s)-2:]...)
	expect(t, "not pruned, cut past the newest rekey, every key", w2.dir, w2.keys, 1, []string{"key number 3" + nothing}, []string{pruned})
	// Without the key of what was cut nothing tells the cut from the end of
	// the log: that is what the age of the last entry is for.
	expect(t, "not pruned, cut, the keys of what is left", w2.dir, w2.keys[:2], 0, []string{"Signatures:  OK ("}, nil)
}

// TestVerifySegmentsDeletedWithoutAPrune: whoever can delete files can
// delete the oldest segments, which looks like retention without its prune
// entry. That fails, with or without keys, and the report says where the
// history starts.
func TestVerifySegmentsDeletedWithoutAPrune(t *testing.T) {
	w := days(t, 6, 2, 4)
	w.close()
	s := w.segs()
	w.remove(s[0], s[1], s[2])
	k := w.keys
	// Removing files takes no key, and what is left starts with a sealed
	// header like a pruned log does: only the prune entry retention writes
	// tells the two apart.
	unaccounted := []string{"Hash chain:  FAILED (1 break", "after " + s[2] + ", which no prune entry in the log lists", "History:     starts at seq ", "(earlier entries are missing)"}
	expect(t, "every key", w.dir, k, 1, append([]string{keyOf(1, 0)}, unaccounted...), []string{nothing})
	expect(t, "the keys of what is left", w.dir, k[1:], 1, unaccounted, []string{pruned})
	expect(t, "no key", w.dir, nil, 1, append([]string{"Signatures:  not checked"}, unaccounted...), nil)

	// Within a segment nothing can go: the first line left must be a header.
	first := filepath.Join(w.dir, w.segs()[0])
	raw, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	_, rest, _ := strings.Cut(string(raw), "\n")
	if err := os.WriteFile(first, []byte(rest), 0o600); err != nil {
		t.Fatal(err)
	}
	expect(t, "the first header removed", w.dir, k, 1, []string{"Hash chain:  FAILED", "with an entry that is not a segment header"}, []string{pruned})
}

// TestVerifyPrunedTwoChains: eight days, rekeyed as days 2, 4 and 6 start;
// days 0 to 4 are pruned, so the first header left is in the third chain.
func TestVerifyPrunedTwoChains(t *testing.T) {
	w := days(t, 8, 2, 4, 6)
	w.prune(3)
	w.close()
	k := w.keys
	other, err := seal.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	expect(t, "the keys of what is left", w.dir, k[2:], 0, nil, []string{pruned, nothing})
	expect(t, "one pruned chain's key with them", w.dir, k[1:], 0, []string{keyOf(1, 1)}, []string{nothing})
	expect(t, "every key", w.dir, k, 0, []string{keyOf(1, 0), keyOf(2, 1)}, []string{nothing})
	expect(t, "every key, newest first", w.dir, []seal.Key{k[3], k[2], k[1], k[0]}, 0, []string{keyOf(4, 0), keyOf(3, 1)}, []string{nothing})
	// A key of another log is never taken for a pruned chain's.
	expect(t, "the keys left and a key of another log", w.dir, []seal.Key{k[2], k[3], other}, 1, []string{"key number 3" + nothing}, []string{pruned})
	expect(t, "one pruned key and a key of another log", w.dir, []seal.Key{k[1], k[2], k[3], other}, 1, []string{"key number 4" + nothing, keyOf(1, 1)}, nil)
	expect(t, "every key and a key of another log", w.dir, append(append([]seal.Key{}, k...), other), 1, []string{"key number 5" + nothing}, nil)

	s := w.segs()
	w.remove(s[len(s)-2:]...) // the rekey to the fourth chain and that chain
	expect(t, "cut, the keys of what was left", w.dir, k[2:], 1, []string{"key number 2" + nothing}, nil)
	expect(t, "cut, one pruned chain's key with them", w.dir, k[1:], 1, []string{"key number 3" + nothing, keyOf(1, 1)}, nil)
	expect(t, "cut, every key", w.dir, k, 1, []string{"key number 4" + nothing}, nil)
	expect(t, "cut, the keys left and a key of another log", w.dir, []seal.Key{k[2], k[3], other}, 1, []string{"key number 2" + nothing, "key number 3" + nothing}, nil)
}

// TestVerifyLogStartingPastSeqOneWithoutItsChain: a key file past seq 1
// with no log beside it is what deleting every segment leaves. The store
// records on, but it no longer knows its chains, and verify fails.
func TestVerifyLogStartingPastSeqOneWithoutItsChain(t *testing.T) {
	dir := t.TempDir()
	root, err := seal.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	if err := seal.SaveState(filepath.Join(dir, store.KeyFileName), seal.State{Seq: 40, Key: seal.At(root, 40)}); err != nil {
		t.Fatal(err)
	}
	st, _, err := store.Open(store.Options{Dir: dir, Now: func() time.Time { return logStart }})
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, err := st.Append(store.Draft{Kind: entry.KindEvent}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	expect(t, "with the key", dir, []seal.Key{root}, 1, []string{"Hash chain:  FAILED", "does not name its key chain"}, nil)
	expect(t, "without a key", dir, nil, 1, []string{"Hash chain:  FAILED", "does not name its key chain"}, nil)
}

// TestVerifyForgedEntriesOfTheCurrentKey: whoever holds the current key
// can append what they like. A prune entry of their making changes nothing
// by itself; a segment header that names another chain than the log is in
// fails, with or without the keys.
func TestVerifyForgedEntriesOfTheCurrentKey(t *testing.T) {
	w := days(t, 5, 1, 3)
	w.draft(store.Draft{Kind: entry.KindPrune, Data: json.RawMessage(`{"cutoff":"2030-01-01T00:00:00.000000000Z","segments":[{"name":"20261101-000000000001.jsonl","first_seq":1,"last_seq":9999}]}`)})
	w.close()
	expect(t, "a forged prune entry, every key", w.dir, w.keys, 0, []string{"History:     starts at seq 1\n             the newest prune entry, seq "}, nil)

	w.open()
	tag := store.ChainTag(w.keys[2], 2)
	forged := w.draft(store.Draft{Kind: entry.KindSegmentHeader, Data: json.RawMessage(
		`{"prev_segment":"x","chain":{"ordinal":2,"start":3,"tag":"` + tag + `"},"earlier":[{"ordinal":0,"start":1,"tag":"` + tag + `"},{"ordinal":1,"start":2,"tag":"` + tag + `"}]}`)})
	w.close()
	want := fmt.Sprintf("the segment header at seq %d in ", forged.Seq)
	expect(t, "a header that names another chain, no key", w.dir, nil, 1, []string{"Hash chain:  FAILED", want, "which is neither the chain of the segment header before it nor one a rekey entry since then started"}, nil)
	expect(t, "the same, every key", w.dir, w.keys, 1, []string{"Hash chain:  FAILED", want}, nil)
}

// TestVerifyFirstHeaderAlteredInPlace: the header a pruned log starts with
// cannot be changed where it lies, with its old hash or with a new one.
func TestVerifyFirstHeaderAlteredInPlace(t *testing.T) {
	build := func(t *testing.T) (*world, string, string, string) {
		t.Helper()
		w := days(t, 6, 2, 4)
		w.prune(3)
		w.close()
		first := filepath.Join(w.dir, w.segs()[0])
		raw, err := os.ReadFile(first)
		if err != nil {
			t.Fatal(err)
		}
		line, rest, _ := strings.Cut(string(raw), "\n")
		if !strings.Contains(line, `"chain":{"ordinal":1,`) {
			t.Fatalf("the first header is not in chain 1: %s", line)
		}
		return w, first, line, rest
	}

	t.Run("the ordinal edited", func(t *testing.T) {
		w, first, line, rest := build(t)
		edited := strings.Replace(line, `"chain":{"ordinal":1,`, `"chain":{"ordinal":2,`, 1)
		if err := os.WriteFile(first, []byte(edited+"\n"+rest), 0o600); err != nil {
			t.Fatal(err)
		}
		expect(t, "every key", w.dir, w.keys, 1, []string{"Hash chain:  FAILED", "does not match its hash"}, []string{pruned})
		expect(t, "no key", w.dir, nil, 1, []string{"Hash chain:  FAILED", "does not match its hash"}, nil)
	})

	t.Run("rewritten with a new hash", func(t *testing.T) {
		w, first, line, rest := build(t)
		var l entry.Line
		if err := json.Unmarshal([]byte(line), &l); err != nil {
			t.Fatal(err)
		}
		body, err := l.Decode()
		if err != nil {
			t.Fatal(err)
		}
		// The first chain's key is listed as chain 1 as well, so that a
		// second key could pass for a pruned chain's.
		h, err := store.ParseSegmentHeader(body.Data)
		if err != nil || len(h.Earlier) != 1 {
			t.Fatalf("header %s: %v", body.Data, err)
		}
		h.Earlier[0].Tag = store.ChainTag(w.keys[2], 0)
		if body.Data, err = json.Marshal(h); err != nil {
			t.Fatal(err)
		}
		junk, err := seal.NewRoot()
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := entry.Seal(body, junk)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(first, append(append(sealed.Encode(), '\n'), rest...), 0o600); err != nil {
			t.Fatal(err)
		}
		// The entry after it links to the header as it was.
		expect(t, "every key", w.dir, w.keys, 1, []string{"Hash chain:  FAILED", "does not link to entry", "Signatures:  FAILED"}, nil)
		expect(t, "no key", w.dir, nil, 1, []string{"Hash chain:  FAILED", "does not link to entry"}, nil)
	})
}

// forged is one entry of a forged segment: a kind and its data, or an
// event when data is nil.
type forged struct {
	kind entry.Kind
	data any
}

func forgedHeader(prevSegment string, chain store.ChainRef, earlier ...store.ChainRef) forged {
	return forged{entry.KindSegmentHeader, store.SegmentHeader{PrevSegment: prevSegment, Chain: &chain, Earlier: earlier}}
}

// forgedPrune is the prune entry that accounts for a log whose first
// header names segment before it.
func forgedPrune(segment string) forged {
	return forged{entry.KindPrune, store.PruneData{
		Cutoff:   "2026-11-20T00:00:00.000000000Z",
		Segments: []store.PrunedSegment{{Name: segment, FirstSeq: 1, LastSeq: 1}},
	}}
}

func forgedEvents(n int) []forged {
	out := make([]forged, n)
	for i := range out {
		out[i] = forged{kind: entry.KindHeartbeat}
	}
	return out
}

// forgeSegment writes to dir one segment whose first entry has seq start,
// follows the entry with hash prev and is sealed with state, and puts the
// key file after it: what someone who read a key state from the disk can
// leave in place of the real log. It returns the hash of the last entry
// and the segment's name.
func forgeSegment(t *testing.T, dir string, start uint64, state seal.Key, prev string, items []forged) (string, string) {
	t.Helper()
	ts := time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC).Add(time.Duration(start) * time.Minute)
	var buf []byte
	for i, it := range items {
		b := entry.Body{Seq: start + uint64(i), TS: ts.Add(time.Duration(i) * time.Second).Format("2006-01-02T15:04:05.000000000Z07:00"), Prev: prev, Kind: it.kind} //nolint:gosec // an index is not negative
		if it.data != nil {
			data, err := json.Marshal(it.data)
			if err != nil {
				t.Fatal(err)
			}
			b.Data = data
		}
		l, err := entry.Seal(b, state)
		if err != nil {
			t.Fatal(err)
		}
		buf = append(append(buf, l.Encode()...), '\n')
		prev, state = l.Hash, seal.Next(state)
	}
	name := fmt.Sprintf("20261120-%012d.jsonl", start)
	if err := os.WriteFile(filepath.Join(dir, name), buf, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := seal.SaveState(filepath.Join(dir, store.KeyFileName), seal.State{Seq: start + uint64(len(items)), Key: state}); err != nil {
		t.Fatal(err)
	}
	return prev, name
}

// copyBefore copies to dir the segments of the real log in from that start
// before seq, and returns the hash of the last entry copied and the name of
// its segment.
func copyBefore(t *testing.T, from, dir string, seq uint64) (hash, segment string) {
	t.Helper()
	segs, err := store.ListSegments(from)
	if err != nil {
		t.Fatal(err)
	}
	for _, sg := range segs {
		if sg.First >= seq {
			continue
		}
		data, err := os.ReadFile(filepath.Join(from, sg.Name))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, sg.Name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for rec, err := range store.Read(from) {
		if err != nil {
			t.Fatal(err)
		}
		if rec.Body.Seq < seq {
			hash, segment = rec.Line.Hash, rec.Segment
		}
	}
	return hash, segment
}

// TestVerifyHolderOfASealStartState is the attack matrix for someone who
// read the seal start state of a chain: S0 of chain 0 between init and the
// daemon's first start, S1 of chain 1 from the files of its rekey, the
// moments one is on disk. With it they replace the log, or the part of it
// their chain covers. A start state seals its chain from its first entry,
// as any key state seals what comes after it. It computes no chain tag:
// the tag key is another derivation of the root and is in no file.
//
// So the chain keeps its ordinal. Under any other, with whatever is put
// where the tag belongs, verify fails with the chain's own key. What the
// holder can do is what a stale key state always could: write the chain
// anew under its true ordinal, at its true start or at another one, since
// the start is sealed but not tagged. That hides every later chain, and
// verify exits 1 whenever a key of a later chain is among those given,
// because that key then matches nothing. It passes for someone who was
// never given a later key, and for the newest chain, where there is none.
func TestVerifyHolderOfASealStartState(t *testing.T) {
	w := days(t, 6, 2, 4)
	w.close()
	real, _, err := store.Chains(w.dir)
	if err != nil || len(real) != 3 {
		t.Fatalf("chains of the real log: %+v %v", real, err)
	}
	c0, c1, c2 := real[0], real[1], real[2]
	k := w.keys
	expect(t, "the real log, every key", w.dir, k, 0, nil, nil)
	s0, s1, s2 := seal.Start(k[0]), seal.Start(k[1]), seal.Start(k[2])
	above := c2.Start + 100
	moved := c1.Start + 7
	stateAsTagKey := func(state seal.Key, ordinal uint64) string { return seal.ChainTag(state, ordinal) }
	notChain := func(n int, ordinal, from uint64) string {
		return fmt.Sprintf("key number %d verifies the entries from seq %d on, but it is not the key of chain %d, which the log says they are in", n, from, ordinal)
	}
	leftOver := func(n int) string { return fmt.Sprintf("key number %d matches nothing in this log", n) }
	const hashFailed, sigFailed, sigOK = "Hash chain:  FAILED", "Signatures:  FAILED", "Signatures:  OK"
	all := []seal.Key{k[0], k[1], k[2]}
	reversed := []seal.Key{k[2], k[1], k[0]}

	type result struct {
		name string
		keys []seal.Key
		code int
		has  []string
	}
	for name, c := range map[string]struct {
		build func(t *testing.T, dir string)
		want  []result
	}{
		"B1: S0 rewrites the log from seq 1 as chain 0, hiding both rekeys": {
			func(t *testing.T, dir string) {
				forgeSegment(t, dir, 1, s0, "", append([]forged{forgedHeader("", c0)}, forgedEvents(12)...))
			},
			[]result{
				{"every key", all, 1, []string{sigFailed, leftOver(2), leftOver(3)}},
				{"every key, newest first", reversed, 1, []string{sigFailed, leftOver(1), leftOver(2)}},
				{"k0 only, who was never given a later key", k[:1], 0, []string{sigOK}},
			},
		},
		"B2: S0 at seq 1 relabelled chain 3 with chain 0's tag": {
			func(t *testing.T, dir string) {
				forgeSegment(t, dir, 1, s0, "", append([]forged{forgedHeader("", store.ChainRef{Ordinal: 3, Start: 1, Tag: c0.Tag}, c0, c1, c2)}, forgedEvents(6)...))
			},
			[]result{
				{"every key", all, 1, []string{hashFailed, "names key chain 3 starting at seq 1: chain 0, and only it, starts at seq 1"}},
				{"no key", nil, 1, []string{hashFailed, "chain 0, and only it, starts at seq 1"}},
			},
		},
		"B2b, r2: S0 above every real start as chain 3, with chain 2's tag": {
			func(t *testing.T, dir string) {
				forgeSegment(t, dir, above, s0, "", append([]forged{forgedHeader("", store.ChainRef{Ordinal: 3, Start: above, Tag: c2.Tag}, c0, c1, c2)}, forgedEvents(6)...))
			},
			[]result{
				{"every key", all, 1, []string{hashFailed, notChain(1, 3, above)}},
				{"every key, newest first", reversed, 1, []string{hashFailed, notChain(3, 3, above)}},
			},
		},
		"r2: S0 as chain 3, a tag made with the state itself": {
			func(t *testing.T, dir string) {
				forgeSegment(t, dir, above, s0, "", append([]forged{forgedHeader("", store.ChainRef{Ordinal: 3, Start: above, Tag: stateAsTagKey(s0, 3)}, c0, c1, c2)}, forgedEvents(6)...))
			},
			[]result{{"every key", all, 1, []string{hashFailed, notChain(1, 3, above)}}},
		},
		"r2: S0 as chain 3 with chain 0's own tag": {
			func(t *testing.T, dir string) {
				forgeSegment(t, dir, above, s0, "", append([]forged{forgedHeader("", store.ChainRef{Ordinal: 3, Start: above, Tag: c0.Tag}, c0, c1, c2)}, forgedEvents(6)...))
			},
			[]result{{"every key", all, 1, []string{hashFailed, notChain(1, 3, above)}}},
		},
		"r1: S1 as chain 3, a tag made with the state itself": {
			func(t *testing.T, dir string) {
				forgeSegment(t, dir, above, s1, "", append([]forged{forgedHeader("", store.ChainRef{Ordinal: 3, Start: above, Tag: stateAsTagKey(s1, 3)}, c0, c1, c2)}, forgedEvents(6)...))
			},
			[]result{
				{"every key", all, 1, []string{hashFailed, notChain(2, 3, above)}},
				{"every key, newest first", reversed, 1, []string{hashFailed, notChain(2, 3, above)}},
			},
		},
		"r1: S1 as chain 3 with chain 1's own tag": {
			func(t *testing.T, dir string) {
				forgeSegment(t, dir, above, s1, "", append([]forged{forgedHeader("", store.ChainRef{Ordinal: 3, Start: above, Tag: c1.Tag}, c0, c1, c2)}, forgedEvents(6)...))
			},
			[]result{{"every key", all, 1, []string{hashFailed, notChain(2, 3, above)}}},
		},
		"r1: S1 as chain 3 with chain 2's tag": {
			func(t *testing.T, dir string) {
				forgeSegment(t, dir, above, s1, "", append([]forged{forgedHeader("", store.ChainRef{Ordinal: 3, Start: above, Tag: c2.Tag}, c0, c1, c2)}, forgedEvents(6)...))
			},
			[]result{{"every key", all, 1, []string{hashFailed, notChain(2, 3, above)}}},
		},
		"B3: S0 as chain 0 moved to a later start": {
			func(t *testing.T, dir string) {
				forgeSegment(t, dir, 60, s0, "", append([]forged{forgedHeader("", store.ChainRef{Ordinal: 0, Start: 60, Tag: c0.Tag})}, forgedEvents(6)...))
			},
			[]result{
				{"k0 only", k[:1], 1, []string{hashFailed, "names key chain 0 starting at seq 60: chain 0, and only it, starts at seq 1"}},
				{"every key", all, 1, []string{hashFailed, "chain 0, and only it, starts at seq 1"}},
			},
		},
		"B4: the real chain 0, then S1 rewrites chain 1 from its first entry, hiding the second rekey": {
			func(t *testing.T, dir string) {
				hash, segment := copyBefore(t, w.dir, dir, c1.Start)
				forgeSegment(t, dir, c1.Start, s1, hash, append([]forged{forgedHeader(segment, c1, c0)}, forgedEvents(10)...))
			},
			[]result{
				{"every key", all, 1, []string{sigFailed, leftOver(3)}},
				{"every key, newest first", reversed, 1, []string{sigFailed, leftOver(1)}},
				// Chain and signatures hold. The exit status 2 is the
				// warning for the unclean gap this test's own timestamps
				// leave after the real entries, which a forger would not.
				{"k0 and k1, who was never given k2", k[:2], 2, []string{"Hash chain:  OK", sigOK}},
			},
		},
		"B5: S1 presents chain 1 at another start, as a pruned log": {
			func(t *testing.T, dir string) {
				forgeSegment(t, dir, moved, s1, "", append([]forged{forgedHeader("gone.jsonl", store.ChainRef{Ordinal: 1, Start: moved, Tag: c1.Tag}, c0), forgedPrune("gone.jsonl")}, forgedEvents(5)...))
			},
			[]result{
				{"every key", all, 1, []string{sigFailed, leftOver(3)}},
				{"every key, newest first", reversed, 1, []string{sigFailed, leftOver(1)}},
				{"k0 and k1", k[:2], 0, []string{sigOK, keyOf(1, 0)}},
				{"k1 only", k[1:2], 0, []string{sigOK}},
			},
		},
		"B5b: the real chain 0, then chain 1 at another start": {
			func(t *testing.T, dir string) {
				hash, segment := copyBefore(t, w.dir, dir, c1.Start)
				forgeSegment(t, dir, moved, s1, hash, append([]forged{forgedHeader(segment, store.ChainRef{Ordinal: 1, Start: moved, Tag: c1.Tag}, c0)}, forgedEvents(6)...))
			},
			[]result{
				{"k0 and k1", k[:2], 1, []string{hashFailed}},
				{"every key", all, 1, []string{hashFailed}},
			},
		},
		"B6: a second chain 1 after the real one in the list of earlier chains": {
			func(t *testing.T, dir string) {
				forgeSegment(t, dir, moved, s1, "", append([]forged{forgedHeader("", store.ChainRef{Ordinal: 1, Start: moved, Tag: c1.Tag}, c0, c1)}, forgedEvents(6)...))
			},
			[]result{
				{"k0 and k1", k[:2], 1, []string{hashFailed, "names key chain 1 but lists 2 chains before it"}},
				{"every key", all, 1, []string{hashFailed, "names key chain 1 but lists 2 chains before it"}},
			},
		},
		"B7: S1 with chain 1's tag under ordinal 2": {
			func(t *testing.T, dir string) {
				forgeSegment(t, dir, moved, s1, "", append([]forged{forgedHeader("", store.ChainRef{Ordinal: 2, Start: moved, Tag: c1.Tag}, c0, c1)}, forgedEvents(6)...))
			},
			[]result{
				{"every key", all, 1, []string{hashFailed, notChain(2, 2, moved)}},
				{"k0 and k1", k[:2], 1, []string{hashFailed, notChain(2, 2, moved)}},
			},
		},
		"S1 under chain 2's own name and start": {
			func(t *testing.T, dir string) {
				forgeSegment(t, dir, c2.Start, s1, "", append([]forged{forgedHeader("", c2, c0, c1)}, forgedEvents(6)...))
			},
			[]result{{"every key", all, 1, []string{hashFailed, notChain(2, 2, c2.Start)}}},
		},
		"B8: two copies of chain 1 joined by a forged rekey entry": {
			func(t *testing.T, dir string) {
				again := store.ChainRef{Ordinal: 1, Start: moved + 10, Tag: c1.Tag}
				first := store.ChainRef{Ordinal: 1, Start: moved, Tag: c1.Tag}
				items := append([]forged{forgedHeader("", first, c0)}, forgedEvents(8)...)
				items = append(items, forged{entry.KindRekey, store.RekeyData{NextSeq: again.Start, Chain: &again}})
				hash, segment := forgeSegment(t, dir, moved, s1, "", items)
				forgeSegment(t, dir, again.Start, s1, hash, append([]forged{forgedHeader(segment, again, c0, first)}, forgedEvents(4)...))
			},
			[]result{
				{"k0 and k1", k[:2], 1, []string{hashFailed}},
				{"every key", all, 1, []string{hashFailed}},
			},
		},
		// The newest chain has no later key to be left over: its start
		// state rewrites it like any state of the chain in force does.
		"the limit: S2 rewrites the newest chain at another start": {
			func(t *testing.T, dir string) {
				forgeSegment(t, dir, c2.Start+3, s2, "", append([]forged{forgedHeader("gone.jsonl", store.ChainRef{Ordinal: 2, Start: c2.Start + 3, Tag: c2.Tag}, c0, c1), forgedPrune("gone.jsonl")}, forgedEvents(5)...))
			},
			[]result{{"every key", all, 0, []string{sigOK, keyOf(1, 0), keyOf(2, 1)}}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			c.build(t, dir)
			for _, r := range c.want {
				expect(t, r.name, dir, r.keys, r.code, r.has, nil)
			}
		})
	}
}

// TestVerifyAfterAnOfferWasChanged is the attacker in the daemon's account
// at a rekey: it holds the offer, and may hand the store another.
func TestVerifyAfterAnOfferWasChanged(t *testing.T) {
	build := func(t *testing.T) (*world, seal.Key, store.ChainOffer) {
		t.Helper()
		w := newWorld(t)
		w.add(3)
		next, err := seal.NewRoot()
		if err != nil {
			t.Fatal(err)
		}
		return w, next, store.OfferNext(w.st, next)
	}
	t.Run("C1: the seal start state swapped for the attacker's", func(t *testing.T) {
		w, next, offer := build(t)
		mine, err := seal.NewRoot()
		if err != nil {
			t.Fatal(err)
		}
		offer.Start = seal.Start(mine)
		if err := w.st.Rekey(offer); err != nil {
			t.Fatal(err)
		}
		w.add(3)
		w.close()
		expect(t, "the owner's keys", w.dir, []seal.Key{w.keys[0], next}, 1,
			[]string{"Signatures:  FAILED", "do not verify with any key given", "key number 2 matches nothing in this log"}, nil)
		// The attacker's key seals the entries and still is not the
		// chain's: the tag is the owner's.
		expect(t, "with the attacker's key", w.dir, []seal.Key{w.keys[0], mine}, 1,
			[]string{"Hash chain:  FAILED", "key number 2 verifies the entries from seq 6 on, but it is not the key of chain 1, which the log says they are in"}, nil)
	})
	t.Run("C2: the tag changed", func(t *testing.T) {
		w, next, offer := build(t)
		other, err := seal.NewRoot()
		if err != nil {
			t.Fatal(err)
		}
		offer.Tag = store.ChainTag(other, 1)
		if err := w.st.Rekey(offer); err != nil {
			t.Fatal(err)
		}
		w.add(3)
		w.close()
		expect(t, "the owner's keys", w.dir, []seal.Key{w.keys[0], next}, 1,
			[]string{"Hash chain:  FAILED", "key number 2 verifies the entries from seq 6 on, but it is not the key of chain 1, which the log says they are in"}, nil)
	})
	t.Run("C3: an offer used again", func(t *testing.T) {
		w, next, offer := build(t)
		if err := w.st.Rekey(offer); err != nil {
			t.Fatal(err)
		}
		w.keys = append(w.keys, next)
		w.add(2)
		if err := w.st.Rekey(offer); !errors.Is(err, store.ErrRekeyNotStarted) {
			t.Fatalf("the offer again: %v", err)
		}
		w.rekey()
		w.add(2)
		if err := w.st.Rekey(offer); !errors.Is(err, store.ErrRekeyNotStarted) {
			t.Fatalf("the offer again after another rekey: %v", err)
		}
		w.close()
		expect(t, "every key", w.dir, w.keys, 0, []string{"Signatures:  OK"}, nil)
	})
}
