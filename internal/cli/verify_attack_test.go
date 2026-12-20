package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/entry"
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
	if err := w.st.Rekey(k); err != nil {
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
		lines := make([]string, len(keys))
		for i, k := range keys {
			lines[i] = seal.EncodeRoot(k)
		}
		args = []string{"verify", "--dir", dir, "--key-file", keyFile(t, lines...)}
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
// entry. That passes, and the report says where the history starts.
func TestVerifySegmentsDeletedWithoutAPrune(t *testing.T) {
	w := days(t, 6, 2, 4)
	w.close()
	s := w.segs()
	w.remove(s[0], s[1], s[2])
	k := w.keys
	expect(t, "every key", w.dir, k, 0, []string{"History:     starts at seq ", "(earlier entries were pruned or are missing)", keyOf(1, 0)}, []string{nothing})
	expect(t, "the keys of what is left", w.dir, k[1:], 0, nil, []string{pruned})
	expect(t, "no key", w.dir, nil, 0, []string{"Signatures:  not checked"}, nil)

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
	tag := store.ChainTag(w.keys[2], 2, 3)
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
		h.Earlier[0].Tag = store.ChainTag(w.keys[2], 0, 1)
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
