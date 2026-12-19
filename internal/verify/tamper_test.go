package verify

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
)

func segmentPaths(t *testing.T, dir string) []string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(paths)
	return paths
}

// onlySegment returns the single segment of a log built without rotation,
// where line i holds seq i+1.
func onlySegment(t *testing.T, dir string) string {
	t.Helper()
	paths := segmentPaths(t, dir)
	if len(paths) != 1 {
		t.Fatalf("segments = %v, want one", paths)
	}
	return paths[0]
}

func readLines(t *testing.T, path string) [][]byte {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Split(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n"))
}

func writeLines(t *testing.T, path string, lines [][]byte) {
	t.Helper()
	var buf bytes.Buffer
	for _, l := range lines {
		buf.Write(l)
		buf.WriteByte('\n')
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o640); err != nil {
		t.Fatal(err)
	}
}

func parseLine(t *testing.T, b []byte) (entry.Line, entry.Body) {
	t.Helper()
	var l entry.Line
	if err := json.Unmarshal(b, &l); err != nil {
		t.Fatal(err)
	}
	body, err := l.Decode()
	if err != nil {
		t.Fatal(err)
	}
	return l, body
}

// forge rewrites lines from index from onward as an attacker holding only
// later keys would: each body is changed, re-chained to the line before it,
// and sealed with the next key from start.
func forge(t *testing.T, lines [][]byte, from int, start seal.Key) {
	t.Helper()
	prev := ""
	if from > 0 {
		l, _ := parseLine(t, lines[from-1])
		prev = l.Hash
	}
	key := start
	for i := from; i < len(lines); i++ {
		_, b := parseLine(t, lines[i])
		b.Prev = prev
		b.Harness = "forged"
		l, err := entry.Seal(b, key)
		if err != nil {
			t.Fatal(err)
		}
		lines[i] = l.Encode()
		prev = l.Hash
		key = seal.Next(key)
	}
}

func assertFailsAt(t *testing.T, r Report, breakSeq, macSeq uint64) {
	t.Helper()
	if r.OK() {
		t.Fatalf("tampered log verifies: %+v", r)
	}
	if r.ChainBreakSeq != breakSeq || r.ChainOK != (breakSeq == 0) {
		t.Fatalf("chain OK %v break at %d (%s), want break at %d", r.ChainOK, r.ChainBreakSeq, r.ChainBreak, breakSeq)
	}
	if r.MACChecked && (r.MACBadSeq != macSeq || r.MACOK != (macSeq == 0)) {
		t.Fatalf("MAC OK %v bad at %d, want bad at %d", r.MACOK, r.MACBadSeq, macSeq)
	}
}

func TestFlipByteInBody(t *testing.T) {
	l := newLog(t, 0)
	l.events(10)
	l.close()
	path := onlySegment(t, l.dir)
	lines := readLines(t, path)
	i := bytes.Index(lines[4], []byte(`"tool_pre"`))
	if i < 0 {
		t.Fatal("entry 5 has no tool_pre")
	}
	lines[4][i+1] ^= 0x20
	writeLines(t, path, lines)

	r := l.verify(l.root)
	assertFailsAt(t, r, 5, 0)
	if !strings.Contains(r.ChainBreak, "hash") {
		t.Fatalf("reason %q does not mention the hash", r.ChainBreak)
	}
	assertFailsAt(t, l.verify(), 5, 0)
}

func TestDeleteMiddleEntry(t *testing.T) {
	l := newLog(t, 0)
	l.events(10)
	l.close()
	path := onlySegment(t, l.dir)
	lines := readLines(t, path)
	writeLines(t, path, slices.Delete(lines, 4, 5))

	r := l.verify(l.root)
	assertFailsAt(t, r, 6, 0)
	if !strings.Contains(r.ChainBreak, "seq 6 follows seq 4") {
		t.Fatalf("reason = %q", r.ChainBreak)
	}
	assertFailsAt(t, l.verify(), 6, 0)
}

func TestReorderEntries(t *testing.T) {
	l := newLog(t, 0)
	l.events(10)
	l.close()
	path := onlySegment(t, l.dir)
	lines := readLines(t, path)
	lines[4], lines[5] = lines[5], lines[4]
	writeLines(t, path, lines)

	r := l.verify(l.root)
	assertFailsAt(t, r, 6, 0)
	if r.BreakCount < 2 {
		t.Fatalf("breaks = %+v, want 6 after 4 and then 5 after 6", r.Breaks)
	}
	assertFailsAt(t, l.verify(), 6, 0)
}

func TestDropMiddleSegment(t *testing.T) {
	l := newLog(t, 700)
	l.events(25)
	l.close()
	paths := segmentPaths(t, l.dir)
	if len(paths) < 3 {
		t.Fatalf("test needs three segments, got %v", paths)
	}
	if err := os.Remove(paths[1]); err != nil {
		t.Fatal(err)
	}
	var firstAfter uint64
	for _, rec := range records(t, l.dir) {
		if rec.Segment == filepath.Base(paths[2]) {
			firstAfter = rec.Body.Seq
			break
		}
	}

	r := l.verify(l.root)
	assertFailsAt(t, r, firstAfter, 0)
	if r.BreakCount != 1 {
		t.Fatalf("breaks = %+v, want one", r.Breaks)
	}
	assertFailsAt(t, l.verify(), firstAfter, 0)
}

func TestReplaceMAC(t *testing.T) {
	l := newLog(t, 0)
	l.events(10)
	l.close()
	path := onlySegment(t, l.dir)
	lines := readLines(t, path)
	victim, _ := parseLine(t, lines[6])
	donor, _ := parseLine(t, lines[7])
	victim.MAC = donor.MAC
	lines[6] = victim.Encode()
	writeLines(t, path, lines)

	r := l.verify(l.root)
	assertFailsAt(t, r, 0, 7)
	if !slices.Equal(r.BadMACs, []uint64{7}) {
		t.Fatalf("bad MACs = %v, want [7]", r.BadMACs)
	}
}

func TestRewriteEarlierEntryWithLaterKey(t *testing.T) {
	l := newLog(t, 0)
	l.events(20)
	l.close()
	path := onlySegment(t, l.dir)
	lines := readLines(t, path)
	forge(t, lines, 4, seal.At(l.root, 20))
	writeLines(t, path, lines)

	r := l.verify(l.root)
	assertFailsAt(t, r, 0, 5)
	if r.BadMACCount != 16 {
		t.Fatalf("bad MACs = %d, want every forged entry 5..20", r.BadMACCount)
	}
	if !l.verify().OK() {
		t.Fatal("a re-chained rewrite must pass the keyless check; only the MACs can catch it")
	}
}

func TestRewriteEntryWithoutRechainingBreaksTheNextLink(t *testing.T) {
	l := newLog(t, 0)
	l.events(10)
	l.close()
	path := onlySegment(t, l.dir)
	lines := readLines(t, path)
	rest := slices.Clone(lines[5:])
	forge(t, lines[:5], 4, seal.At(testRoot(0x66), 5))
	writeLines(t, path, append(lines[:5], rest...))

	r := l.verify(l.root)
	assertFailsAt(t, r, 6, 5)
	if !strings.Contains(r.ChainBreak, "entry 6") || !strings.Contains(r.ChainBreak, "does not link to entry 5") {
		t.Fatalf("reason = %q", r.ChainBreak)
	}
	assertFailsAt(t, l.verify(), 6, 0)
}

func TestCutTailThenAppendWithCurrentKey(t *testing.T) {
	cut := func(t *testing.T) (*testLog, seal.State) {
		t.Helper()
		l := newLog(t, 0)
		l.events(20)
		l.close()
		st, err := seal.LoadState(filepath.Join(l.dir, store.KeyFileName))
		if err != nil || st.Seq != 21 {
			t.Fatalf("key file = seq %d %v, want 21", st.Seq, err)
		}
		path := onlySegment(t, l.dir)
		writeLines(t, path, readLines(t, path)[:10])
		return l, st
	}

	t.Run("forged continuation", func(t *testing.T) {
		l, st := cut(t)
		path := onlySegment(t, l.dir)
		lines := readLines(t, path)
		for seq := 11; seq <= 13; seq++ {
			b := entry.Body{Seq: uint64(seq), TS: fmt.Sprintf("2026-12-19T10:00:%02d.000000000Z", seq), Kind: entry.KindHeartbeat}
			line, err := entry.Seal(b, seal.Key{})
			if err != nil {
				t.Fatal(err)
			}
			lines = append(lines, line.Encode())
		}
		forge(t, lines, 10, st.Key)
		writeLines(t, path, lines)

		r := l.verify(l.root)
		assertFailsAt(t, r, 0, 11)
		if !slices.Equal(r.BadMACs, []uint64{11, 12, 13}) {
			t.Fatalf("bad MACs = %v, want [11 12 13]", r.BadMACs)
		}
	})

	t.Run("daemon continues from the key", func(t *testing.T) {
		l, _ := cut(t)
		notes := l.open(0)
		if len(notes) != 1 || notes[0].Rule != store.RuleKeyLogMismatch {
			t.Fatalf("notes = %+v", notes)
		}
		l.events(3)
		l.close()
		r := l.verify(l.root)
		assertFailsAt(t, r, 21, 0)
		if !strings.Contains(r.ChainBreak, "seq 21 follows seq 10") {
			t.Fatalf("reason = %q", r.ChainBreak)
		}
	})
}

func TestCutTailOnlyShowsOldLastEntry(t *testing.T) {
	l := newLog(t, 0)
	bodies := l.events(20)
	l.close()
	path := onlySegment(t, l.dir)
	writeLines(t, path, readLines(t, path)[:10])

	r := l.verify(l.root)
	if !r.OK() {
		t.Fatalf("a cut tail with nothing appended must verify: %+v", r)
	}
	if r.Entries != 10 || r.LastSeq != 10 || !r.LastTS.Equal(ts(t, bodies[9])) {
		t.Fatalf("entries %d last seq %d at %v, want 10 entries ending at seq 10 %s", r.Entries, r.LastSeq, r.LastTS, bodies[9].TS)
	}
	if want := l.clk.Now().Sub(ts(t, bodies[9])); r.LastAge != want {
		t.Fatalf("LastAge = %v, want %v", r.LastAge, want)
	}
}

func TestForgedEntriesAfterKeyBehindRecoveryFailMAC(t *testing.T) {
	l := newLog(t, 0)
	l.events(5)
	l.close()
	path := onlySegment(t, l.dir)
	lines := readLines(t, path)
	forge(t, lines, 3, seal.At(testRoot(0x66), 4))
	writeLines(t, path, lines)
	if err := seal.SaveState(filepath.Join(l.dir, store.KeyFileName), seal.State{Seq: 3, Key: seal.At(l.root, 3)}); err != nil {
		t.Fatal(err)
	}
	notes := l.open(0)
	if len(notes) != 1 || notes[0].Rule != store.RuleKeyLogMismatch {
		t.Fatalf("notes = %+v", notes)
	}
	l.events(3)
	l.close()

	r := l.verify(l.root)
	assertFailsAt(t, r, 0, 4)
	if !slices.Equal(r.BadMACs, []uint64{4, 5}) {
		t.Fatalf("bad MACs = %v, want [4 5]; entries 6..8 are sealed with the real key", r.BadMACs)
	}
}

func TestHugeSeqJumpDoesNotStallOrBlindLaterChecks(t *testing.T) {
	l := newLog(t, 0)
	l.events(6)
	l.close()
	path := onlySegment(t, l.dir)
	lines := readLines(t, path)
	_, b := parseLine(t, lines[2])
	b.Seq = math.MaxUint64 / 2
	line, err := entry.Seal(b, seal.At(l.root, 3))
	if err != nil {
		t.Fatal(err)
	}
	lines[2] = line.Encode()
	writeLines(t, path, lines)

	r := l.verify(l.root)
	assertFailsAt(t, r, b.Seq, b.Seq)
	if !slices.Equal(r.BadMACs, []uint64{b.Seq}) {
		t.Fatalf("bad MACs = %v, want only the forged seq; 4..6 must still verify", r.BadMACs)
	}
}

func TestReportListsEveryProblemUpToALimit(t *testing.T) {
	l := newLog(t, 0)
	l.events(3)
	l.close()
	path := onlySegment(t, l.dir)
	lines := readLines(t, path)
	for range maxListed + 5 {
		lines = append(lines, []byte("garbage"))
	}
	writeLines(t, path, lines)

	r := l.verify(l.root)
	if r.BreakCount != maxListed+5 || len(r.Breaks) != maxListed {
		t.Fatalf("break count %d listed %d, want %d and %d", r.BreakCount, len(r.Breaks), maxListed+5, maxListed)
	}
	if r.Breaks[0].Seq != 4 || r.Breaks[1].Seq != 0 {
		t.Fatalf("breaks start %+v; only the first unreadable line follows a known seq", r.Breaks[:2])
	}
	if r.Entries != 3 {
		t.Fatalf("entries = %d, want 3", r.Entries)
	}
}

func TestKeyDerivationMatchesAt(t *testing.T) {
	root := testRoot(0x44)
	m := newMACChecker([]seal.Key{root})
	for _, seq := range []uint64{3, 9000, 9001, 2, 4097, 4096, 8193, 12000, 1} {
		got, ok := m.keyFor(seq)
		if !ok || got != seal.At(root, seq) {
			t.Fatalf("keyFor(%d) = %x %v, want At(root, %d)", seq, got[:4], ok, seq)
		}
	}
	if _, ok := m.keyFor(0); ok {
		t.Fatal("keyFor(0) succeeded; no entry has seq 0")
	}
	if _, ok := m.keyFor(12000 + maxJump + 1); ok {
		t.Fatal("a jump past maxJump was ratcheted")
	}
	if got, ok := m.keyFor(12001); !ok || got != seal.At(root, 12001) {
		t.Fatal("refusing a huge jump moved the ratchet")
	}
}
