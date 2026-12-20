package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/seal"
)

// buildLog writes a log whose first segment holds the entries 1 to n: the
// segment's header at seq 1 and the events 2 to n, event i at seq i. With a
// segment size that makes the log rotate, the headers of the later segments
// come on top.
func buildLog(t *testing.T, n int, o Options) (string, seal.Key) {
	t.Helper()
	dir, root := initDir(t)
	o.Dir = dir
	if o.Now == nil {
		o.Now = newClock().Now
	}
	s := mustOpen(t, o)
	for i := 2; i <= n; i++ {
		mustAppend(t, s, event(i))
	}
	mustClose(t, s)
	return dir, root
}

func setKey(t *testing.T, dir string, st seal.State) {
	t.Helper()
	if err := seal.SaveState(filepath.Join(dir, KeyFileName), st); err != nil {
		t.Fatal(err)
	}
}

func loadKey(t *testing.T, dir string) seal.State {
	t.Helper()
	st, err := seal.LoadState(filepath.Join(dir, KeyFileName))
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func openWithNotes(t *testing.T, dir string) (*Store, []RecoveryNote) {
	t.Helper()
	s, notes, err := Open(Options{Dir: dir, Now: newClock().Now})
	if err != nil {
		t.Fatal(err)
	}
	return s, notes
}

func onlyNote(t *testing.T, notes []RecoveryNote, rule string) RecoveryNote {
	t.Helper()
	if len(notes) != 1 || notes[0].Rule != rule {
		t.Fatalf("notes = %+v, want exactly one %q", notes, rule)
	}
	return notes[0]
}

func lastSegmentPath(t *testing.T, dir string) string {
	t.Helper()
	names := segmentNames(t, dir)
	return filepath.Join(dir, names[len(names)-1])
}

func TestTornTailIsTruncatedAndNoted(t *testing.T) {
	dir, root := buildLog(t, 3, Options{})
	path := lastSegmentPath(t, dir)
	clean, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	const fragment = `{"hash":"0123","mac":"45","body":{"seq":4,"ts"`
	appendBytes(t, path, fragment)

	s, notes := openWithNotes(t, dir)
	n := onlyNote(t, notes, RuleTornTail)
	if !strings.Contains(n.Message, strconv.Itoa(len(fragment))+" bytes") || !strings.Contains(n.Message, filepath.Base(path)) {
		t.Fatalf("note %q does not give the byte count and segment", n.Message)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, clean) {
		t.Fatal("segment was not truncated back to its last complete line")
	}
	b := mustAppend(t, s, event(4))
	if b.Seq != 4 {
		t.Fatalf("seq after recovery = %d, want 4", b.Seq)
	}
	mustClose(t, s)
	checkChain(t, readAll(t, dir), root)
}

func TestTornTailThatFillsANewSegmentIsRemoved(t *testing.T) {
	dir, root := buildLog(t, 3, Options{})
	orphan := filepath.Join(dir, "20261219-000000000004.jsonl")
	if err := os.WriteFile(orphan, []byte(`{"hash":"ab`), 0o640); err != nil {
		t.Fatal(err)
	}
	s, notes := openWithNotes(t, dir)
	onlyNote(t, notes, RuleTornTail)
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatalf("emptied segment still present: %v", err)
	}
	if b := mustAppend(t, s, event(4)); b.Seq != 4 {
		t.Fatalf("seq = %d, want 4", b.Seq)
	}
	mustClose(t, s)
	checkChain(t, readAll(t, dir), root)
}

func TestEmptyNewSegmentGetsHeader(t *testing.T) {
	dir, root := buildLog(t, 3, Options{})
	empty := filepath.Join(dir, "20261219-000000000004.jsonl")
	if err := os.WriteFile(empty, nil, 0o640); err != nil {
		t.Fatal(err)
	}
	s := mustOpen(t, Options{Dir: dir, Now: newClock().Now, SegmentMaxBytes: 1})
	mustAppend(t, s, event(4))
	mustClose(t, s)
	recs := readAll(t, dir)
	checkChain(t, recs, root)
	if recs[3].Body.Kind != entry.KindSegmentHeader || recs[3].Segment != filepath.Base(empty) {
		t.Fatalf("seq 4 = %s in %s, want the header of the new segment", recs[3].Body.Kind, recs[3].Segment)
	}
}

func TestKeyOneBehindRecovers(t *testing.T) {
	dir, root := buildLog(t, 3, Options{})
	setKey(t, dir, seal.State{Seq: 3, Key: seal.At(root, 3)})

	s, notes := openWithNotes(t, dir)
	n := onlyNote(t, notes, RuleKeyRecovered)
	if !strings.Contains(n.Message, "1 entry behind") {
		t.Fatalf("note %q does not say how far behind the key was", n.Message)
	}
	if st := loadKey(t, dir); st != (seal.State{Seq: 4, Key: seal.At(root, 4)}) {
		t.Fatalf("key file after recovery = seq %d, want 4 with At(root, 4)", st.Seq)
	}
	b := mustAppend(t, s, event(4))
	mustClose(t, s)
	if b.Seq != 4 {
		t.Fatalf("seq = %d, want 4", b.Seq)
	}
	checkChain(t, readAll(t, dir), root)
}

func TestKeyManyBehindRecoversWhenMACsMatch(t *testing.T) {
	dir, root := buildLog(t, 12, Options{SegmentMaxBytes: 700})
	if len(segmentNames(t, dir)) < 3 {
		t.Fatal("test needs a log spread over several segments")
	}
	setKey(t, dir, seal.State{Seq: 2, Key: seal.At(root, 2)})
	s, notes := openWithNotes(t, dir)
	onlyNote(t, notes, RuleKeyRecovered)
	lastSeq, _, _ := s.Last()
	if st := loadKey(t, dir); st != (seal.State{Seq: lastSeq + 1, Key: seal.At(root, lastSeq+1)}) {
		t.Fatalf("key file = seq %d, want %d", st.Seq, lastSeq+1)
	}
	b := mustAppend(t, s, event(99))
	mustClose(t, s)
	if b.Seq != lastSeq+1 {
		t.Fatalf("seq = %d, want %d", b.Seq, lastSeq+1)
	}
	checkChain(t, readAll(t, dir), root)
}

func TestKeyAheadOfLogNotesMismatch(t *testing.T) {
	dir, root := buildLog(t, 3, Options{})
	recs := readAll(t, dir)
	setKey(t, dir, seal.State{Seq: 7, Key: seal.At(root, 7)})

	s, notes := openWithNotes(t, dir)
	n := onlyNote(t, notes, RuleKeyLogMismatch)
	if !strings.Contains(n.Message, "7") || !strings.Contains(n.Message, "3") {
		t.Fatalf("note %q does not name both positions", n.Message)
	}
	if !n.KeyAhead {
		t.Fatal("note does not mark the key as ahead of the log")
	}
	if seq, hash, _ := s.Last(); seq != 3 || hash != recs[2].Line.Hash {
		t.Fatalf("Last() = %d %q, want the log's last entry", seq, hash)
	}
	b := mustAppend(t, s, event(4))
	mustClose(t, s)
	if b.Seq != 7 || b.Prev != recs[2].Line.Hash {
		t.Fatalf("next entry seq %d prev %q, want seq 7 linked to entry 3", b.Seq, b.Prev)
	}
	after := readAll(t, dir)
	if !after[3].Line.MACOK(seal.At(root, 7)) {
		t.Fatal("entry 7 is not sealed with the key file's key")
	}
}

func TestKeyAheadOfEmptyLogNotesMismatch(t *testing.T) {
	dir, root := initDir(t)
	setKey(t, dir, seal.State{Seq: 5, Key: seal.At(root, 5)})
	s, notes := openWithNotes(t, dir)
	// With every entry gone the log's chains are gone as well, which a
	// note of its own says, at this start and at every later one.
	if len(notes) != 2 || notes[0].Rule != RuleChainsLost || !strings.Contains(notes[0].Message, "the key file is at seq 5 and the log has no entries") {
		t.Fatalf("notes = %+v, want log-chains-lost and key-log-mismatch", notes)
	}
	if n := onlyNote(t, notes[1:], RuleKeyLogMismatch); !n.KeyAhead {
		t.Fatal("note does not mark the key as ahead of the empty log")
	}
	b := mustAppend(t, s, event(1))
	mustClose(t, s)
	// The log continues at the key's seq with the header of its first
	// segment, which names no chain: with every segment gone, the store no
	// longer knows the chains of the log.
	recs := readAll(t, dir)
	if hdr := recs[0]; len(recs) != 2 || hdr.Body.Seq != 5 || hdr.Body.Prev != "" || hdr.Body.Kind != entry.KindSegmentHeader || string(hdr.Body.Data) != `{"prev_segment":""}` {
		t.Fatalf("first entry: %+v", hdr.Body)
	}
	if b.Seq != 6 || b.Prev != recs[0].Line.Hash {
		t.Fatalf("seq %d prev %q, want 6 linked to the header", b.Seq, b.Prev)
	}
	if names := segmentNames(t, dir); len(names) != 1 || names[0] != "20261219-000000000005.jsonl" {
		t.Fatalf("segments = %v", names)
	}
}

func TestKeyBehindWithForgedEntriesNotesMismatch(t *testing.T) {
	dir, root := buildLog(t, 5, Options{})
	forgeTail(t, dir, 4, testRoot(0x66))
	setKey(t, dir, seal.State{Seq: 3, Key: seal.At(root, 3)})

	s, notes := openWithNotes(t, dir)
	n := onlyNote(t, notes, RuleKeyLogMismatch)
	if !strings.Contains(n.Message, "entry 4") {
		t.Fatalf("note %q does not name the first entry that failed", n.Message)
	}
	if n.KeyAhead {
		t.Fatal("a key behind the log is marked as ahead")
	}
	if st := loadKey(t, dir); st != (seal.State{Seq: 6, Key: seal.At(root, 6)}) {
		t.Fatalf("key file = seq %d, want 6 with At(root, 6)", st.Seq)
	}
	_, lastHash, _ := s.Last()
	b := mustAppend(t, s, event(6))
	mustClose(t, s)
	if b.Seq != 6 || b.Prev != lastHash {
		t.Fatalf("next entry seq %d prev %q, want seq 6 linked to the last line", b.Seq, b.Prev)
	}
	recs := readAll(t, dir)
	assertNoSeqReused(t, recs)
	if !recs[len(recs)-1].Line.MACOK(seal.At(root, 6)) {
		t.Fatal("new entry is not sealed with the real key for seq 6")
	}
	if recs[3].Line.MACOK(seal.At(root, 4)) {
		t.Fatal("forged entry 4 verifies; the test did not forge it")
	}
}

func TestRotationAfterKeyBehindMismatch(t *testing.T) {
	dir, root := buildLog(t, 5, Options{})
	forgeTail(t, dir, 4, testRoot(0x66))
	setKey(t, dir, seal.State{Seq: 3, Key: seal.At(root, 3)})
	s, notes, err := Open(Options{Dir: dir, Now: newClock().Now, SegmentMaxBytes: 1})
	if err != nil {
		t.Fatal(err)
	}
	onlyNote(t, notes, RuleKeyLogMismatch)
	for i := 6; i <= 8; i++ {
		mustAppend(t, s, event(i))
	}
	mustClose(t, s)

	want := []string{
		"20261219-000000000001.jsonl",
		"20261219-000000000006.jsonl",
		"20261219-000000000008.jsonl",
		"20261219-000000000010.jsonl",
	}
	if got := segmentNames(t, dir); !slices.Equal(got, want) {
		t.Fatalf("segments = %v, want %v", got, want)
	}
	recs := readAll(t, dir)
	assertNoSeqReused(t, recs)
	if len(recs) != 11 {
		t.Fatalf("got %d records, want 11", len(recs))
	}
	prev := ""
	for i, r := range recs {
		if r.Body.Seq != uint64(i+1) || r.Body.Prev != prev || !r.Line.HashOK() {
			t.Fatalf("hash chain broken at seq %d", r.Body.Seq)
		}
		prev = r.Line.Hash
		forged := r.Body.Seq == 4 || r.Body.Seq == 5
		if r.Line.MACOK(seal.At(root, r.Body.Seq)) == forged {
			t.Fatalf("seq %d MAC validity is wrong (forged = %v)", r.Body.Seq, forged)
		}
	}
}

func TestKeyBehindWithAlteredBodyNotesMismatch(t *testing.T) {
	dir, root := buildLog(t, 4, Options{})
	path := lastSegmentPath(t, dir)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	altered := bytes.Replace(raw, []byte(`"n" : 4`), []byte(`"n" : 5`), 1)
	if bytes.Equal(altered, raw) {
		t.Fatal("test did not alter the body")
	}
	if err := os.WriteFile(path, altered, 0o640); err != nil {
		t.Fatal(err)
	}
	setKey(t, dir, seal.State{Seq: 3, Key: seal.At(root, 3)})
	s, notes := openWithNotes(t, dir)
	n := onlyNote(t, notes, RuleKeyLogMismatch)
	if !strings.Contains(n.Message, "entry 4") {
		t.Fatalf("note %q does not name entry 4", n.Message)
	}
	if b := mustAppend(t, s, event(5)); b.Seq != 5 {
		t.Fatalf("seq = %d, want 5", b.Seq)
	}
	mustClose(t, s)
	if !lastRecord(t, dir).Line.MACOK(seal.At(root, 5)) {
		t.Fatal("entry 5 is not sealed with the real key for seq 5")
	}
}

func TestKeyBehindWithMissingEntryNotesMismatch(t *testing.T) {
	dir, root := buildLog(t, 5, Options{})
	path := lastSegmentPath(t, dir)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.SplitAfter(raw, []byte("\n"))
	without := bytes.Join(append(append([][]byte(nil), lines[:2]...), lines[3:]...), nil)
	if err := os.WriteFile(path, without, 0o640); err != nil {
		t.Fatal(err)
	}
	setKey(t, dir, seal.State{Seq: 2, Key: seal.At(root, 2)})
	s, notes := openWithNotes(t, dir)
	n := onlyNote(t, notes, RuleKeyLogMismatch)
	if !strings.Contains(n.Message, "seq 4 follows seq 2") {
		t.Fatalf("note %q does not describe the gap", n.Message)
	}
	if b := mustAppend(t, s, event(6)); b.Seq != 6 {
		t.Fatalf("seq = %d, want 6", b.Seq)
	}
	mustClose(t, s)
	assertNoSeqReused(t, readAll(t, dir))
}

func TestKeyBehindPositionMissingFromLogNotesMismatch(t *testing.T) {
	dir, root := buildLog(t, 5, Options{})
	path := lastSegmentPath(t, dir)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.SplitAfter(raw, []byte("\n"))
	if err := os.WriteFile(path, bytes.Join(lines[3:], nil), 0o640); err != nil {
		t.Fatal(err)
	}
	setKey(t, dir, seal.State{Seq: 2, Key: seal.At(root, 2)})
	s, notes := openWithNotes(t, dir)
	// The lines that were cut held the log's only segment header.
	if len(notes) != 2 || notes[0].Rule != RuleChainsLost || !strings.Contains(notes[0].Message, "no segment header that names a key chain is left in the log") {
		t.Fatalf("notes = %+v, want log-chains-lost and key-log-mismatch", notes)
	}
	n := onlyNote(t, notes[1:], RuleKeyLogMismatch)
	if !strings.Contains(n.Message, "entry 2 is not in the log") {
		t.Fatalf("note %q", n.Message)
	}
	if st := loadKey(t, dir); st != (seal.State{Seq: 6, Key: seal.At(root, 6)}) {
		t.Fatalf("key file = seq %d, want 6", st.Seq)
	}
	mustClose(t, s)
}

func TestTornTailAndKeyNotesTogether(t *testing.T) {
	dir, root := buildLog(t, 3, Options{})
	appendBytes(t, lastSegmentPath(t, dir), `{"hash":`)
	setKey(t, dir, seal.State{Seq: 3, Key: seal.At(root, 3)})
	s, notes := openWithNotes(t, dir)
	mustClose(t, s)
	if len(notes) != 2 || notes[0].Rule != RuleTornTail || notes[1].Rule != RuleKeyRecovered {
		t.Fatalf("notes = %+v, want torn-tail then key-recovered", notes)
	}
}

func TestKeySeqZeroFailsOpen(t *testing.T) {
	dir, _ := initDir(t)
	setKey(t, dir, seal.State{Seq: 0})
	if _, _, err := Open(Options{Dir: dir}); err == nil {
		t.Fatal("expected an error")
	}
}

// forgeTail rewrites every entry from seq onward in a single-segment log,
// re-chained and sealed with a key the forger made up, as an attacker without
// the real key would.
func forgeTail(t *testing.T, dir string, from uint64, fake seal.Key) {
	t.Helper()
	path := lastSegmentPath(t, dir)
	recs := readAll(t, dir)
	var out []byte
	prev := ""
	key := seal.At(fake, from)
	for _, r := range recs {
		if r.Body.Seq < from {
			out = append(out, r.Line.Encode()...)
			out = append(out, '\n')
			prev = r.Line.Hash
			continue
		}
		b := r.Body
		b.Prev = prev
		b.Harness = "forged"
		l, err := entry.Seal(b, key)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, l.Encode()...)
		out = append(out, '\n')
		prev = l.Hash
		key = seal.Next(key)
	}
	if err := os.WriteFile(path, out, 0o640); err != nil {
		t.Fatal(err)
	}
}

func assertNoSeqReused(t *testing.T, recs []Record) {
	t.Helper()
	seen := map[uint64]bool{}
	for _, r := range recs {
		if seen[r.Body.Seq] {
			t.Fatalf("seq %d appears twice", r.Body.Seq)
		}
		seen[r.Body.Seq] = true
	}
}

func lastRecord(t *testing.T, dir string) Record {
	t.Helper()
	recs := readAll(t, dir)
	return recs[len(recs)-1]
}

func readLenient(dir string) ([]Record, int) {
	var recs []Record
	bad := 0
	for rec, err := range Read(dir) {
		if err != nil {
			bad++
			continue
		}
		recs = append(recs, rec)
	}
	return recs, bad
}

func noteRules(notes []RecoveryNote) []string {
	var rules []string
	for _, n := range notes {
		rules = append(rules, n.Rule)
	}
	return rules
}

func TestCorruptLastLineIsKeptAndNewSegmentStarted(t *testing.T) {
	dir, root := buildLog(t, 2, Options{})
	path := lastSegmentPath(t, dir)
	appendBytes(t, path, "garbage\n")
	damaged, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	s, notes := openWithNotes(t, dir)
	if got := noteRules(notes); !slices.Equal(got, []string{RuleLogCorrupt, RuleKeyLogMismatch}) {
		t.Fatalf("notes = %+v, want log-corrupt then key-log-mismatch", notes)
	}
	if !strings.Contains(notes[0].Message, filepath.Base(path)) {
		t.Fatalf("note %q does not name the segment", notes[0].Message)
	}
	if seq, hash, ts := s.Last(); seq != 0 || hash != "" || !ts.IsZero() {
		t.Fatalf("Last() = %d %q %v, want zero values after a corrupt tail", seq, hash, ts)
	}
	hdr := mustAppend(t, s, event(3))
	mustClose(t, s)

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(after, damaged) {
		t.Fatal("the damaged segment was modified")
	}
	names := segmentNames(t, dir)
	if want := []string{filepath.Base(path), "20261219-000000000004.jsonl"}; !slices.Equal(names, want) {
		t.Fatalf("segments = %v, want %v", names, want)
	}
	recs, bad := readLenient(dir)
	if bad != 1 || len(recs) != 4 {
		t.Fatalf("read %d records and %d bad lines, want 4 and 1", len(recs), bad)
	}
	first := recs[2]
	if first.Body.Seq != 4 || first.Body.Prev != "" || first.Body.Kind != entry.KindSegmentHeader {
		t.Fatalf("first entry after the damage = %+v, want header seq 4 with empty prev", first.Body)
	}
	if string(first.Body.Data) != `{"prev_segment":"`+filepath.Base(path)+`","chain":`+chain0(root)+`}` {
		t.Fatalf("header data = %s", first.Body.Data)
	}
	if hdr.Seq != 5 || hdr.Prev != first.Line.Hash {
		t.Fatalf("event after header: seq %d prev %q", hdr.Seq, hdr.Prev)
	}
	for _, r := range recs[2:] {
		if !r.Line.MACOK(seal.At(root, r.Body.Seq)) {
			t.Fatalf("seq %d is not sealed with the real key", r.Body.Seq)
		}
	}

	s = mustOpen(t, Options{Dir: dir, Now: newClock().Now})
	if b := mustAppend(t, s, event(5)); b.Seq != 6 {
		t.Fatalf("seq after a clean reopen = %d, want 6", b.Seq)
	}
	mustClose(t, s)
}

func TestCorruptTrailingLinesAreCountedForNextSeq(t *testing.T) {
	t.Run("after readable entries", func(t *testing.T) {
		dir, root := buildLog(t, 2, Options{})
		appendBytes(t, lastSegmentPath(t, dir), "garbage-3\ngarbage-4\ngarbage-5\n")
		s, notes := openWithNotes(t, dir)
		if got := noteRules(notes); !slices.Equal(got, []string{RuleLogCorrupt, RuleKeyLogMismatch}) {
			t.Fatalf("notes = %+v", notes)
		}
		if !strings.Contains(notes[1].Message, "seq 5") {
			t.Fatalf("note %q does not name the highest seq the log may hold", notes[1].Message)
		}
		if st := loadKey(t, dir); st != (seal.State{Seq: 6, Key: seal.At(root, 6)}) {
			t.Fatalf("key file = seq %d, want 6", st.Seq)
		}
		b := mustAppend(t, s, event(6))
		mustClose(t, s)
		if b.Seq != 7 {
			t.Fatalf("seq = %d, want 7 (header at 6)", b.Seq)
		}
		recs, bad := readLenient(dir)
		if bad != 3 {
			t.Fatalf("bad lines = %d, want 3", bad)
		}
		if hdr := recs[2]; hdr.Body.Seq != 6 || hdr.Body.Prev != "" || !hdr.Line.MACOK(seal.At(root, 6)) {
			t.Fatalf("first entry after the damage = %+v", hdr.Body)
		}
	})
	t.Run("whole newest segment", func(t *testing.T) {
		dir, root := buildLog(t, 3, Options{})
		damaged := filepath.Join(dir, "20261219-000000000004.jsonl")
		if err := os.WriteFile(damaged, []byte("garbage-4\ngarbage-5\n"), 0o640); err != nil {
			t.Fatal(err)
		}
		s, notes := openWithNotes(t, dir)
		if got := noteRules(notes); !slices.Equal(got, []string{RuleLogCorrupt, RuleKeyLogMismatch}) {
			t.Fatalf("notes = %+v", notes)
		}
		if st := loadKey(t, dir); st != (seal.State{Seq: 6, Key: seal.At(root, 6)}) {
			t.Fatalf("key file = seq %d, want 6", st.Seq)
		}
		mustAppend(t, s, event(6))
		mustClose(t, s)
		names := segmentNames(t, dir)
		if names[len(names)-1] != "20261219-000000000006.jsonl" {
			t.Fatalf("segments = %v, want a new one starting at seq 6", names)
		}
	})
	t.Run("seq zero line counts as unusable", func(t *testing.T) {
		dir, root := buildLog(t, 2, Options{})
		l, err := entry.Seal(entry.Body{Seq: 0, TS: "2026-12-19T10:00:00.000000000Z", Kind: entry.KindHeartbeat}, seal.At(root, 3))
		if err != nil {
			t.Fatal(err)
		}
		appendBytes(t, lastSegmentPath(t, dir), "garbage-3\n"+string(l.Encode())+"\n")
		s, _ := openWithNotes(t, dir)
		b := mustAppend(t, s, event(5))
		mustClose(t, s)
		if b.Seq != 6 {
			t.Fatalf("seq = %d, want 6 (header at 5)", b.Seq)
		}
	})
}

var segmentFailures = map[string]func(root *os.Root, name string) (*os.File, error){
	"open": func(*os.Root, string) (*os.File, error) {
		return nil, syscall.EIO
	},
	"read": func(root *os.Root, name string) (*os.File, error) {
		// A write-only handle makes every read fail, even for root.
		return root.OpenFile(name, os.O_WRONLY, 0)
	},
}

func failSegment(t *testing.T, segment string, fail func(*os.Root, string) (*os.File, error)) {
	t.Helper()
	orig := openSegment
	t.Cleanup(func() { openSegment = orig })
	openSegment = func(root *os.Root, n string) (*os.File, error) {
		if n == segment {
			return fail(root, n)
		}
		return orig(root, n)
	}
}

func assertOpenIOError(t *testing.T, dir, failure string) {
	t.Helper()
	s, notes, err := Open(Options{Dir: dir, Now: newClock().Now})
	if err == nil {
		_ = s.Close()
		t.Fatalf("Open succeeded with notes %+v, want the I/O error", notes)
	}
	var le *LineError
	if errors.As(err, &le) {
		t.Fatalf("err = %v, want an I/O error, not a line error", err)
	}
	if failure == "open" && !errors.Is(err, syscall.EIO) {
		t.Fatalf("err = %v, want EIO", err)
	}
}

func TestCorruptTailFailsOpenOnSegmentIOError(t *testing.T) {
	for name, fail := range segmentFailures {
		t.Run(name, func(t *testing.T) {
			dir, _ := buildLog(t, 3, Options{SegmentMaxBytes: 1})
			appendBytes(t, lastSegmentPath(t, dir), "garbage\n")
			failSegment(t, segmentNames(t, dir)[0], fail)
			assertOpenIOError(t, dir, name)
		})
	}
}

func TestKeyBehindFailsOpenOnSegmentIOError(t *testing.T) {
	for name, fail := range segmentFailures {
		t.Run(name, func(t *testing.T) {
			dir, root := buildLog(t, 4, Options{SegmentMaxBytes: 1})
			names := segmentNames(t, dir)
			if len(names) != 3 {
				t.Fatalf("segments = %v, want three", names)
			}
			setKey(t, dir, seal.State{Seq: 2, Key: seal.At(root, 2)})
			failSegment(t, names[1], fail)
			assertOpenIOError(t, dir, name)
		})
	}
}

func TestKeyBehindWithUnreadableLineNotesMismatch(t *testing.T) {
	dir, root := buildLog(t, 4, Options{})
	path := lastSegmentPath(t, dir)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.SplitAfter(raw, []byte("\n"))
	damaged := bytes.Join(append(append(append([][]byte(nil), lines[:2]...), []byte("garbage\n")), lines[2:]...), nil)
	if err := os.WriteFile(path, damaged, 0o640); err != nil {
		t.Fatal(err)
	}
	setKey(t, dir, seal.State{Seq: 2, Key: seal.At(root, 2)})
	s, notes := openWithNotes(t, dir)
	n := onlyNote(t, notes, RuleKeyLogMismatch)
	if !strings.Contains(n.Message, "unreadable line follows seq 2") {
		t.Fatalf("note %q does not describe the unreadable line", n.Message)
	}
	if b := mustAppend(t, s, event(5)); b.Seq != 5 {
		t.Fatalf("seq = %d, want 5", b.Seq)
	}
	mustClose(t, s)
}

func TestUnusableLastEntryFieldsAreLogCorrupt(t *testing.T) {
	cases := map[string]entry.Body{
		"bad time": {Seq: 3, TS: "yesterday", Kind: entry.KindHeartbeat},
		"seq zero": {Seq: 0, TS: "2026-12-19T10:00:00.000000000Z", Kind: entry.KindHeartbeat},
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			dir, root := buildLog(t, 2, Options{})
			l, err := entry.Seal(body, seal.At(root, 3))
			if err != nil {
				t.Fatal(err)
			}
			appendBytes(t, lastSegmentPath(t, dir), string(l.Encode())+"\n")
			setKey(t, dir, seal.State{Seq: 4, Key: seal.At(root, 4)})
			s, notes := openWithNotes(t, dir)
			onlyNote(t, notes, RuleLogCorrupt)
			b := mustAppend(t, s, event(4))
			mustClose(t, s)
			if b.Seq != 5 {
				t.Fatalf("seq = %d, want 5 (header at 4)", b.Seq)
			}
		})
	}
	t.Run("bad hash", func(t *testing.T) {
		dir, root := buildLog(t, 2, Options{})
		appendBytes(t, lastSegmentPath(t, dir), `{"hash":"xyz","mac":"00","body":{"seq":3,"ts":"2026-12-19T10:00:00.000000000Z","prev":"","kind":"event"}}`+"\n")
		setKey(t, dir, seal.State{Seq: 4, Key: seal.At(root, 4)})
		s, notes := openWithNotes(t, dir)
		onlyNote(t, notes, RuleLogCorrupt)
		b := mustAppend(t, s, event(4))
		mustClose(t, s)
		if b.Seq != 5 {
			t.Fatalf("seq = %d, want 5 (header at 4)", b.Seq)
		}
	})
}

func TestCorruptTailWithKeyBehindKnownSeqsAdvancesKey(t *testing.T) {
	dir, root := buildLog(t, 5, Options{})
	appendBytes(t, lastSegmentPath(t, dir), "{not json}\n")
	setKey(t, dir, seal.State{Seq: 3, Key: seal.At(root, 3)})
	s, notes := openWithNotes(t, dir)
	if got := noteRules(notes); !slices.Equal(got, []string{RuleLogCorrupt, RuleKeyLogMismatch}) {
		t.Fatalf("notes = %+v", notes)
	}
	if st := loadKey(t, dir); st != (seal.State{Seq: 7, Key: seal.At(root, 7)}) {
		t.Fatalf("key file = seq %d, want 7", st.Seq)
	}
	b := mustAppend(t, s, event(6))
	mustClose(t, s)
	if b.Seq != 8 {
		t.Fatalf("seq = %d, want 8 (header at 7)", b.Seq)
	}
	recs, _ := readLenient(dir)
	assertNoSeqReused(t, recs)
	if hdr := recs[5]; hdr.Body.Seq != 7 || hdr.Body.Prev != "" || !hdr.Line.MACOK(seal.At(root, 7)) {
		t.Fatalf("first entry after the damage = %+v", hdr.Body)
	}
}

func TestCorruptTailWithKeyAheadContinuesAtKey(t *testing.T) {
	dir, root := buildLog(t, 2, Options{})
	appendBytes(t, lastSegmentPath(t, dir), "garbage\n")
	setKey(t, dir, seal.State{Seq: 9, Key: seal.At(root, 9)})
	s, notes := openWithNotes(t, dir)
	onlyNote(t, notes, RuleLogCorrupt)
	mustAppend(t, s, event(3))
	mustClose(t, s)
	recs, _ := readLenient(dir)
	if hdr := recs[2]; hdr.Body.Seq != 9 || hdr.Body.Prev != "" || !hdr.Line.MACOK(seal.At(root, 9)) {
		t.Fatalf("first entry after the damage = %+v", hdr.Body)
	}
}

func TestCorruptOnlyLineOfNewestSegmentAvoidsItsName(t *testing.T) {
	dir, root := buildLog(t, 3, Options{})
	damaged := filepath.Join(dir, "20261219-000000000004.jsonl")
	if err := os.WriteFile(damaged, []byte("garbage\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	setKey(t, dir, seal.State{Seq: 4, Key: seal.At(root, 4)})
	s, notes := openWithNotes(t, dir)
	if got := noteRules(notes); !slices.Equal(got, []string{RuleLogCorrupt, RuleKeyLogMismatch}) {
		t.Fatalf("notes = %+v", notes)
	}
	mustAppend(t, s, event(4))
	mustClose(t, s)
	raw, err := os.ReadFile(damaged)
	if err != nil || string(raw) != "garbage\n" {
		t.Fatalf("damaged segment changed: %q %v", raw, err)
	}
	names := segmentNames(t, dir)
	if names[len(names)-1] != "20261219-000000000005.jsonl" {
		t.Fatalf("segments = %v, want a new one starting at seq 5", names)
	}
}
