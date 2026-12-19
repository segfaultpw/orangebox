package store

import (
	"bytes"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/seal"
)

// buildLog appends n events to a fresh log and returns its directory and root.
func buildLog(t *testing.T, n int, o Options) (string, seal.Key) {
	t.Helper()
	dir, root := initDir(t)
	o.Dir = dir
	if o.Now == nil {
		o.Now = newClock().Now
	}
	s := mustOpen(t, o)
	for i := 1; i <= n; i++ {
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
	onlyNote(t, notes, RuleKeyLogMismatch)
	b := mustAppend(t, s, event(1))
	mustClose(t, s)
	if b.Seq != 5 || b.Prev != "" {
		t.Fatalf("seq %d prev %q, want 5 and empty", b.Seq, b.Prev)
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
	if st := loadKey(t, dir); st != (seal.State{Seq: 3, Key: seal.At(root, 3)}) {
		t.Fatalf("key file changed to seq %d on a mismatch", st.Seq)
	}
	_, lastHash, _ := s.Last()
	b := mustAppend(t, s, event(6))
	mustClose(t, s)
	if b.Seq != 3 || b.Prev != lastHash {
		t.Fatalf("next entry seq %d prev %q, want seq 3 linked to the last line", b.Seq, b.Prev)
	}
	recs := readAll(t, dir)
	if !recs[len(recs)-1].Line.MACOK(seal.At(root, 3)) {
		t.Fatal("new entry is not sealed with the key file's key")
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
	mustClose(t, s)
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
	mustClose(t, s)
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
	n := onlyNote(t, notes, RuleKeyLogMismatch)
	if !strings.Contains(n.Message, "entry 2 is not in the log") {
		t.Fatalf("note %q", n.Message)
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

func TestCorruptLastLineFailsOpen(t *testing.T) {
	dir, _ := buildLog(t, 2, Options{})
	appendBytes(t, lastSegmentPath(t, dir), "garbage\n")
	if _, _, err := Open(Options{Dir: dir}); err == nil || !strings.Contains(err.Error(), "last entry") {
		t.Fatalf("err = %v, want an error about the last entry", err)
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

func TestLastEntryWithBadTimeFailsOpen(t *testing.T) {
	dir, root := buildLog(t, 1, Options{})
	l, err := entry.Seal(entry.Body{Seq: 2, TS: "yesterday", Kind: entry.KindHeartbeat}, seal.At(root, 2))
	if err != nil {
		t.Fatal(err)
	}
	appendBytes(t, lastSegmentPath(t, dir), string(l.Encode())+"\n")
	if _, _, err := Open(Options{Dir: dir}); err == nil || !strings.Contains(err.Error(), "bad time") {
		t.Fatalf("err = %v, want a bad time error", err)
	}
}

func TestKeyBehindRecoversFromTheLastRunAfterAnEarlierMismatch(t *testing.T) {
	dir, root := buildLog(t, 5, Options{})
	setKey(t, dir, seal.State{Seq: 3, Key: seal.At(root, 3)})
	forgeTail(t, dir, 3, testRoot(0x77))
	s, notes := openWithNotes(t, dir)
	onlyNote(t, notes, RuleKeyLogMismatch)
	mustAppend(t, s, event(6))
	mustAppend(t, s, event(7))
	mustClose(t, s)

	setKey(t, dir, seal.State{Seq: 3, Key: seal.At(root, 3)})
	s, notes = openWithNotes(t, dir)
	onlyNote(t, notes, RuleKeyRecovered)
	b := mustAppend(t, s, event(8))
	mustClose(t, s)
	if b.Seq != 5 {
		t.Fatalf("seq = %d, want 5 after the run 3, 4 that followed the forged entries", b.Seq)
	}
}
