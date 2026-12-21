package store

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/seal"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) Now() time.Time          { return c.t }
func (c *fakeClock) Advance(d time.Duration) { c.t = c.t.Add(d) }

func newClock() *fakeClock {
	return &fakeClock{t: time.Date(2026, 12, 19, 10, 0, 0, 123456789, time.UTC)}
}

func testRoot(b byte) seal.Key {
	var k seal.Key
	for i := range k {
		k[i] = b
	}
	return k
}

func initDir(t *testing.T) (string, seal.Key) {
	t.Helper()
	dir := t.TempDir()
	root := testRoot(0x11)
	if err := Seed(dir, root); err != nil {
		t.Fatal(err)
	}
	return dir, root
}

func mustOpen(t *testing.T, o Options) *Store {
	t.Helper()
	s, notes, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	if len(notes) != 0 {
		t.Fatalf("unexpected recovery notes: %+v", notes)
	}
	return s
}

func mustAppend(t *testing.T, s *Store, d Draft) entry.Body {
	t.Helper()
	b, err := s.Append(d)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustClose(t *testing.T, s *Store) {
	t.Helper()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

func event(n int) Draft {
	return Draft{
		Kind:    entry.KindEvent,
		Peer:    &entry.Peer{UID: 1000, GID: 1000, PID: int32(100 + n)},
		Harness: "claude-code",
		Norm:    json.RawMessage(`{"event":"tool_pre","n":` + strconv.Itoa(n) + `}`),
		Raw:     json.RawMessage(`{ "hook_event_name" : "PreToolUse", "n" : ` + strconv.Itoa(n) + ` }`),
	}
}

func readAll(t *testing.T, dir string) []Record {
	t.Helper()
	var out []Record
	for rec, err := range Read(dir) {
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, rec)
	}
	return out
}

// chain0 is the tag-bearing chain of a log whose first key is root.
func chain0(root seal.Key) string {
	return `{"ordinal":0,"start":1,"tag":"` + ChainTag(root, 0) + `"}`
}

// afterHeader checks that recs starts with the header of a log's first
// segment at seq 1 and returns the entries after it.
func afterHeader(t *testing.T, recs []Record) []Record {
	t.Helper()
	if len(recs) == 0 || recs[0].Body.Kind != entry.KindSegmentHeader || recs[0].Body.Seq != 1 || recs[0].Body.Prev != "" ||
		string(recs[0].Body.Data) != `{"prev_segment":"","chain":`+chain0(testRoot(0x11))+`}` {
		t.Fatalf("the log does not start with the first segment's header: %+v", recs)
	}
	return recs[1:]
}

func segmentNames(t *testing.T, dir string) []string {
	t.Helper()
	segs, err := listSegments(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, s := range segs {
		names = append(names, s.name)
	}
	return names
}

func checkChain(t *testing.T, recs []Record, root seal.Key) {
	t.Helper()
	// The first entry is sealed with the seal start state of the root.
	key := seal.Start(root)
	prev := ""
	for i, r := range recs {
		if want := uint64(i + 1); r.Body.Seq != want {
			t.Fatalf("record %d has seq %d, want %d", i, r.Body.Seq, want)
		}
		if r.Body.Prev != prev {
			t.Fatalf("seq %d prev = %q, want %q", r.Body.Seq, r.Body.Prev, prev)
		}
		if !r.Line.HashOK() {
			t.Fatalf("seq %d hash does not match its body", r.Body.Seq)
		}
		if !r.Line.MACOK(key) {
			t.Fatalf("seq %d MAC does not verify", r.Body.Seq)
		}
		key = seal.Next(key)
		prev = r.Line.Hash
	}
}

func TestAppendAssignsSeqPrevAndTS(t *testing.T) {
	dir, _ := initDir(t)
	clk := newClock()
	s := mustOpen(t, Options{Dir: dir, Now: clk.Now})
	var bodies []entry.Body
	var times []time.Time
	for i := 1; i <= 3; i++ {
		times = append(times, clk.Now())
		bodies = append(bodies, mustAppend(t, s, event(i)))
		clk.Advance(1500 * time.Millisecond)
	}
	mustClose(t, s)

	all := readAll(t, dir)
	recs := afterHeader(t, all)
	if len(recs) != 3 {
		t.Fatalf("got %d records after the header, want 3", len(recs))
	}
	prev := all[0].Line.Hash
	for i, r := range recs {
		if r.Body.Seq != uint64(i+2) {
			t.Fatalf("seq = %d, want %d", r.Body.Seq, i+2)
		}
		if r.Body.Prev != prev {
			t.Fatalf("seq %d prev = %q, want %q", r.Body.Seq, r.Body.Prev, prev)
		}
		wantTS := times[i].UTC().Format("2006-01-02T15:04:05.000000000Z07:00")
		if r.Body.TS != wantTS {
			t.Fatalf("seq %d ts = %q, want %q", r.Body.Seq, r.Body.TS, wantTS)
		}
		if r.Body.Kind != entry.KindEvent || r.Body.Harness != "claude-code" || r.Body.Peer.PID != int32(101+i) {
			t.Fatalf("seq %d fields not stored: %+v", r.Body.Seq, r.Body)
		}
		if !bytes.Equal(r.Body.Raw, event(i+1).Raw) {
			t.Fatalf("seq %d raw = %s, want %s", r.Body.Seq, r.Body.Raw, event(i+1).Raw)
		}
		returned := bodies[i]
		if returned.Seq != r.Body.Seq || returned.TS != r.Body.TS || returned.Prev != r.Body.Prev {
			t.Fatalf("Append returned %+v, stored %+v", returned, r.Body)
		}
		prev = r.Line.Hash
	}
	// The header has the time of the entry that made the store write it.
	if recs[0].Body.TS != "2026-12-19T10:00:00.123456789Z" || all[0].Body.TS != recs[0].Body.TS {
		t.Fatalf("first ts = %q, header ts = %q", recs[0].Body.TS, all[0].Body.TS)
	}
}

func TestLastReportsNewestEntry(t *testing.T) {
	dir, _ := initDir(t)
	clk := newClock()
	s := mustOpen(t, Options{Dir: dir, Now: clk.Now})
	if seq, hash, ts := s.Last(); seq != 0 || hash != "" || !ts.IsZero() {
		t.Fatalf("empty log Last() = %d %q %v", seq, hash, ts)
	}
	mustAppend(t, s, event(1))
	clk.Advance(time.Second)
	mustAppend(t, s, event(2))
	seq, hash, ts := s.Last()
	mustClose(t, s)
	recs := readAll(t, dir)
	if seq != 3 || hash != recs[2].Line.Hash || !ts.Equal(clk.Now()) {
		t.Fatalf("Last() = %d %q %v, want 3 %q %v", seq, hash, ts, recs[2].Line.Hash, clk.Now())
	}
}

func TestAppendAdvancesKeyFile(t *testing.T) {
	dir, root := initDir(t)
	s := mustOpen(t, Options{Dir: dir, Now: newClock().Now})
	const n = 5
	for i := 1; i <= n; i++ {
		mustAppend(t, s, event(i))
		st, err := seal.LoadState(filepath.Join(dir, KeyFileName))
		if err != nil {
			t.Fatal(err)
		}
		// The header took seq 1.
		if want := (seal.State{Seq: uint64(i + 2), Key: seal.At(root, uint64(i+2))}); st != want {
			t.Fatalf("after %d appends key file = seq %d, want seq %d with At(root, %d)", i, st.Seq, want.Seq, want.Seq)
		}
	}
	mustClose(t, s)
}

func TestEveryMACVerifiesAgainstRoot(t *testing.T) {
	dir, root := initDir(t)
	s := mustOpen(t, Options{Dir: dir, Now: newClock().Now, SegmentMaxBytes: 600})
	for i := 1; i <= 12; i++ {
		mustAppend(t, s, event(i))
	}
	mustClose(t, s)
	recs := readAll(t, dir)
	for _, r := range recs {
		sum, err := hex.DecodeString(r.Line.Hash)
		if err != nil {
			t.Fatal(err)
		}
		mac := seal.MAC(seal.At(root, r.Body.Seq), sum)
		if r.Line.MAC != hex.EncodeToString(mac[:]) {
			t.Fatalf("seq %d mac = %s, want MAC(At(root, %d), hash)", r.Body.Seq, r.Line.MAC, r.Body.Seq)
		}
	}
	checkChain(t, recs, root)
}

func TestReopenContinuesChain(t *testing.T) {
	dir, root := initDir(t)
	clk := newClock()
	s := mustOpen(t, Options{Dir: dir, Now: clk.Now})
	for i := 1; i <= 3; i++ {
		mustAppend(t, s, event(i))
	}
	lastSeq, lastHash, lastTS := s.Last()
	mustClose(t, s)

	clk.Advance(time.Minute)
	s = mustOpen(t, Options{Dir: dir, Now: clk.Now})
	seq, hash, ts := s.Last()
	if seq != lastSeq || hash != lastHash || !ts.Equal(lastTS) {
		t.Fatalf("reopened Last() = %d %q %v, want %d %q %v", seq, hash, ts, lastSeq, lastHash, lastTS)
	}
	b := mustAppend(t, s, event(4))
	if b.Seq != 5 || b.Prev != lastHash {
		t.Fatalf("first entry after reopen: seq %d prev %q", b.Seq, b.Prev)
	}
	mustAppend(t, s, event(5))
	mustClose(t, s)
	recs := readAll(t, dir)
	if len(afterHeader(t, recs)) != 5 {
		t.Fatalf("got %d records, want the header and 5", len(recs))
	}
	checkChain(t, recs, root)
	if names := segmentNames(t, dir); len(names) != 1 {
		t.Fatalf("reopen on the same day created a new segment: %v", names)
	}
}

func TestRotationByDateAndSize(t *testing.T) {
	t.Run("date", func(t *testing.T) {
		dir, root := initDir(t)
		clk := &fakeClock{t: time.Date(2026, 12, 19, 23, 59, 58, 0, time.UTC)}
		s := mustOpen(t, Options{Dir: dir, Now: clk.Now})
		mustAppend(t, s, event(1))
		mustAppend(t, s, event(2))
		clk.Advance(3 * time.Second)
		b := mustAppend(t, s, event(3))
		mustClose(t, s)
		if b.Seq != 5 {
			t.Fatalf("event after rotation has seq %d, want 5 (the headers take 1 and 4)", b.Seq)
		}
		want := []string{"20261219-000000000001.jsonl", "20261220-000000000004.jsonl"}
		if got := segmentNames(t, dir); !slices.Equal(got, want) {
			t.Fatalf("segments = %v, want %v", got, want)
		}
		recs := readAll(t, dir)
		checkChain(t, recs, root)
		afterHeader(t, recs)
		hdr := recs[3]
		if hdr.Segment != want[1] || hdr.Body.Kind != entry.KindSegmentHeader {
			t.Fatalf("first entry of the new segment = %+v in %s", hdr.Body, hdr.Segment)
		}
		if string(hdr.Body.Data) != `{"prev_segment":"20261219-000000000001.jsonl","chain":`+chain0(root)+`}` {
			t.Fatalf("header data = %s", hdr.Body.Data)
		}
		if hdr.Body.Prev != recs[2].Line.Hash {
			t.Fatal("header does not carry the previous segment's last hash")
		}
	})
	t.Run("size", func(t *testing.T) {
		dir, root := initDir(t)
		s := mustOpen(t, Options{Dir: dir, Now: newClock().Now, SegmentMaxBytes: 1})
		for i := 1; i <= 3; i++ {
			mustAppend(t, s, event(i))
		}
		mustClose(t, s)
		want := []string{
			"20261219-000000000001.jsonl",
			"20261219-000000000003.jsonl",
			"20261219-000000000005.jsonl",
		}
		if got := segmentNames(t, dir); !slices.Equal(got, want) {
			t.Fatalf("segments = %v, want %v", got, want)
		}
		recs := readAll(t, dir)
		checkChain(t, recs, root)
		kinds := []entry.Kind{entry.KindSegmentHeader, entry.KindEvent, entry.KindSegmentHeader, entry.KindEvent, entry.KindSegmentHeader, entry.KindEvent}
		if len(recs) != len(kinds) {
			t.Fatalf("%d records, want %d", len(recs), len(kinds))
		}
		for i, r := range recs {
			if r.Body.Kind != kinds[i] {
				t.Fatalf("seq %d kind = %s, want %s", r.Body.Seq, r.Body.Kind, kinds[i])
			}
		}
		if string(recs[4].Body.Data) != `{"prev_segment":"20261219-000000000003.jsonl","chain":`+chain0(root)+`}` {
			t.Fatalf("third header data = %s", recs[4].Body.Data)
		}
	})
	t.Run("size below limit does not rotate", func(t *testing.T) {
		dir, _ := initDir(t)
		s := mustOpen(t, Options{Dir: dir, Now: newClock().Now, SegmentMaxBytes: 1 << 20})
		for i := 1; i <= 20; i++ {
			mustAppend(t, s, event(i))
		}
		mustClose(t, s)
		if got := segmentNames(t, dir); len(got) != 1 {
			t.Fatalf("segments = %v, want one", got)
		}
	})
}

func TestClockGoingBackwardsKeepsSegmentOrder(t *testing.T) {
	dir, root := initDir(t)
	clk := &fakeClock{t: time.Date(2026, 12, 20, 0, 0, 1, 0, time.UTC)}
	s := mustOpen(t, Options{Dir: dir, Now: clk.Now})
	mustAppend(t, s, event(1))
	clk.Advance(-2 * time.Second)
	mustAppend(t, s, event(2))
	mustAppend(t, s, event(3))
	mustClose(t, s)
	want := []string{"20261220-000000000001.jsonl", "20261219-000000000003.jsonl"}
	if got := segmentNames(t, dir); !slices.Equal(got, want) {
		t.Fatalf("segments = %v, want %v", got, want)
	}
	recs := readAll(t, dir)
	if len(recs) != 5 {
		t.Fatalf("got %d records, want two headers and three events", len(recs))
	}
	checkChain(t, recs, root)
}

func TestReadYieldsAllSegmentsInOrder(t *testing.T) {
	dir, root := initDir(t)
	s := mustOpen(t, Options{Dir: dir, Now: newClock().Now, SegmentMaxBytes: 700})
	for i := 1; i <= 25; i++ {
		mustAppend(t, s, event(i))
	}
	mustClose(t, s)
	for _, name := range []string{"notes.txt", "20261219-1.jsonl", "rekey.pending"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("not a segment\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	names := segmentNames(t, dir)
	if len(names) < 3 {
		t.Fatalf("expected several segments, got %v", names)
	}
	recs := readAll(t, dir)
	checkChain(t, recs, root)
	var seen []string
	for _, r := range recs {
		if len(seen) == 0 || seen[len(seen)-1] != r.Segment {
			seen = append(seen, r.Segment)
		}
	}
	if !slices.Equal(seen, names) {
		t.Fatalf("records came from segments %v, want %v", seen, names)
	}
	for _, r := range recs {
		raw, err := os.ReadFile(filepath.Join(dir, r.Segment))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(raw, append(r.Line.Encode(), '\n')) {
			t.Fatalf("seq %d line is not stored verbatim", r.Body.Seq)
		}
	}

	var firstFour []uint64
	for rec, err := range Read(dir) {
		if err != nil {
			t.Fatal(err)
		}
		firstFour = append(firstFour, rec.Body.Seq)
		if len(firstFour) == 4 {
			break
		}
	}
	if !slices.Equal(firstFour, []uint64{1, 2, 3, 4}) {
		t.Fatalf("early break yielded %v", firstFour)
	}
}

func TestReadReportsCorruptLineAndContinues(t *testing.T) {
	dir, _ := initDir(t)
	s := mustOpen(t, Options{Dir: dir, Now: newClock().Now})
	for i := 1; i <= 3; i++ {
		mustAppend(t, s, event(i))
	}
	mustClose(t, s)
	name := segmentNames(t, dir)[0]
	path := filepath.Join(dir, name)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.SplitAfter(raw, []byte("\n"))
	// The garbage goes after the header and the first event.
	corrupt := append(append(append([]byte(nil), bytes.Join(lines[:2], nil)...), []byte("garbage\n")...), bytes.Join(lines[2:], nil)...)
	if err := os.WriteFile(path, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	var seqs []uint64
	var errs []error
	for rec, err := range Read(dir) {
		if err != nil {
			errs = append(errs, err)
			if rec.Segment != name {
				t.Fatalf("error record has segment %q", rec.Segment)
			}
			continue
		}
		seqs = append(seqs, rec.Body.Seq)
	}
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), name+" line 3") {
		t.Fatalf("errors = %v, want one naming %s line 3", errs, name)
	}
	var le *LineError
	if !errors.As(errs[0], &le) || le.Segment != name || le.Line != 3 {
		t.Fatalf("error %v is not a *LineError for %s line 3", errs[0], name)
	}
	if !slices.Equal(seqs, []uint64{1, 2, 3, 4}) {
		t.Fatalf("seqs = %v, want 1 2 3 4", seqs)
	}
}

func TestReadIncompleteLastLine(t *testing.T) {
	dir, _ := initDir(t)
	s := mustOpen(t, Options{Dir: dir, Now: newClock().Now, SegmentMaxBytes: 1})
	for i := 1; i <= 2; i++ {
		mustAppend(t, s, event(i))
	}
	mustClose(t, s)
	names := segmentNames(t, dir)
	appendBytes(t, filepath.Join(dir, names[1]), `{"hash":"abc`)
	recs := readAll(t, dir)
	if len(recs) != 4 {
		t.Fatalf("an incomplete line in the newest segment must be skipped; got %d records, want two headers and two events", len(recs))
	}

	appendBytes(t, filepath.Join(dir, names[0]), `{"hash":"abc`)
	var errs []error
	for _, err := range Read(dir) {
		if err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), names[0]) {
		t.Fatalf("errors = %v, want one for the older segment", errs)
	}
	var le *LineError
	if !errors.As(errs[0], &le) || le.Segment != names[0] {
		t.Fatalf("error %v is not a *LineError for %s", errs[0], names[0])
	}
}

func TestReadMissingDirectory(t *testing.T) {
	n := 0
	for _, err := range Read(filepath.Join(t.TempDir(), "absent")) {
		n++
		if err == nil {
			t.Fatal("expected an error")
		}
		var le *LineError
		if errors.As(err, &le) {
			t.Fatalf("a missing directory is reported as a line error: %v", err)
		}
	}
	if n != 1 {
		t.Fatalf("yielded %d times, want 1", n)
	}
}

func TestOpenWithoutKeyReturnsErrNoKey(t *testing.T) {
	_, _, err := Open(Options{Dir: t.TempDir()})
	if !errors.Is(err, seal.ErrNoKey) {
		t.Fatalf("err = %v, want seal.ErrNoKey", err)
	}
}

func TestOpenRejectsEmptyDir(t *testing.T) {
	if _, _, err := Open(Options{}); err == nil {
		t.Fatal("expected an error")
	}
}

func TestFilePermissions(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	dir, _ := initDir(t)
	if err := os.Chmod(filepath.Join(dir, KeyFileName), 0o644); err != nil {
		t.Fatal(err)
	}
	s := mustOpen(t, Options{Dir: dir, Now: newClock().Now, SegmentMaxBytes: 1})
	for i := 1; i <= 3; i++ {
		mustAppend(t, s, event(i))
	}
	mustClose(t, s)
	names := segmentNames(t, dir)
	if len(names) != 3 {
		t.Fatalf("segments = %v", names)
	}
	for _, name := range names {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o640 {
			t.Fatalf("%s mode = %o, want 640", name, fi.Mode().Perm())
		}
	}
	fi, err := os.Stat(filepath.Join(dir, KeyFileName))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode = %o, want 600", fi.Mode().Perm())
	}
}

func TestRekeySwitchesChain(t *testing.T) {
	dir, root := initDir(t)
	next := testRoot(0x22)
	s := mustOpen(t, Options{Dir: dir, Now: newClock().Now})
	mustAppend(t, s, event(1))
	mustAppend(t, s, event(2))
	if err := s.Rekey(OfferNext(s, next)); err != nil {
		t.Fatal(err)
	}
	// The new chain's first entry, the header of a new segment, is written
	// with the rekey: the key file is past the chain's seal start state.
	if st, err := seal.LoadState(filepath.Join(dir, KeyFileName)); err != nil || st != (seal.State{Seq: 6, Key: seal.At(next, 2)}) {
		t.Fatalf("key file after rekey = %+v, %v; want seq 6 with the second key of the new chain", st, err)
	}
	if st := loadKey(t, dir); st.Key == next || st.Key == seal.Start(next) {
		t.Fatal("the key file holds the new root or its seal start state after the rekey")
	}
	mustAppend(t, s, event(3))
	mustAppend(t, s, event(4))
	mustClose(t, s)

	recs := readAll(t, dir)
	if len(afterHeader(t, recs)) != 6 {
		t.Fatalf("got %d records, want the header and 6", len(recs))
	}
	if names := segmentNames(t, dir); !slices.Equal(names, []string{"20261219-000000000001.jsonl", "20261219-000000000005.jsonl"}) {
		t.Fatalf("segments = %v, want the new chain in a segment of its own", names)
	}
	rk := recs[3]
	if rk.Body.Kind != entry.KindRekey || rk.Body.Seq != 4 {
		t.Fatalf("fourth entry = %+v, want the rekey entry", rk.Body)
	}
	if want := `{"next_seq":5,"chain":{"ordinal":1,"start":5,"tag":"` + ChainTag(next, 1) + `"}}`; string(rk.Body.Data) != want {
		t.Fatalf("rekey data = %s, want %s", rk.Body.Data, want)
	}
	if !rk.Line.MACOK(seal.At(root, 4)) {
		t.Fatal("rekey entry is not signed by the old chain")
	}
	hdr := recs[4]
	wantHdr := `{"prev_segment":"20261219-000000000001.jsonl","chain":{"ordinal":1,"start":5,"tag":"` + ChainTag(next, 1) + `"},"earlier":[` + chain0(root) + `]}`
	if hdr.Body.Kind != entry.KindSegmentHeader || hdr.Segment != "20261219-000000000005.jsonl" || string(hdr.Body.Data) != wantHdr {
		t.Fatalf("first entry of the new chain = %s %s in %s, want the header %s", hdr.Body.Kind, hdr.Body.Data, hdr.Segment, wantHdr)
	}
	if !hdr.Line.MACOK(seal.Start(next)) || hdr.Line.MACOK(next) {
		t.Fatal("first entry after rekey is not sealed by the seal start state of the new root")
	}
	if !recs[5].Line.MACOK(seal.At(next, 2)) {
		t.Fatal("second entry after rekey is not sealed by the next key of the new chain")
	}
	if hdr.Line.MACOK(seal.At(root, 5)) {
		t.Fatal("entry after rekey still verifies under the old chain")
	}
	prev := ""
	for i, r := range recs {
		if r.Body.Seq != uint64(i+1) || r.Body.Prev != prev || !r.Line.HashOK() {
			t.Fatalf("hash chain broken at seq %d", r.Body.Seq)
		}
		prev = r.Line.Hash
	}
	if st, err := seal.LoadState(filepath.Join(dir, KeyFileName)); err != nil || st != (seal.State{Seq: 8, Key: seal.At(next, 4)}) {
		t.Fatalf("key file = %+v, %v; want seq 8 with At(next, 4)", st, err)
	}
	s = mustOpen(t, Options{Dir: dir, Now: newClock().Now})
	if b := mustAppend(t, s, event(5)); b.Seq != 8 {
		t.Fatalf("seq after reopen = %d, want 8", b.Seq)
	}
	mustClose(t, s)
}

func TestAppendRejectsInvalidJSONWithoutConsumingSeq(t *testing.T) {
	dir, root := initDir(t)
	s := mustOpen(t, Options{Dir: dir, Now: newClock().Now})
	mustAppend(t, s, event(1))
	if _, err := s.Append(Draft{Kind: entry.KindEvent, Raw: json.RawMessage(`{"broken":`)}); err == nil {
		t.Fatal("expected an error for invalid JSON")
	}
	if b := mustAppend(t, s, event(2)); b.Seq != 3 {
		t.Fatalf("seq after a rejected draft = %d, want 3", b.Seq)
	}
	mustClose(t, s)
	checkChain(t, readAll(t, dir), root)
}

func TestClosedStoreRefusesAppend(t *testing.T) {
	dir, _ := initDir(t)
	s := mustOpen(t, Options{Dir: dir, Now: newClock().Now})
	mustClose(t, s)
	if _, err := s.Append(event(1)); err == nil {
		t.Fatal("Append after Close succeeded")
	}
	if err := s.Rekey(OfferNext(s, testRoot(3))); err == nil {
		t.Fatal("Rekey after Close succeeded")
	}
	if err := s.Close(); err != nil {
		t.Fatalf("second Close = %v", err)
	}
}

func TestDefaults(t *testing.T) {
	dir, _ := initDir(t)
	before := time.Now().UTC()
	s := mustOpen(t, Options{Dir: dir})
	if s.maxBytes != DefaultSegmentMaxBytes || DefaultSegmentMaxBytes != 256<<20 {
		t.Fatalf("segment limit = %d, want 256 MiB", s.maxBytes)
	}
	b := mustAppend(t, s, event(1))
	mustClose(t, s)
	ts, err := time.Parse(time.RFC3339Nano, b.TS)
	if err != nil {
		t.Fatal(err)
	}
	if ts.Before(before) || ts.After(time.Now().UTC()) {
		t.Fatalf("default clock gave %v", ts)
	}
}

func TestSyncIsBatchedAndDoneOnClose(t *testing.T) {
	dir, _ := initDir(t)
	s := mustOpen(t, Options{Dir: dir, Now: newClock().Now})
	mono := time.Unix(1000, 0)
	s.mono = func() time.Time { return mono }
	s.lastSync = mono
	var synced []string
	s.datasync = func(f *os.File) error {
		synced = append(synced, filepath.Base(f.Name()))
		return nil
	}
	seg := "20261219-000000000001.jsonl"

	mustAppend(t, s, event(1))
	mono = mono.Add(50 * time.Millisecond)
	mustAppend(t, s, event(2))
	if len(synced) != 0 {
		t.Fatalf("synced within 100 ms: %v", synced)
	}
	mono = mono.Add(50 * time.Millisecond)
	mustAppend(t, s, event(3))
	if want := []string{seg, KeyFileName}; !slices.Equal(synced, want) {
		t.Fatalf("synced %v, want segment then key file %v", synced, want)
	}
	synced = nil
	mono = mono.Add(10 * time.Millisecond)
	mustAppend(t, s, event(4))
	if len(synced) != 0 {
		t.Fatalf("synced again within 100 ms: %v", synced)
	}
	mustClose(t, s)
	if want := []string{seg, KeyFileName}; !slices.Equal(synced, want) {
		t.Fatalf("Close synced %v, want %v", synced, want)
	}
}

func TestSyncErrorIsReported(t *testing.T) {
	dir, _ := initDir(t)
	s := mustOpen(t, Options{Dir: dir, Now: newClock().Now})
	boom := errors.New("disk on fire")
	s.datasync = func(*os.File) error { return boom }
	s.lastSync = time.Time{}
	b, err := s.Append(event(1))
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the sync error", err)
	}
	// The header before it was written as well, and its sync error is the
	// one reported: the entry is tried again.
	if b.Seq != 0 {
		t.Fatalf("body seq = %d with the header's sync failing", b.Seq)
	}
	b, err = s.Append(event(1))
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the sync error", err)
	}
	if b.Seq != 2 {
		t.Fatalf("body seq = %d; a written but unsynced entry must still be returned", b.Seq)
	}
	if err := s.Close(); !errors.Is(err, boom) {
		t.Fatalf("Close err = %v, want the sync error", err)
	}
}

func appendBytes(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestReopenAfterEntryLargerThanScanChunk(t *testing.T) {
	dir, root := initDir(t)
	s := mustOpen(t, Options{Dir: dir, Now: newClock().Now})
	mustAppend(t, s, event(1))
	big := Draft{Kind: entry.KindEvent, Raw: json.RawMessage(`{"blob":"` + strings.Repeat("x", 3*scanChunk+17) + `"}`)}
	mustAppend(t, s, big)
	_, wantHash, _ := s.Last()
	mustClose(t, s)

	s = mustOpen(t, Options{Dir: dir, Now: newClock().Now})
	if seq, hash, _ := s.Last(); seq != 3 || hash != wantHash {
		t.Fatalf("Last() after reopen = %d %q, want 3 %q", seq, hash, wantHash)
	}
	mustAppend(t, s, event(3))
	mustClose(t, s)
	checkChain(t, readAll(t, dir), root)
}

func TestFailedWriteLeavesSeqUnused(t *testing.T) {
	dir, root := initDir(t)
	s := mustOpen(t, Options{Dir: dir, Now: newClock().Now})
	mustAppend(t, s, event(1))
	good := s.seg
	ro, err := os.Open(filepath.Join(dir, s.segName))
	if err != nil {
		t.Fatal(err)
	}
	s.seg = ro
	b, err := s.Append(event(2))
	s.seg = good
	_ = ro.Close()
	if err == nil {
		t.Fatal("Append through a read-only handle succeeded")
	}
	if b.Seq != 0 {
		t.Fatalf("failed Append returned seq %d, want a zero body", b.Seq)
	}
	if st := loadKey(t, dir); st.Seq != 3 {
		t.Fatalf("key file advanced to seq %d after a failed write", st.Seq)
	}
	if b := mustAppend(t, s, event(2)); b.Seq != 3 {
		t.Fatalf("seq after the failure = %d, want 3", b.Seq)
	}
	mustClose(t, s)
	checkChain(t, readAll(t, dir), root)
}

func TestRekeyRightAfterDateRotation(t *testing.T) {
	dir, root := initDir(t)
	clk := &fakeClock{t: time.Date(2026, 12, 19, 23, 59, 59, 0, time.UTC)}
	s := mustOpen(t, Options{Dir: dir, Now: clk.Now})
	mustAppend(t, s, event(1))
	clk.Advance(2 * time.Second)
	next := testRoot(0x33)
	if err := s.Rekey(OfferNext(s, next)); err != nil {
		t.Fatal(err)
	}
	mustAppend(t, s, event(2))
	mustClose(t, s)
	recs := readAll(t, dir)
	recs = afterHeader(t, recs)
	if len(recs) != 5 {
		t.Fatalf("got %d records after the first header, want event, header, rekey, header, event", len(recs))
	}
	if recs[1].Body.Kind != entry.KindSegmentHeader || recs[2].Body.Kind != entry.KindRekey || recs[3].Body.Kind != entry.KindSegmentHeader {
		t.Fatalf("kinds = %s %s %s", recs[1].Body.Kind, recs[2].Body.Kind, recs[3].Body.Kind)
	}
	if want := `{"next_seq":5,"chain":{"ordinal":1,"start":5,"tag":"` + ChainTag(next, 1) + `"}}`; string(recs[2].Body.Data) != want {
		t.Fatalf("rekey data = %s", recs[2].Body.Data)
	}
	if !recs[1].Line.MACOK(seal.At(root, 3)) || !recs[2].Line.MACOK(seal.At(root, 4)) || !recs[3].Line.MACOK(seal.Start(next)) || !recs[4].Line.MACOK(seal.At(next, 2)) {
		t.Fatal("MACs do not follow the old chain and then the new one")
	}
}

// TestReadSkipsALineLongerThanAReaderTakes: the store never writes such a
// line, so it is someone else's, and reading it whole would let one line
// exhaust the memory of every reader. It is yielded as a *LineError that
// gives its length, and the entries around it are read.
func TestReadSkipsALineLongerThanAReaderTakes(t *testing.T) {
	old := maxLineBytes
	maxLineBytes = 1 << 20
	t.Cleanup(func() { maxLineBytes = old })

	dir, _ := initDir(t)
	s := mustOpen(t, Options{Dir: dir, Now: newClock().Now})
	for i := 1; i <= 3; i++ {
		mustAppend(t, s, event(i))
	}
	mustClose(t, s)
	name := segmentNames(t, dir)[0]
	path := filepath.Join(dir, name)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.SplitAfter(raw, []byte("\n"))
	huge := append(bytes.Repeat([]byte("x"), 3<<20), '\n')
	corrupt := append(append(append([]byte(nil), bytes.Join(lines[:2], nil)...), huge...), bytes.Join(lines[2:], nil)...)
	if err := os.WriteFile(path, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	var seqs []uint64
	var errs []error
	for rec, err := range Read(dir) {
		if err != nil {
			errs = append(errs, err)
			continue
		}
		seqs = append(seqs, rec.Body.Seq)
	}
	var le *LineError
	if len(errs) != 1 || !errors.As(errs[0], &le) || le.Line != 3 ||
		!strings.Contains(errs[0].Error(), "the line is 3145729 bytes long, more than the 1048576 a reader takes") {
		t.Fatalf("errors = %v, want one *LineError for line 3 that gives its length", errs)
	}
	if !slices.Equal(seqs, []uint64{1, 2, 3, 4}) {
		t.Fatalf("seqs = %v, want the entries around the long line", seqs)
	}
	// A position after the long line is where the next read goes on from.
	end, err := ReadSegment(dir, name, SegmentPos{}, func(Record, error) bool { return true })
	if err != nil || end.Pos.Offset != int64(len(corrupt)) || end.Partial {
		t.Fatalf("ReadSegment ended at %+v: %v, want the end of %d bytes", end, err, len(corrupt))
	}

	// A long line without its newline is a line still being written.
	if err := os.WriteFile(path, append(bytes.Join(lines[:2], nil), bytes.Repeat([]byte("y"), 3<<20)...), 0o600); err != nil {
		t.Fatal(err)
	}
	end, err = ReadSegment(dir, name, SegmentPos{}, func(Record, error) bool { return true })
	if err != nil || !end.Partial || end.Pos.Offset != int64(len(lines[0])+len(lines[1])) {
		t.Fatalf("ReadSegment ended at %+v: %v, want a partial line after the two whole ones", end, err)
	}
}

func TestReadLine(t *testing.T) {
	text := "short\n" + strings.Repeat("a", 200<<10) + "\n" + strings.Repeat("b", 64<<10) + "\ntail"
	r := bufio.NewReaderSize(strings.NewReader(text), 4096)
	for i, want := range []struct {
		n    int64
		long bool
		err  error
	}{{6, false, nil}, {200<<10 + 1, true, nil}, {64<<10 + 1, false, nil}, {4, false, io.EOF}} {
		line, n, long, err := readLine(r, 100<<10)
		if n != want.n || long != want.long || (want.err == nil) != (err == nil) || !errors.Is(err, want.err) || long == (line != nil) || !long && int64(len(line)) != n {
			t.Fatalf("line %d: %d bytes kept of %d, long %v, %v; want %d, long %v, %v", i, len(line), n, long, err, want.n, want.long, want.err)
		}
	}
}
