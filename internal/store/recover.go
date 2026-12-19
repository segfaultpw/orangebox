package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/segfaultpw/orangebox/internal/seal"
)

// RecoveryNote describes something Open found and repaired or worked around.
type RecoveryNote struct {
	Rule    string
	Message string
	// KeyAhead marks a key-log-mismatch where the key file was ahead of the
	// log. Besides tampering, a power loss within the last sync window can
	// cause that, because the kernel may write back the key file first.
	KeyAhead bool
}

// Rules used in recovery notes.
const (
	RuleTornTail       = "torn-tail"
	RuleKeyLogMismatch = "key-log-mismatch"
	RuleKeyRecovered   = "key-recovered"
	RuleLogCorrupt     = "log-corrupt"
)

// recover brings the log and key file into a state Append can continue from.
// Sequence numbers are never reused.
//
// An unterminated last line is cut off. A key file behind the log is ratcheted
// forward over the entries it skips; when one of them does not verify the key
// is still moved to the end of the log, and the bad MACs stay for verify to
// report. A key ahead of the log is kept, leaving a visible seq gap. An
// unusable last entry leaves its segment untouched and the log continues in a
// new segment whose first entry has an empty prev.
func (s *Store) recover(st seal.State) ([]RecoveryNote, error) {
	segs, err := listSegments(s.dir)
	if err != nil {
		return nil, err
	}
	var notes []RecoveryNote
	for len(segs) > 0 {
		last := segs[len(segs)-1]
		cut, size, err := s.trimTornTail(last.name)
		if err != nil {
			return nil, err
		}
		if cut > 0 {
			notes = append(notes, RecoveryNote{
				Rule:    RuleTornTail,
				Message: fmt.Sprintf("removed %d bytes of an incomplete last line from %s", cut, last.name),
			})
		}
		if size > 0 {
			break
		}
		// A segment with no complete line was created just before a crash and
		// holds nothing to keep. Removing it makes the previous segment active
		// again, and the next rotation creates a new one with its header.
		if err := s.root.Remove(last.name); err != nil {
			return nil, fmt.Errorf("remove empty segment: %w", err)
		}
		segs = segs[:len(segs)-1]
	}

	s.state = st
	if len(segs) == 0 {
		if st.Seq != 1 {
			notes = append(notes, RecoveryNote{
				Rule:     RuleKeyLogMismatch,
				Message:  fmt.Sprintf("key file is at seq %d but the log has no entries", st.Seq),
				KeyAhead: true,
			})
		}
		return notes, nil
	}

	newest := segs[len(segs)-1]
	f, err := s.root.OpenFile(newest.name, os.O_RDWR|os.O_APPEND, 0)
	if err != nil {
		return nil, fmt.Errorf("open segment: %w", err)
	}
	t, problem, err := lastEntry(f, newest.name)
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if problem != "" {
		_ = f.Close()
		return s.recoverCorrupt(segs, st, problem, notes)
	}
	s.seg, s.segName, s.segDate, s.segSize = f, newest.name, newest.date, t.size
	s.lastSeq, s.lastHash, s.lastTS = t.seq, t.hash, t.ts

	switch next := s.lastSeq + 1; {
	case st.Seq == next:
	case st.Seq > next:
		notes = append(notes, RecoveryNote{
			Rule:     RuleKeyLogMismatch,
			Message:  fmt.Sprintf("key file is at seq %d but the log ends at seq %d; continuing from seq %d", st.Seq, s.lastSeq, st.Seq),
			KeyAhead: true,
		})
	default:
		key, problem, err := s.ratchet(segs, st)
		if err != nil {
			return nil, err
		}
		if problem != "" {
			if err := s.setState(seal.State{Seq: next, Key: seal.At(st.Key, next-st.Seq+1)}); err != nil {
				return nil, err
			}
			notes = append(notes, RecoveryNote{
				Rule: RuleKeyLogMismatch,
				Message: fmt.Sprintf("key file is at seq %d behind the log ending at seq %d, and %s; key advanced to seq %d without verifying the rest",
					st.Seq, s.lastSeq, problem, next),
			})
			break
		}
		if err := s.setState(seal.State{Seq: next, Key: key}); err != nil {
			return nil, err
		}
		notes = append(notes, RecoveryNote{
			Rule: RuleKeyRecovered,
			Message: fmt.Sprintf("key file was %s behind the log (seq %d, log ends at seq %d); the skipped entries verify, key advanced to seq %d",
				entries(next-st.Seq), st.Seq, s.lastSeq, next),
		})
	}
	return notes, nil
}

// recoverCorrupt continues after an unusable last entry. The newest segment
// is left as it is and the next Append starts a new segment, whose header
// names the damaged one.
func (s *Store) recoverCorrupt(segs []segment, st seal.State, problem string, notes []RecoveryNote) ([]RecoveryNote, error) {
	newest := segs[len(segs)-1].name
	s.segName = newest
	notes = append(notes, RecoveryNote{
		Rule: RuleLogCorrupt,
		Message: fmt.Sprintf("last entry of %s is unusable (%s); the file is left unchanged and the log continues in a new segment with an empty prev",
			newest, problem),
	})
	known, err := highestKnownSeq(s.dir, segs)
	if err != nil {
		return nil, err
	}
	if st.Seq > known {
		return notes, nil
	}
	next := known + 1
	if err := s.setState(seal.State{Seq: next, Key: seal.At(st.Key, next-st.Seq+1)}); err != nil {
		return nil, err
	}
	return append(notes, RecoveryNote{
		Rule:    RuleKeyLogMismatch,
		Message: fmt.Sprintf("key file is at seq %d but the log may already hold up to seq %d; key advanced to seq %d without verifying", st.Seq, known, next),
	}), nil
}

// highestKnownSeq returns the largest seq the log may already hold, so that
// new entries and segment names never collide with what is on disk. Besides
// readable entries and segment names it counts each unusable line after the
// newest segment's last usable entry as one more seq, since such a line is
// most likely an entry that was written and then damaged.
func highestKnownSeq(dir string, segs []segment) (uint64, error) {
	var known uint64
	for _, sg := range segs {
		known = max(known, sg.first)
	}
	newest := segs[len(segs)-1]
	var tailBase, tailLines uint64
	if newest.first > 0 {
		tailBase = newest.first - 1
	}
	for rec, err := range readSegments(dir, segs) {
		var le *LineError
		switch {
		case errors.As(err, &le):
			if le.Segment == newest.name {
				tailLines++
			}
		case err != nil:
			return 0, err
		case rec.Body.Seq == 0:
			if rec.Segment == newest.name {
				tailLines++
			}
		default:
			known = max(known, rec.Body.Seq)
			if rec.Segment == newest.name {
				tailBase, tailLines = rec.Body.Seq, 0
			}
		}
	}
	return max(known, tailBase+tailLines), nil
}

func (s *Store) setState(st seal.State) error {
	s.state = st
	if err := seal.WriteState(s.keyFile, st); err != nil {
		return err
	}
	return s.datasync(s.keyFile)
}

func (s *Store) trimTornTail(name string) (cut, size int64, err error) {
	f, err := s.root.OpenFile(name, os.O_RDWR, 0)
	if err != nil {
		return 0, 0, fmt.Errorf("open segment: %w", err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return 0, 0, fmt.Errorf("stat segment: %w", err)
	}
	size = fi.Size()
	if size == 0 {
		return 0, 0, nil
	}
	last := make([]byte, 1)
	if _, err := f.ReadAt(last, size-1); err != nil {
		return 0, 0, fmt.Errorf("read %s: %w", name, err)
	}
	if last[0] == '\n' {
		return 0, size, nil
	}
	nl, err := lastIndexByte(f, size, '\n')
	if err != nil {
		return 0, 0, err
	}
	keep := nl + 1
	if err := f.Truncate(keep); err != nil {
		return 0, 0, fmt.Errorf("truncate %s: %w", name, err)
	}
	if err := s.datasync(f); err != nil {
		return 0, 0, err
	}
	return size - keep, keep, nil
}

type tailEntry struct {
	seq  uint64
	hash string
	ts   time.Time
	size int64
}

// lastEntry loads the last line of a non-empty, newline-terminated segment.
// A line that cannot serve as the link for the next entry is reported as a
// problem, not an error; errors are I/O failures.
func lastEntry(f *os.File, name string) (tailEntry, string, error) {
	fi, err := f.Stat()
	if err != nil {
		return tailEntry{}, "", fmt.Errorf("stat segment: %w", err)
	}
	size := fi.Size()
	end := size - 1
	start, err := lastIndexByte(f, end, '\n')
	if err != nil {
		return tailEntry{}, "", err
	}
	buf := make([]byte, end-(start+1))
	if _, err := f.ReadAt(buf, start+1); err != nil {
		return tailEntry{}, "", fmt.Errorf("read last entry of %s: %w", name, err)
	}
	rec, err := parseRecord(buf, name, 0)
	if err != nil {
		return tailEntry{}, fmt.Sprintf("cannot parse: %v", err), nil
	}
	if rec.Body.Seq == 0 {
		return tailEntry{}, "seq is 0", nil
	}
	if !isHexSHA256(rec.Line.Hash) {
		return tailEntry{}, fmt.Sprintf("hash %q is not a hex SHA-256", rec.Line.Hash), nil
	}
	ts, err := time.Parse(time.RFC3339Nano, rec.Body.TS)
	if err != nil {
		return tailEntry{}, fmt.Sprintf("bad time: %v", err), nil
	}
	return tailEntry{seq: rec.Body.Seq, hash: rec.Line.Hash, ts: ts, size: size}, "", nil
}

func isHexSHA256(s string) bool {
	h, err := hex.DecodeString(s)
	return err == nil && len(h) == sha256.Size
}

// ratchet returns the key for the entry after the end of the log, or, when the
// entries from st.Seq on do not all verify, a description of the first that
// does not. Only I/O failures are errors.
func (s *Store) ratchet(segs []segment, st seal.State) (seal.Key, string, error) {
	from := 0
	for i, sg := range segs {
		if sg.first <= st.Seq {
			from = i
		}
	}
	var (
		key     seal.Key
		expect  uint64
		started bool
		problem string
	)
	for rec, err := range readSegments(s.dir, segs[from:]) {
		if err != nil {
			var le *LineError
			if !errors.As(err, &le) {
				return seal.Key{}, "", err
			}
			if started && problem == "" {
				problem = fmt.Sprintf("an unreadable line follows seq %d (%v)", expect-1, err)
			}
			continue
		}
		if !started {
			if rec.Body.Seq != st.Seq {
				continue
			}
			started, key, expect = true, st.Key, st.Seq
		}
		if problem != "" {
			continue
		}
		switch {
		case rec.Body.Seq != expect:
			problem = fmt.Sprintf("seq %d follows seq %d", rec.Body.Seq, expect-1)
		case !rec.Line.HashOK():
			problem = fmt.Sprintf("entry %d does not match its hash", rec.Body.Seq)
		case !rec.Line.MACOK(key):
			problem = fmt.Sprintf("entry %d does not verify under the key", rec.Body.Seq)
		default:
			key = seal.Next(key)
			expect++
		}
	}
	switch {
	case !started:
		return seal.Key{}, fmt.Sprintf("entry %d is not in the log", st.Seq), nil
	case problem != "":
		return seal.Key{}, problem, nil
	case expect != s.lastSeq+1:
		return seal.Key{}, fmt.Sprintf("the verified run ends at seq %d", expect-1), nil
	}
	return key, "", nil
}

func entries(n uint64) string {
	if n == 1 {
		return "1 entry"
	}
	return fmt.Sprintf("%d entries", n)
}
