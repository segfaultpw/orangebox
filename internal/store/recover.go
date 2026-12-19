package store

import (
	"fmt"
	"os"
	"time"

	"github.com/segfaultpw/orangebox/internal/seal"
)

// RecoveryNote describes something Open found and repaired or worked around.
type RecoveryNote struct {
	Rule    string
	Message string
}

// Rules used in recovery notes.
const (
	RuleTornTail       = "torn-tail"
	RuleKeyLogMismatch = "key-log-mismatch"
	RuleKeyRecovered   = "key-recovered"
)

// recover brings the log and key file into a state Append can continue from.
//
// An unterminated last line is cut off. A key file behind the log is ratcheted
// forward only if every entry it skips verifies under it; otherwise, and when
// the key is ahead of the log, the store continues from the key's position so
// the break stays visible to verify.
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
				Rule:    RuleKeyLogMismatch,
				Message: fmt.Sprintf("key file is at seq %d but the log has no entries", st.Seq),
			})
		}
		return notes, nil
	}
	if err := s.openActive(segs[len(segs)-1]); err != nil {
		return nil, err
	}

	switch next := s.lastSeq + 1; {
	case st.Seq == next:
	case st.Seq > next:
		notes = append(notes, RecoveryNote{
			Rule:    RuleKeyLogMismatch,
			Message: fmt.Sprintf("key file is at seq %d but the log ends at seq %d; continuing from seq %d", st.Seq, s.lastSeq, st.Seq),
		})
	default:
		key, problem := s.ratchet(segs, st)
		if problem != "" {
			notes = append(notes, RecoveryNote{
				Rule: RuleKeyLogMismatch,
				Message: fmt.Sprintf("key file is at seq %d behind the log ending at seq %d, and %s; continuing from seq %d",
					st.Seq, s.lastSeq, problem, st.Seq),
			})
			break
		}
		s.state = seal.State{Seq: next, Key: key}
		if err := seal.WriteState(s.keyFile, s.state); err != nil {
			return nil, err
		}
		if err := s.datasync(s.keyFile); err != nil {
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

// trimTornTail cuts an unterminated last line from a segment and returns the
// number of bytes removed and the resulting size.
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

// openActive opens a non-empty, newline-terminated segment for appending and
// loads its last entry.
func (s *Store) openActive(sg segment) error {
	f, err := s.root.OpenFile(sg.name, os.O_RDWR|os.O_APPEND, 0)
	if err != nil {
		return fmt.Errorf("open segment: %w", err)
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("stat segment: %w", err)
	}
	size := fi.Size()
	end := size - 1
	start, err := lastIndexByte(f, end, '\n')
	if err != nil {
		_ = f.Close()
		return err
	}
	buf := make([]byte, end-(start+1))
	if _, err := f.ReadAt(buf, start+1); err != nil {
		_ = f.Close()
		return fmt.Errorf("read last entry of %s: %w", sg.name, err)
	}
	rec, err := parseRecord(buf, sg.name, 0)
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("last entry of the log is unreadable: %w", err)
	}
	ts, err := time.Parse(time.RFC3339Nano, rec.Body.TS)
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("last entry of the log (%s) has a bad time: %w", sg.name, err)
	}
	s.seg, s.segName, s.segDate, s.segSize = f, sg.name, sg.date, size
	s.lastSeq, s.lastHash, s.lastTS = rec.Body.Seq, rec.Line.Hash, ts
	return nil
}

// ratchet checks the entries from st.Seq to the end of the log against st.Key,
// advancing the key once per entry. It returns the key for the entry after
// the last one, or a description of the first problem found.
func (s *Store) ratchet(segs []segment, st seal.State) (seal.Key, string) {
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
			if started && problem == "" {
				problem = fmt.Sprintf("an unreadable line follows seq %d (%v)", expect-1, err)
			}
			continue
		}
		// After an earlier mismatch the log can hold the same seq twice; the
		// last run that starts at the key's position is the one that counts.
		if rec.Body.Seq == st.Seq {
			started, key, expect, problem = true, st.Key, st.Seq, ""
		}
		if !started || problem != "" {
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
		return seal.Key{}, fmt.Sprintf("entry %d is not in the log", st.Seq)
	case problem != "":
		return seal.Key{}, problem
	case expect != s.lastSeq+1:
		return seal.Key{}, fmt.Sprintf("the verified run ends at seq %d", expect-1)
	}
	return key, ""
}

func entries(n uint64) string {
	if n == 1 {
		return "1 entry"
	}
	return fmt.Sprintf("%d entries", n)
}
