package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"
	"time"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/fdpath"
	"github.com/segfaultpw/orangebox/internal/seal"
)

// RecoveryNote describes something Open found and repaired or worked around.
type RecoveryNote struct {
	Rule    string
	Message string
	// Ref is the seq of the entry the note is about, or 0 when it is about
	// the start as a whole.
	Ref uint64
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
	// RuleRekeyCompleted: a rekey stopped after its entry was written and
	// was finished from NextKeyFileName.
	RuleRekeyCompleted = "rekey-completed"
	// RuleRekeyAbandoned: a rekey stopped before its entry was written; the
	// old chain stays in force.
	RuleRekeyAbandoned = "rekey-abandoned"
	// RuleChainsLost: the log no longer names its key chains, at every
	// start in that state. Such a log does not verify.
	RuleChainsLost = "log-chains-lost"
	// RuleRekeyIncomplete: NextKeyFileName is not a file Rekey wrote and
	// was neither used nor removed, or it could not be removed, or the key
	// of a rekey entry is missing.
	RuleRekeyIncomplete = "rekey-incomplete"
)

// processUID is the uid NextKeyFileName must belong to; tests replace it.
var processUID = os.Geteuid

// recover brings the log and key file into a state Append can continue from.
// Sequence numbers are never reused.
//
// An unterminated last line is cut off. A key file behind the log is ratcheted
// forward over the entries it skips; when one of them does not verify the key
// is still moved to the end of the log, and the bad MACs stay for verify to
// report. A key ahead of the log is kept, leaving a visible seq gap. An
// unusable last entry leaves its segment untouched and the log continues in a
// new segment whose first entry has an empty prev.
func (s *Store) recover(st seal.State) (notes []RecoveryNote, err error) {
	segs, err := listSegments(s.dir)
	if err != nil {
		return nil, err
	}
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

	st, lost, rekeyNotes, err := s.recoverRekey(segs, st)
	if err != nil {
		return nil, err
	}
	notes = append(notes, rekeyNotes...)
	var lastRekey uint64
	if s.chains, lastRekey, err = chainsOf(s.dir, segs, st.Seq == 1, lost); err != nil {
		return nil, err
	}
	s.accountRekey = lost != 0
	if s.chains == nil {
		notes = append(notes, RecoveryNote{Rule: RuleChainsLost, Message: s.chainsLost(len(segs) == 0, st.Seq)})
	}
	// Only a start that succeeds writes the header: a failing Open leaves
	// the log as it found it.
	defer func() {
		if err == nil {
			s.startChain(lastRekey)
		}
	}()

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
	f, err := openRegularFlag(s.root, newest.name, os.O_RDWR|os.O_APPEND)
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
			if err := s.advance(seal.State{Seq: next, Key: seal.Advance(st.Key, next-st.Seq)}); err != nil {
				return nil, err
			}
			notes = append(notes, RecoveryNote{
				Rule: RuleKeyLogMismatch,
				Message: fmt.Sprintf("key file is at seq %d behind the log ending at seq %d, and %s; key advanced to seq %d without verifying the rest",
					st.Seq, s.lastSeq, problem, next),
			})
			break
		}
		if err := s.advance(seal.State{Seq: next, Key: key}); err != nil {
			return nil, err
		}
		notes = append(notes, RecoveryNote{
			Rule: RuleKeyRecovered,
			Message: fmt.Sprintf("key file was %s behind the log (seq %d, log ends at seq %d); the skipped entries verify, key advanced to seq %d",
				entries(next-st.Seq), st.Seq, s.lastSeq, next),
		})
	}
	if recoverFault != nil {
		if err := recoverFault(); err != nil {
			return nil, err
		}
	}
	return notes, nil
}

// recoverFault is nil except in tests, which return an error from it to
// make a start fail after the log was read.
var recoverFault func() error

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
	if err := s.advance(seal.State{Seq: next, Key: seal.Advance(st.Key, next-st.Seq)}); err != nil {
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

// recoverRekey finishes or undoes a rekey that stopped before it removed
// NextKeyFileName, and returns the state to continue from. The new chain is
// in force exactly when the log holds the rekey entry that hands over to
// it, so that entry decides. Nothing here stops the store from opening:
// recording goes on with the current key, and what needs a person is a
// critical note. That holds for a side file that cannot be removed too: the
// store then retries on later appends, as it does after a Rekey whose
// removal failed. lost is the seq of a rekey entry whose key is gone, or 0.
func (s *Store) recoverRekey(segs []segment, st seal.State) (_ seal.State, lost uint64, notes []RecoveryNote, _ error) {
	incomplete := func(format string, args ...any) {
		notes = append(notes, RecoveryNote{Rule: RuleRekeyIncomplete, Message: fmt.Sprintf(format, args...)})
	}
	// Said as the running daemon says it of a removal that failed.
	const byHand = "but %[1]s could not be removed (%[2]v); the daemon keeps retrying, and if this persists delete %[1]s in the state directory by hand"
	abandon := func() {
		const interrupted = "a rekey was interrupted before its entry was written; the old key stays in force"
		if err := s.removeNextKey(); err != nil {
			incomplete(interrupted+", "+byHand, NextKeyFileName, err)
			s.retryRemoval(RecoveryNote{
				Rule:    RuleRekeyAbandoned,
				Message: NextKeyFileName + ", left by a rekey that was interrupted before its entry was written, is now removed; nothing is left to do by hand",
			})
			return
		}
		notes = append(notes, RecoveryNote{Rule: RuleRekeyAbandoned, Message: interrupted})
	}
	const leftInPlace = "; it was left in place for inspection and the current key stays in force"
	// A rekey entry at or after the key file's position hands over to a
	// chain the key file does not hold yet.
	pending, havePending, err := newestRekeyFrom(s.dir, segs, st.Seq)
	if err != nil {
		return st, 0, nil, err
	}
	side := s.inspectNextKey()
	switch side.kind {
	case sideNone:
	case sideUnusable:
		incomplete("%s was found but %s%s", NextKeyFileName, side.why, leftInPlace)
	case sideDamaged:
		// Rekey writes its entry only after the side file is synced, so a
		// damaged one with no rekey entry pending is a rekey that stopped
		// while it was written.
		if havePending {
			incomplete("%s was found but %s, and a rekey entry at seq %d is on record%s", NextKeyFileName, side.why, pending, leftInPlace)
			break
		}
		abandon()
	case sideValid:
		found := false
		if side.st.Seq >= 2 {
			if found, err = hasRekeyAt(s.dir, segs, side.st.Seq-1); err != nil {
				return st, 0, nil, err
			}
		}
		switch {
		case found:
			// A key file that is already on the new chain is left where it
			// is: only the removal was missing.
			if !onChain(s.dir, segs, st, side.st) {
				if err := s.setState(side.st); err != nil {
					return st, 0, nil, err
				}
				st = side.st
			}
			havePending = havePending && pending >= st.Seq
			if err := s.removeNextKey(); err != nil {
				incomplete("a rekey was interrupted after its entry at seq %[3]d was written; the new key seals the entries from seq %[4]d, "+byHand+
					": until it is gone, whoever can read it can derive every key of the new chain", NextKeyFileName, err, side.st.Seq-1, side.st.Seq)
				// Open reported the step as unfinished, so the retry that
				// finishes it says so, the first retry included.
				s.retryRemoval(rekeyCompleted())
				break
			}
			notes = append(notes, RecoveryNote{
				Rule: RuleRekeyCompleted,
				Message: fmt.Sprintf("a rekey was interrupted after its entry at seq %d was written; it was finished and the new key seals the entries from seq %d",
					side.st.Seq-1, side.st.Seq),
			})
		case havePending:
			incomplete("%s names seq %d but the rekey entry on record is at seq %d%s", NextKeyFileName, side.st.Seq, pending, leftInPlace)
		default:
			abandon()
		}
	}
	if havePending {
		// The new chain's first key is gone. The old key is still ratcheted
		// past the entry so recording goes on, but not silently: the note
		// refers to the entry, and verify reports a rekey that did not take
		// effect as a failure unless it finds that.
		notes = append(notes, RecoveryNote{
			Rule: RuleRekeyIncomplete,
			Ref:  pending,
			Message: fmt.Sprintf("a rekey entry is on record at seq %d but its key file is missing: the rekey did not take effect and the previous key seals the entries after it; a key orangebox rekey printed for it verifies nothing, so run orangebox rekey again",
				pending),
		})
		lost = pending
	}
	return st, lost, notes, nil
}

// retryRemoval puts the store into the state Rekey leaves after a failed
// removal of NextKeyFileName. done is the note for the retry that gets it
// removed.
func (s *Store) retryRemoval(done RecoveryNote) {
	s.finishing, s.finishStep, s.finishDone = true, finishRemove, done
	s.finishBackoff = finishBackoffMin
	s.finishAt = s.mono().Add(s.finishBackoff)
}

// onChain reports whether the key file state st is on the chain that
// starts with first. The key file is never past the entry after the end of
// the log, which bounds the ratchet steps a damaged key file can ask for.
func onChain(dir string, segs []segment, st, first seal.State) bool {
	if st.Seq < first.Seq || len(segs) == 0 {
		return false
	}
	last, ok := tailSeq(dir, segs[len(segs)-1].name)
	if !ok || st.Seq > last+1 {
		return false
	}
	return st.Key == seal.Advance(first.Key, st.Seq-first.Seq)
}

// nextKeyOpenHook is nil except in tests, which set it to act between the
// lstat and the open of NextKeyFileName.
var nextKeyOpenHook func()

type sideKind int

const (
	sideNone sideKind = iota
	// sideUnusable is a side file the store did not write, or cannot read.
	sideUnusable
	// sideDamaged is the store's own side file, cut short by a crash.
	sideDamaged
	sideValid
)

type sideFile struct {
	kind sideKind
	why  string
	st   seal.State
}

// inspectNextKey reads NextKeyFileName through one descriptor, opened
// without blocking, after an lstat that does not follow a link. A file it
// cannot open or check is unusable, never an error, so a bad side file does
// not keep the store from opening.
func (s *Store) inspectNextKey() sideFile {
	fi, err := s.root.Lstat(NextKeyFileName)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return sideFile{kind: sideNone}
	case err != nil:
		return sideFile{kind: sideUnusable, why: fmt.Sprintf("it could not be examined (%v)", err)}
	case !fi.Mode().IsRegular():
		return sideFile{kind: sideUnusable, why: "it is not a regular file"}
	}
	if nextKeyOpenHook != nil {
		nextKeyOpenHook()
	}
	f, err := s.root.OpenFile(NextKeyFileName, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return sideFile{kind: sideUnusable, why: fmt.Sprintf("it could not be opened (%v)", err)}
	}
	defer func() { _ = f.Close() }()
	open, err := f.Stat()
	if err != nil {
		return sideFile{kind: sideUnusable, why: fmt.Sprintf("it could not be examined (%v)", err)}
	}
	sys, ok := open.Sys().(*syscall.Stat_t)
	switch {
	case !os.SameFile(fi, open) || !open.Mode().IsRegular():
		return sideFile{kind: sideUnusable, why: "it changed while it was read"}
	case open.Mode().Perm() != 0o600:
		return sideFile{kind: sideUnusable, why: fmt.Sprintf("it has mode %04o, not 0600", open.Mode().Perm())}
	case !ok || int(sys.Uid) != processUID():
		return sideFile{kind: sideUnusable, why: fmt.Sprintf("it is not owned by uid %d", processUID())}
	case open.Size() != nextKeyBytes:
		return sideFile{kind: sideDamaged, why: fmt.Sprintf("it is %d bytes, not %d", open.Size(), nextKeyBytes)}
	}
	// The descriptor's own path reopens the same file whatever happens to
	// its name.
	st, err := seal.LoadState(fdpath.Of(int(f.Fd()))) //nolint:gosec // descriptors fit in an int
	if err != nil {
		return sideFile{kind: sideDamaged, why: "it is not a valid key file"}
	}
	return sideFile{kind: sideValid, st: st}
}

// nextKeyBytes is the size of the key file format: a four byte magic, the
// seq and the key.
const nextKeyBytes = 4 + 8 + int64(len(seal.Key{}))

// newestRekeyFrom returns the seq of the newest rekey entry at or after
// seq from that hands over to the chain after it.
func newestRekeyFrom(dir string, segs []segment, from uint64) (seq uint64, found bool, err error) {
	if len(segs) == 0 {
		return 0, false, nil
	}
	// On an ordinary start the key file is past the end of the log, which
	// the last line shows without reading the segment.
	if last, ok := tailSeq(dir, segs[len(segs)-1].name); ok && last < from {
		return 0, false, nil
	}
	start := 0
	for i, sg := range segs {
		if sg.first <= from {
			start = i
		}
	}
	for rec, err := range readSegments(dir, segs[start:]) {
		var le *LineError
		switch {
		case errors.As(err, &le):
			continue
		case err != nil:
			return 0, false, err
		}
		if rec.Body.Seq >= from && isHandover(rec) {
			seq, found = rec.Body.Seq, true
		}
	}
	return seq, found, nil
}

// tailSeq returns the seq of the last entry of segment name, when it can be
// read.
func tailSeq(dir, name string) (uint64, bool) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return 0, false
	}
	defer func() { _ = root.Close() }()
	f, err := openSegment(root, name)
	if err != nil {
		return 0, false
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil || fi.Size() == 0 {
		return 0, false
	}
	t, problem, err := lastEntry(f, name)
	if err != nil || problem != "" {
		return 0, false
	}
	return t.seq, true
}

// isHandover reports whether rec is a rekey entry whose data names the seq
// after it as the start of the new chain.
func isHandover(rec Record) bool {
	if rec.Body.Kind != entry.KindRekey || !rec.Line.HashOK() {
		return false
	}
	data, err := ParseRekey(rec.Body.Data)
	return err == nil && data.NextSeq == rec.Body.Seq+1
}

// hasRekeyAt reports whether the log holds a rekey entry at seq that hands
// over to the chain starting at seq+1.
func hasRekeyAt(dir string, segs []segment, seq uint64) (bool, error) {
	from := 0
	for i, sg := range segs {
		if sg.first <= seq {
			from = i
		}
	}
	for rec, err := range readSegments(dir, segs[from:]) {
		var le *LineError
		switch {
		case errors.As(err, &le):
			continue
		case err != nil:
			return false, err
		case rec.Body.Seq != seq:
			continue
		}
		return isHandover(rec), nil
	}
	return false, nil
}

func (s *Store) setState(st seal.State) error {
	s.state = st
	if err := seal.WriteState(s.keyFile, st); err != nil {
		return err
	}
	return s.datasync(s.keyFile)
}

func (s *Store) trimTornTail(name string) (cut, size int64, err error) {
	f, err := openRegularFlag(s.root, name, os.O_RDWR)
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

// chainsLost is the message of the note for a log that does not name its
// key chains.
func (s *Store) chainsLost(empty bool, seq uint64) string {
	why := "no segment header that names a key chain is left in the log"
	switch {
	case empty && seq == 1:
		why = ChainFileName + ", in which orangebox init names the first key chain, is missing or is not what init writes"
	case empty:
		why = fmt.Sprintf("the key file is at seq %d and the log has no entries", seq)
	}
	return why + ", so the log does not name its key chains: its segment headers from here on name none, and orangebox verify fails on it whatever is recorded. " +
		"Recording goes on. The way out is a new log: move this state directory aside and run orangebox init"
}

// startChain writes the header of a new segment when the log ends with a
// rekey entry that took effect: the rekey was interrupted before the new
// chain's first entry, and until that entry is written the key file holds
// the chain's seal start state. A failure leaves the rotation owed to the
// next entry.
func (s *Store) startChain(lastRekey uint64) {
	if s.seg == nil || lastRekey == 0 || lastRekey != s.lastSeq || s.accountRekey || s.state.Seq != s.lastSeq+1 {
		return
	}
	s.rotate = true
	if s.prepare(s.now()) == nil {
		_ = s.Sync()
	}
}
