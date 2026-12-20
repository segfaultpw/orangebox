// Package store keeps the append-only log: hash-chained, per-entry sealed
// entries in daily JSON Lines segments, and the ratcheting key file beside
// them.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/seal"
)

const (
	// KeyFileName is the name of the key file inside the log directory.
	KeyFileName = "seal.key"
	// NextKeyFileName holds the first state of the new chain while a rekey
	// is in progress, so a crash in the middle of it can be finished or
	// undone from what is on disk.
	NextKeyFileName = "seal.key.next"
	// DefaultSegmentMaxBytes is the size at which a segment is rotated.
	DefaultSegmentMaxBytes int64 = 256 << 20

	tsLayout     = "2006-01-02T15:04:05.000000000Z07:00"
	syncInterval = 100 * time.Millisecond
)

// ErrRekeyNotStarted wraps a Rekey failure that came before the rekey
// entry was written: nothing changed and the current chain stays in force.
var ErrRekeyNotStarted = errors.New("the rekey was not started")

// ErrRekeyUnfinished matches every Rekey failure after the rekey entry was
// written: the new chain is in force, but a later step of the switch
// failed. The store retries that step and the ones after it with a backoff
// on later appends, syncs and Close. On its own it is the failure of the
// last step: NextKeyFileName, which holds the new chain's first key, could
// not be removed, and until it is gone whoever can read it can derive every
// key of the new chain. ErrRekeyEntryNotSynced and
// ErrRekeyKeyFileNotSwitched are the failures of the steps before it.
var ErrRekeyUnfinished = errors.New("the rekey took effect but its temporary key file " + NextKeyFileName + " could not be removed")

// ErrRekeyEntryNotSynced is the ErrRekeyUnfinished of a rekey entry that
// was written but could not be synced. The key file is not switched before
// the entry is on disk, so a power loss until then undoes the rekey.
var ErrRekeyEntryNotSynced error = &unfinishedStep{"the rekey entry was written but could not be synced to disk"}

// ErrRekeyKeyFileNotSwitched is the ErrRekeyUnfinished of a key file that
// could not take the new chain's state. A restart finishes the switch from
// NextKeyFileName.
var ErrRekeyKeyFileNotSwitched error = &unfinishedStep{"the rekey took effect but the key file " + KeyFileName + " could not be switched to the new key"}

type unfinishedStep struct{ msg string }

func (e *unfinishedStep) Error() string { return e.msg }

func (e *unfinishedStep) Is(target error) bool { return target == ErrRekeyUnfinished }

// The steps of a rekey that are still to do once its entry is written.
const (
	finishSync = iota
	finishKeyFile
	finishRemove
)

const (
	finishBackoffMin = time.Second
	finishBackoffMax = time.Minute
)

// Options configures Open.
type Options struct {
	Dir             string
	SegmentMaxBytes int64            // DefaultSegmentMaxBytes when zero or negative
	Now             func() time.Time // time.Now when nil
}

// Draft is an entry before the store assigns its seq, time and links.
type Draft struct {
	Kind    entry.Kind
	Peer    *entry.Peer
	Harness string
	Norm    json.RawMessage
	Raw     json.RawMessage
	Data    json.RawMessage
}

// Store appends to the log. It must be used from one goroutine only.
type Store struct {
	dir      string
	maxBytes int64
	now      func() time.Time

	root    *os.Root
	keyFile *os.File
	state   seal.State

	seg     *os.File
	segName string
	segDate string
	segSize int64
	// headerDue is set while the active segment still lacks its header
	// entry, and headerFor is the previous segment's name to put in it,
	// empty in the first segment of a log.
	headerDue bool
	headerFor string
	// rotate makes the next entry start a new segment whatever the date and
	// the size, and holdKey keeps appends from writing the key file; advance
	// uses both.
	rotate, holdKey bool
	// chains are the key chains of the log, the last the one in force, as
	// every segment header lists them; nil when they are not known, see
	// chainsOf.
	chains []ChainRef
	// accountRekey is set by recover when a rekey entry is on record whose
	// key was lost, until a segment header after it is on disk, see advance.
	accountRekey bool

	lastSeq  uint64
	lastHash string
	lastTS   time.Time

	dirty    bool
	lastSync time.Time
	mono     func() time.Time
	datasync func(*os.File) error

	closed bool
	broken error

	// finishing is set from the rekey entry's append until NextKeyFileName
	// is removed, and by Open when it could not remove the file; finishStep
	// is the step to do next and finishAt when the next attempt is due.
	// finishDone is the note to leave when a retry gets there.
	finishing     bool
	finishStep    int
	finishAt      time.Time
	finishBackoff time.Duration
	finishDone    RecoveryNote

	notes []RecoveryNote
}

// Open opens the log in o.Dir, repairing what a crash can leave behind and
// reporting it in the returned notes. It returns seal.ErrNoKey when the key
// file does not exist.
func Open(o Options) (*Store, []RecoveryNote, error) {
	if o.Dir == "" {
		return nil, nil, errors.New("store: no directory given")
	}
	st, err := seal.LoadState(filepath.Join(o.Dir, KeyFileName))
	if err != nil {
		return nil, nil, err
	}
	if st.Seq == 0 {
		return nil, nil, fmt.Errorf("key file %s holds seq 0", filepath.Join(o.Dir, KeyFileName))
	}
	s := &Store{
		dir:      o.Dir,
		maxBytes: o.SegmentMaxBytes,
		now:      o.Now,
		mono:     time.Now,
		datasync: fdatasync,
	}
	if s.maxBytes <= 0 {
		s.maxBytes = DefaultSegmentMaxBytes
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.root, err = os.OpenRoot(o.Dir); err != nil {
		return nil, nil, fmt.Errorf("open log directory: %w", err)
	}
	if s.keyFile, err = s.root.OpenFile(KeyFileName, os.O_WRONLY, 0); err != nil {
		_ = s.root.Close()
		return nil, nil, fmt.Errorf("open key file: %w", err)
	}
	if err := s.keyFile.Chmod(0o600); err != nil {
		s.closeFiles()
		return nil, nil, fmt.Errorf("chmod key file: %w", err)
	}
	notes, err := s.recover(st)
	if err != nil {
		s.closeFiles()
		return nil, nil, err
	}
	s.lastSync = s.mono()
	return s, notes, nil
}

// Append writes one entry and advances the key. The entry is in the segment
// file, and the key that sealed it is overwritten in the key file, before
// Append returns; both files are synced at most every 100 ms and on Close.
//
// Errors come in two forms, and callers must tell them apart by the body:
//   - Zero body (Seq == 0) and an error: nothing was written, the seq was
//     not used, and the event counts as refused.
//   - Non-zero body and an error: the entry is in the log under body.Seq,
//     but advancing the key file or syncing failed afterwards. The event is
//     stored and must not be counted as refused; the store keeps going and
//     the next Append rewrites the key file.
func (s *Store) Append(d Draft) (entry.Body, error) {
	if err := s.usable(); err != nil {
		return entry.Body{}, err
	}
	s.retryFinish()
	now := s.now()
	if err := s.prepare(now); err != nil {
		return entry.Body{}, err
	}
	return s.write(now, d)
}

// Rekey appends a rekey entry sealed by the current chain, then continues
// with the chain of next: its seal start state seals the following entry,
// which is the header of a new segment, written at once. The rekey entry's
// data names the new chain, with the tag next holds for the seq it starts
// at. The store never sees the chain's root key.
//
// The switch has four steps, each synced before the next, so Open can
// finish or undo it after a crash at any point: the new chain's first
// state goes to NextKeyFileName; the rekey entry is appended; the key file
// takes the new state; NextKeyFileName is removed.
func (s *Store) Rekey(next ChainOffer) error {
	notStarted := func(err error) error { return fmt.Errorf("%w: %w", ErrRekeyNotStarted, err) }
	if err := s.usable(); err != nil {
		return notStarted(err)
	}
	s.retryFinish()
	if s.finishing {
		return notStarted(fmt.Errorf("%s from the previous rekey is still there", NextKeyFileName))
	}
	now := s.now()
	if err := s.prepare(now); err != nil {
		return notStarted(err)
	}
	pending := seal.State{Seq: s.state.Seq + 1, Key: next.Start}
	rd := RekeyData{NextSeq: pending.Seq}
	// A store that lost its chains writes a rekey entry that names none,
	// whatever the offer says: such a log does not verify either way.
	if n := len(s.chains); n > 0 {
		ord := s.chains[n-1].Ordinal + 1
		if next.Ordinal != ord {
			return notStarted(fmt.Errorf("the key was prepared for chain %d, and the next chain of this log is chain %d", next.Ordinal, ord))
		}
		tag, ok := next.tagFor(pending.Seq)
		if !ok {
			return notStarted(fmt.Errorf("the new chain would start at seq %d, outside the %d seqs from %d on that the key was prepared for: the log moved on too far meanwhile, so run orangebox rekey again",
				pending.Seq, len(next.Tags), next.FirstStart))
		}
		rd.Chain = &ChainRef{Ordinal: ord, Start: pending.Seq, Tag: tag}
	}
	if err := s.writeNextKey(pending); err != nil {
		return notStarted(err)
	}
	if err := rekeyStop(1); err != nil {
		return err
	}
	data, err := json.Marshal(rd)
	if err != nil {
		return notStarted(errors.Join(fmt.Errorf("encode rekey data: %w", err), s.removeNextKey()))
	}
	// The old chain's next state is not written to the key file: step 3
	// overwrites it anyway, and written before the segment is synced it
	// could reach the disk ahead of the entry.
	b, werr := s.writeEntry(now, Draft{Kind: entry.KindRekey, Data: data}, false)
	if b.Seq == 0 {
		return notStarted(errors.Join(werr, s.removeNextKey()))
	}
	// From here the rekey entry is in the log, so the new chain is in force
	// in this process whatever fails. On disk it is in force once the entry
	// is synced: Open then finishes the switch from NextKeyFileName, and
	// without the entry it undoes it.
	s.state = pending
	if rd.Chain != nil {
		s.chains = append(slices.Clone(s.chains), *rd.Chain)
	}
	// The new chain begins in a segment of its own, see finishSteps.
	s.rotate = true
	s.dirty = true
	s.finishing = true
	s.finishStep = finishSync
	s.finishBackoff = 0
	s.finishDone = RecoveryNote{}
	return errors.Join(werr, s.finishRekey())
}

// finishRekey does what is left of a rekey after its entry is written:
// sync the entry, write the current state to the key file, remove
// NextKeyFileName. The key file is not touched before the entry is on disk,
// or a power loss could leave it on a chain no entry hands over to. On
// failure the next attempt is put off by a growing backoff.
func (s *Store) finishRekey() error {
	err := s.finishSteps()
	if err != nil {
		if s.finishDone.Rule == "" {
			s.finishDone = RecoveryNote{
				Rule: RuleRekeyCompleted,
				Message: fmt.Sprintf("the rekey that was left unfinished is now complete: its entry is on disk, %s holds the new key and %s is removed; nothing is left to do by hand",
					KeyFileName, NextKeyFileName),
			}
		}
		s.finishBackoff = min(max(2*s.finishBackoff, finishBackoffMin), finishBackoffMax)
		s.finishAt = s.mono().Add(s.finishBackoff)
		return err
	}
	s.finishing = false
	if s.finishDone.Rule != "" {
		s.notes = append(s.notes, s.finishDone)
		s.finishDone = RecoveryNote{}
	}
	return rekeyStop(4)
}

func (s *Store) finishSteps() error {
	if s.finishStep == finishSync {
		err := s.datasync(s.seg)
		if stop := rekeyStop(2); stop != nil {
			return stop
		}
		if err != nil {
			return fmt.Errorf("%w: %w", ErrRekeyEntryNotSynced, err)
		}
		s.finishStep = finishKeyFile
	}
	if s.finishStep == finishKeyFile {
		// The first entry of the new chain is the header of a new segment,
		// written at once: it names the chain, and with it on disk the key
		// file takes the state after it. The chain's seal start state is
		// then nowhere but in NextKeyFileName, which goes next. When the
		// segment cannot be started the start state goes to the key file,
		// so that recording goes on, and the rotation stays owed.
		if s.rotate {
			_ = s.prepare(s.now())
		}
		err := seal.WriteState(s.keyFile, s.state)
		if err == nil {
			err = s.datasync(s.keyFile)
		}
		if err != nil {
			return fmt.Errorf("%w: %w", ErrRekeyKeyFileNotSwitched, err)
		}
		s.finishStep = finishRemove
		if stop := rekeyStop(3); stop != nil {
			return stop
		}
	}
	if err := s.removeNextKey(); err != nil {
		return fmt.Errorf("%w: %w", ErrRekeyUnfinished, err)
	}
	return nil
}

// TakeNotes returns what the store found or finished inside Append, Rekey
// and Sync since the last call, for the caller to record: a retried rekey
// that is now complete, or something moved out of the way of a new segment.
func (s *Store) TakeNotes() []RecoveryNote {
	notes := s.notes
	s.notes = nil
	return notes
}

// retryFinish retries finishRekey when an attempt is due. Its failure is
// already known to the caller of Rekey, so it is not reported again.
func (s *Store) retryFinish() {
	if s.finishing && !s.mono().Before(s.finishAt) {
		_ = s.finishRekey()
	}
}

// rekeyStep is nil except in tests, which return an error from it to stop
// Rekey after the given step, as a crash there would.
var rekeyStep func(step int) error

func rekeyStop(step int) error {
	if rekeyStep == nil {
		return nil
	}
	return rekeyStep(step)
}

// writeNextKey creates NextKeyFileName with st, mode 0600, and syncs it and
// the directory. The create is exclusive, so a file or a link already at
// the name makes it fail instead of being written through.
func (s *Store) writeNextKey(st seal.State) error {
	f, err := s.root.OpenFile(NextKeyFileName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("%s is left from an interrupted rekey; inspect and remove it to rekey", NextKeyFileName)
	}
	if err != nil {
		return fmt.Errorf("create %s: %w", NextKeyFileName, err)
	}
	err = seal.WriteState(f, st)
	if err == nil {
		err = f.Chmod(0o600)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = syncRootDir(s.root)
	}
	if err != nil {
		return errors.Join(fmt.Errorf("write %s: %w", NextKeyFileName, err), s.removeNextKey())
	}
	return nil
}

func (s *Store) removeNextKey() error {
	if err := s.root.Remove(NextKeyFileName); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("remove %s: %w", NextKeyFileName, err)
	}
	return syncRootDir(s.root)
}

// Last returns the seq, hash and time of the newest entry in the log. It
// returns zero values when the log is empty, and also after Open recovered
// from a damaged last entry, until the next entry is appended.
func (s *Store) Last() (seq uint64, hash string, ts time.Time) {
	return s.lastSeq, s.lastHash, s.lastTS
}

// Sync flushes the segment and then the key file to disk. The order only
// holds for this call: between syncs the kernel may write back the key file
// before the segment data, so after a power loss the key can be ahead of the
// log as well as behind it. Open handles both.
func (s *Store) Sync() error {
	if s.closed {
		return nil
	}
	s.retryFinish()
	if !s.dirty {
		return nil
	}
	if s.seg != nil {
		if err := s.datasync(s.seg); err != nil {
			return err
		}
	}
	if err := s.datasync(s.keyFile); err != nil {
		return err
	}
	s.dirty = false
	s.lastSync = s.mono()
	return nil
}

// Close syncs and closes the log. Closing twice is not an error.
func (s *Store) Close() error {
	if s.closed {
		return nil
	}
	var ferr error
	if s.finishing {
		ferr = s.finishRekey()
	}
	err := errors.Join(ferr, s.Sync())
	s.closeFiles()
	s.closed = true
	return err
}

func (s *Store) closeFiles() {
	if s.seg != nil {
		_ = s.seg.Close()
		s.seg = nil
	}
	if s.keyFile != nil {
		_ = s.keyFile.Close()
	}
	if s.root != nil {
		_ = s.root.Close()
	}
}

func (s *Store) usable() error {
	if s.closed {
		return errors.New("store is closed")
	}
	return s.broken
}

// prepare rotates the segment when needed and writes a pending segment
// header, so the caller's entry gets the seq that follows.
func (s *Store) prepare(now time.Time) error {
	date := utcDate(now)
	due := s.seg == nil || date != s.segDate || s.segSize >= s.maxBytes
	// The segment a rekey owes its chain waits until the rekey entry is on
	// disk: a power loss before that undoes the rekey, and must not leave a
	// segment of a chain that never started.
	owed := s.rotate && (!s.finishing || s.finishStep != finishSync)
	if due || owed {
		f, name, err := s.newSegment(date)
		if err != nil && !due {
			// A rotation that is only owed does not stop recording: the log
			// goes on in the segment it has.
			return s.header(now)
		}
		if err != nil {
			return err
		}
		prev := s.segName
		if s.seg != nil {
			// The old segment is synced before it is closed because Sync only
			// reaches the active segment.
			if err := s.datasync(s.seg); err != nil {
				_ = f.Close()
				_ = s.root.Remove(name)
				if !due {
					return s.header(now)
				}
				return err
			}
			_ = s.seg.Close()
		}
		s.seg, s.segName, s.segDate, s.segSize = f, name, date, 0
		s.headerDue, s.headerFor = true, prev
		s.rotate = false
	}
	return s.header(now)
}

// header writes the header of the active segment if it is still due.
func (s *Store) header(now time.Time) error {
	if !s.headerDue {
		return nil
	}
	h := SegmentHeader{PrevSegment: s.headerFor}
	if n := len(s.chains); n > 0 {
		h.Chain, h.Earlier = &s.chains[n-1], s.chains[:n-1]
	}
	data, err := json.Marshal(h)
	if err != nil {
		return fmt.Errorf("encode segment header: %w", err)
	}
	b, err := s.write(now, Draft{Kind: entry.KindSegmentHeader, Data: data})
	if b.Seq != 0 {
		s.headerDue = false
	}
	return err
}

func (s *Store) write(now time.Time, d Draft) (entry.Body, error) {
	return s.writeEntry(now, d, true)
}

// writeEntry appends d. advanceKey writes the next state to the key file,
// which every append does except the rekey entry's and those that follow
// it before it is synced.
func (s *Store) writeEntry(now time.Time, d Draft, advanceKey bool) (entry.Body, error) {
	now = now.UTC().Round(0)
	body := entry.Body{
		Seq:     s.state.Seq,
		TS:      now.Format(tsLayout),
		Prev:    s.lastHash,
		Kind:    d.Kind,
		Peer:    d.Peer,
		Harness: d.Harness,
		Norm:    d.Norm,
		Raw:     d.Raw,
		Data:    d.Data,
	}
	line, err := entry.Seal(body, s.state.Key)
	if err != nil {
		return entry.Body{}, err
	}
	buf := append(line.Encode(), '\n')
	if n, err := s.seg.Write(buf); err != nil {
		if n > 0 {
			if terr := s.seg.Truncate(s.segSize); terr != nil {
				s.broken = fmt.Errorf("segment %s holds a partial line that could not be removed: %w", s.segName, terr)
				return entry.Body{}, errors.Join(err, s.broken)
			}
		}
		return entry.Body{}, fmt.Errorf("append to %s: %w", s.segName, err)
	}
	s.segSize += int64(len(buf))
	s.lastSeq, s.lastHash, s.lastTS = body.Seq, line.Hash, now
	s.state = seal.State{Seq: body.Seq + 1, Key: seal.Next(s.state.Key)}
	s.dirty = true
	// While a rekey entry is not on disk yet the key file stays on the old
	// chain, as the rekey entry's own append leaves it.
	if !advanceKey || s.holdKey || (s.finishing && s.finishStep == finishSync) {
		return body, nil
	}
	if err := seal.WriteState(s.keyFile, s.state); err != nil {
		return body, fmt.Errorf("entry %d written but the key file was not advanced: %w", body.Seq, err)
	}
	if s.mono().Sub(s.lastSync) >= syncInterval {
		if err := s.Sync(); err != nil {
			return body, err
		}
	}
	return body, nil
}

// NextChain is the ordinal the next chain of the log gets and the first
// seq it can start at, for an offer made right now. known is false when the
// store does not know its chains.
func (s *Store) NextChain() (ordinal, firstStart uint64, known bool) {
	if n := len(s.chains); n > 0 {
		ordinal, known = s.chains[n-1].Ordinal+1, true
	}
	return ordinal, s.state.Seq + 1, known
}
