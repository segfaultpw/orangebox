package store

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"time"

	"golang.org/x/sys/unix"

	"github.com/segfaultpw/orangebox/internal/entry"
)

// PruneData is the data of a prune entry, which records the segments that
// retention is about to remove:
//
//	{"cutoff":"2026-11-19T10:00:00.000000000Z","segments":[{"name":"20261101-000000000001.jsonl","first_seq":1,"last_seq":420}]}
//
// Cutoff is the time every entry of the listed segments is older than, in
// UTC. Segments are the files, oldest first, each with the lowest and the
// highest seq among its entries. The entry is written and synced before the
// first file is removed, so a listed file may still be there after a crash;
// the next prune lists and removes it again.
type PruneData struct {
	Cutoff   string          `json:"cutoff"`
	Segments []PrunedSegment `json:"segments"`
}

// PrunedSegment is one segment of a prune entry.
type PrunedSegment struct {
	Name     string `json:"name"`
	FirstSeq uint64 `json:"first_seq"`
	LastSeq  uint64 `json:"last_seq"`
}

// ErrUndatable is in the error PlanPrune returns when it stopped at a
// segment that holds no entry with a seq and a time: nothing tells how old
// the segment is, so neither it nor any segment after it is pruned until
// someone has looked at it. The error is an *UndatableError.
var ErrUndatable = errors.New("its age is not known")

// UndatableError names the segment PlanPrune stopped at.
type UndatableError struct{ Segment string }

func (e *UndatableError) Error() string {
	return "segment " + e.Segment + " holds no entry with a seq and a time, so " + ErrUndatable.Error()
}

func (e *UndatableError) Is(target error) bool { return target == ErrUndatable }

// PrunePlan is what PlanPrune found to remove.
type PrunePlan struct {
	Cutoff   time.Time
	Segments []PrunedSegment
}

// Prune removes the segments whose every entry is older than olderThan:
// whole segments only, oldest first, never the active one. It appends a
// prune entry that lists them and syncs it before it removes the first.
//
// It reads every segment it removes, so a caller that must not wait uses
// its three steps instead: PlanPrune and RemovePruned from any goroutine,
// RecordPrune between them from the one that owns the store.
func (s *Store) Prune(olderThan time.Time) (removed []string, err error) {
	if err := s.usable(); err != nil {
		return nil, err
	}
	plan, planErr := PlanPrune(context.Background(), s.dir, olderThan)
	if len(plan.Segments) == 0 {
		return nil, planErr
	}
	if err := s.RecordPrune(plan); err != nil {
		return nil, errors.Join(err, planErr)
	}
	removed, err = RemovePruned(s.dir, plan)
	return removed, errors.Join(err, planErr)
}

// PlanPrune lists the segments of dir that a prune with the cutoff
// olderThan removes. It only reads, and is safe beside a store that appends
// to dir.
//
// The newest segment is never listed, so neither is the active one. The
// list is a run of the oldest segments: it stops at the first segment that
// holds an entry at or after the cutoff, and is cut back so that the
// segment after it starts with a header that names its key chain, without
// which the log could not be verified from there. A segment whose age
// cannot be told ends the list as well, and is reported as an error
// together with the plan for the segments before it.
func PlanPrune(ctx context.Context, dir string, olderThan time.Time) (PrunePlan, error) {
	plan := PrunePlan{Cutoff: olderThan.UTC()}
	segs, err := listSegments(dir)
	if err != nil {
		return plan, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return plan, fmt.Errorf("open log directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	var stopped error
	for i := 0; i < len(segs)-1; i++ {
		if err := ctx.Err(); err != nil {
			return PrunePlan{Cutoff: plan.Cutoff}, err
		}
		ps, old, err := segmentAge(ctx, root, segs[i].name, olderThan)
		if err != nil {
			stopped = fmt.Errorf("%w; it and the segments after it were not pruned", err)
			break
		}
		if !old {
			break
		}
		plan.Segments = append(plan.Segments, ps)
	}
	for n := len(plan.Segments); n > 0; n-- {
		ok, err := startsChain(root, segs[n].name)
		if err != nil {
			return PrunePlan{Cutoff: plan.Cutoff}, errors.Join(err, stopped)
		}
		if ok {
			break
		}
		plan.Segments = plan.Segments[:n-1]
	}
	return plan, stopped
}

// segmentAge reads segment name and reports whether every entry of it is
// older than cutoff, with its lowest and highest seq. The time of the last
// entry settles most segments that are too new without reading the rest;
// the whole segment is read before it is called old, because a clock that
// stepped back can leave a newer entry before the last.
func segmentAge(ctx context.Context, root *os.Root, name string, cutoff time.Time) (ps PrunedSegment, old bool, err error) {
	f, err := openSegment(root, name)
	if err != nil {
		return ps, false, fmt.Errorf("open segment %s: %w", name, err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return ps, false, fmt.Errorf("stat %s: %w", name, err)
	}
	if fi.Size() > 0 {
		last := make([]byte, 1)
		if _, err := f.ReadAt(last, fi.Size()-1); err != nil {
			return ps, false, fmt.Errorf("read %s: %w", name, err)
		}
		if last[0] == '\n' {
			t, problem, err := lastEntry(f, name)
			if err != nil {
				return ps, false, err
			}
			if problem == "" && !t.ts.Before(cutoff) {
				return ps, false, nil
			}
		}
	}
	ps.Name = name
	timed := false
	var scanErr error
	lines := 0
	end, err := scanSegment(f, name, SegmentPos{}, func(rec Record, perr error) bool {
		if lines++; lines%1024 == 0 && ctx.Err() != nil {
			scanErr = ctx.Err()
			return false
		}
		if perr != nil || rec.Body.Seq == 0 {
			return true
		}
		ts, terr := time.Parse(time.RFC3339Nano, rec.Body.TS)
		if terr != nil {
			return true
		}
		if !ts.Before(cutoff) {
			return false
		}
		if !timed || rec.Body.Seq < ps.FirstSeq {
			ps.FirstSeq = rec.Body.Seq
		}
		ps.LastSeq = max(ps.LastSeq, rec.Body.Seq)
		timed = true
		return true
	})
	switch {
	case err != nil:
		return ps, false, err
	case scanErr != nil:
		return ps, false, scanErr
	case end.Stopped:
		return ps, false, nil
	case !timed:
		return ps, false, &UndatableError{Segment: name}
	}
	return ps, true, nil
}

// startsChain reports whether the first line of segment name is a segment
// header that names its key chain.
func startsChain(root *os.Root, name string) (bool, error) {
	f, err := openSegment(root, name)
	if err != nil {
		return false, fmt.Errorf("open segment %s: %w", name, err)
	}
	defer func() { _ = f.Close() }()
	line, _, long, err := readLine(bufio.NewReaderSize(f, scanChunk), maxLineBytes)
	if errors.Is(err, io.EOF) || err == nil && long {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read %s: %w", name, err)
	}
	rec, err := parseRecord(line[:len(line)-1], name, 1)
	if err != nil || rec.Body.Kind != entry.KindSegmentHeader || !rec.Line.HashOK() {
		return false, nil
	}
	h, err := ParseSegmentHeader(rec.Body.Data)
	return err == nil && h.Chain != nil, nil
}

// RecordPrune appends the prune entry of p and syncs the log. Nothing is
// removed: RemovePruned does that once this has returned nil.
func (s *Store) RecordPrune(p PrunePlan) error {
	if len(p.Segments) == 0 {
		return nil
	}
	for _, ps := range p.Segments {
		if ps.Name == s.segName {
			return fmt.Errorf("segment %s is the active one and is not pruned", ps.Name)
		}
	}
	data, err := json.Marshal(PruneData{Cutoff: p.Cutoff.UTC().Format(tsLayout), Segments: p.Segments})
	if err != nil {
		return fmt.Errorf("encode prune data: %w", err)
	}
	b, err := s.Append(Draft{Kind: entry.KindPrune, Data: data})
	if b.Seq == 0 {
		return err
	}
	// An error after the write is about the key file, which Sync writes
	// again; what counts here is that the entry is on disk.
	if err := s.Sync(); err != nil {
		return fmt.Errorf("prune entry %d is written but not synced, so nothing was removed: %w", b.Seq, err)
	}
	return nil
}

// RemovePruned removes the segments of p from dir and returns the names of
// those it removed. It must only be called once RecordPrune has recorded p.
// Each file is unlinked by name relative to the directory's descriptor,
// which follows no link and removes no directory. A segment that is already
// gone is passed over.
//
// The segments go oldest first and the directory is synced after each one,
// so that a power loss in the middle leaves the log without a run of its
// oldest segments, as a finished prune does, and never with a hole.
func RemovePruned(dir string, p PrunePlan) (removed []string, err error) {
	if len(p.Segments) == 0 {
		return nil, nil
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open log directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	d, err := root.Open(".")
	if err != nil {
		return nil, fmt.Errorf("open log directory: %w", err)
	}
	defer func() { _ = d.Close() }()
	rc, err := d.SyscallConn()
	if err != nil {
		return nil, err
	}
	for _, ps := range p.Segments {
		if !segmentPattern.MatchString(ps.Name) {
			err = fmt.Errorf("%q is not the name of a segment", ps.Name)
			break
		}
		var uerr error
		if cerr := rc.Control(func(fd uintptr) {
			uerr = unix.Unlinkat(int(fd), ps.Name, 0) //nolint:gosec // descriptors fit in an int
		}); cerr != nil {
			err = cerr
			break
		}
		if errors.Is(uerr, fs.ErrNotExist) {
			continue
		}
		if uerr != nil {
			err = &os.PathError{Op: "unlinkat", Path: ps.Name, Err: uerr}
			break
		}
		removed = append(removed, ps.Name)
		if serr := d.Sync(); serr != nil {
			err = fmt.Errorf("sync log directory: %w", serr)
			break
		}
	}
	return removed, err
}
