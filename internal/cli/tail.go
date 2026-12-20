package cli

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/store"
)

const (
	tailPoll = 250 * time.Millisecond
	// maxShown bounds the seqs tail remembers as printed, so a finding that
	// arrives later can be matched to its row under a filter.
	maxShown = 1 << 16
)

// follower reads a log as it grows: the current segment from where it
// stopped, then each newer segment in turn. It yields what store.Read would.
type follower struct {
	dir string
	cur store.Segment // zero before the first segment
	pos store.SegmentPos
	// warn receives a line when a segment turns out shorter than what was
	// already read from it.
	warn io.Writer
}

// poll passes every entry added since the last poll to fn. fn receives
// records and *store.LineError values only; any other error ends the poll
// and is returned.
func (fl *follower) poll(fn func(store.Record, error) bool) error {
	for {
		// Listing before reading matters: the store creates a new segment
		// only after its last write to the old one, so when the listing
		// shows a newer segment, the read that follows sees all of the old.
		segs, err := store.ListSegments(fl.dir)
		if err != nil {
			return err
		}
		next, ok := fl.after(segs)
		if fl.cur.Name != "" {
			end, err := store.ReadSegment(fl.dir, fl.cur.Name, fl.pos, fn)
			switch {
			case errors.Is(err, store.ErrSegmentShrank):
				_, _ = fmt.Fprintf(fl.warn, "orangebox: warning: %s is shorter than when it was read; reading it again from the start; run orangebox verify\n", fl.cur.Name)
				fl.pos = store.SegmentPos{}
				continue
			case errors.Is(err, fs.ErrNotExist) && ok:
				// Retention removed the segment while it was being read; the
				// newer ones still hold everything after it.
			case err != nil:
				return err
			case end.Stopped:
				fl.pos = end.Pos
				return nil
			default:
				fl.pos = end.Pos
				if ok && end.Partial && !fn(store.Record{Segment: fl.cur.Name}, tornLine(fl.cur.Name, end.Pos)) {
					return nil
				}
			}
		}
		if !ok {
			return nil
		}
		fl.cur, fl.pos = next, store.SegmentPos{}
	}
}

// tornLine is the error store.Read yields for bytes after the last newline
// of a segment that is not the newest.
func tornLine(segment string, pos store.SegmentPos) error {
	return &store.LineError{Segment: segment, Line: pos.Line, Err: errors.New("unterminated last line")}
}

// after returns the segment that follows the current one in segs, which
// is in read order.
func (fl *follower) after(segs []store.Segment) (store.Segment, bool) {
	if fl.cur.Name == "" {
		if len(segs) == 0 {
			return store.Segment{}, false
		}
		return segs[0], true
	}
	for i, s := range segs {
		if s.Name == fl.cur.Name {
			if i+1 < len(segs) {
				return segs[i+1], true
			}
			return store.Segment{}, false
		}
	}
	// The current segment is gone, so continue with the first one written
	// after it.
	for _, s := range segs {
		if s.First > fl.cur.First {
			return s, true
		}
	}
	return store.Segment{}, false
}

func runTail(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("tail", stderr)
	c := addCommon(fs)
	ff := addFilters(fs, false, "")
	n := fs.Int("n", 10, "number of entries to print before following")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return usageStatus(err, 2)
	}
	if len(pos) > 0 {
		_, _ = fmt.Fprintf(stderr, "orangebox tail: unexpected argument %q\n", pos[0])
		return 2
	}
	if *n < 0 {
		_, _ = fmt.Fprintln(stderr, "orangebox tail: -n must not be negative")
		return 2
	}
	f, err := ff.filter(time.Now())
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "orangebox tail: %v\n", err)
		return 2
	}
	_, dir, err := c.load()
	if err != nil {
		return fail(stderr, "%v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return tailLog(ctx, dir, f, *n, tailPoll, stdout, stderr)
}

// tailItem is a row of the backlog, or a finding whose row is not in it.
type tailItem struct {
	row Row
	ref uint64 // set for a finding printed apart from its row
}

type tailer struct {
	dir     string
	m       *matcher
	filters bool
	fm      *formatter
	stderr  io.Writer

	shown     map[uint64]struct{}
	shownList []uint64
}

func (t *tailer) remember(seq uint64) {
	t.shown[seq] = struct{}{}
	t.shownList = append(t.shownList, seq)
	if len(t.shownList) > maxShown {
		delete(t.shown, t.shownList[0])
		t.shownList = t.shownList[1:]
	}
}

// classify reads rec as a row to print, a finding to print apart, or
// nothing.
func (t *tailer) classify(rec store.Record) (it tailItem, finding bool, ok bool) {
	b := rec.Body
	switch b.Kind {
	case entry.KindHeartbeat, entry.KindSegmentHeader:
		return tailItem{}, false, false
	case entry.KindFinding:
		fd, err := decodeFinding(b)
		if err != nil {
			warnEntry(t.stderr, &EntryError{Seq: b.Seq, Segment: rec.Segment, Err: err})
			return tailItem{}, false, false
		}
		row := Row{Event: rec, Findings: []detect.Finding{fd}}
		if fd.Ref == 0 {
			return tailItem{row: row}, true, t.m.match(row)
		}
		_, seen := t.shown[fd.Ref]
		return tailItem{row: row, ref: fd.Ref}, true, seen || !t.filters
	}
	row := Row{Event: rec}
	if !t.m.match(row) {
		return tailItem{}, false, false
	}
	t.remember(b.Seq)
	return tailItem{row: row}, false, true
}

func (t *tailer) print(it tailItem) error {
	if it.ref != 0 {
		return t.fm.finding(it.row.Findings[0], it.ref)
	}
	return t.fm.row(it.row)
}

// tailLog prints the last n matching rows of the log in dir and then every
// new entry, until ctx is done.
func tailLog(ctx context.Context, dir string, f Filter, n int, every time.Duration, stdout, stderr io.Writer) int {
	m, err := newMatcher(f)
	if err != nil {
		return fail(stderr, "%v", err)
	}
	out := bufio.NewWriter(stdout)
	t := &tailer{
		dir: dir, m: m, fm: newFormatter(out, stdout), stderr: stderr, shown: map[uint64]struct{}{},
		filters: f.Session != "" || f.CWD != "" || f.Tool != "" || f.Grep != "" || !f.Since.IsZero() || !f.Until.IsZero(),
	}
	fl, err := t.start(n)
	if err != nil {
		return failRead(stderr, dir, err)
	}
	// The follower passes only line errors to its callbacks, which leave
	// the rest of the log readable; any other error ends the poll.
	var backlog []tailItem
	err = fl.poll(func(rec store.Record, err error) bool {
		if err != nil {
			warnEntry(stderr, err)
			return true
		}
		it, finding, ok := t.classify(rec)
		if !ok {
			return true
		}
		if finding && it.ref != 0 {
			for k := range backlog {
				if backlog[k].ref == 0 && backlog[k].row.Event.Body.Kind != entry.KindFinding && backlog[k].row.Event.Body.Seq == it.ref {
					backlog[k].row.Findings = append(backlog[k].row.Findings, it.row.Findings[0])
					return true
				}
			}
		}
		backlog = append(backlog, it)
		if len(backlog) > n {
			backlog = backlog[1:]
		}
		return true
	})
	if err != nil {
		return failRead(stderr, dir, err)
	}
	for _, it := range backlog {
		if err := t.print(it); err != nil {
			return fail(stderr, "write output: %s", rootCause(err))
		}
	}
	if err := out.Flush(); err != nil {
		return fail(stderr, "write output: %s", rootCause(err))
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return 0
		case <-tick.C:
		}
		var writeErr error
		err := fl.poll(func(rec store.Record, err error) bool {
			if err != nil {
				warnEntry(stderr, err)
				return true
			}
			if it, _, ok := t.classify(rec); ok {
				writeErr = t.print(it)
			}
			return writeErr == nil
		})
		if err != nil {
			_ = out.Flush()
			return failRead(stderr, dir, err)
		}
		if writeErr == nil {
			writeErr = out.Flush()
		}
		if writeErr != nil {
			return fail(stderr, "write output: %s", rootCause(writeErr))
		}
	}
}

// start returns a follower placed at the newest segment from which on the
// log holds at least n matching rows, or at the first segment, so the
// backlog does not need the whole log read.
func (t *tailer) start(n int) (*follower, error) {
	segs, err := store.ListSegments(t.dir)
	if err != nil {
		return nil, err
	}
	fl := &follower{dir: t.dir, warn: t.stderr}
	if len(segs) == 0 {
		return fl, nil
	}
	i := len(segs) - 1
	for rows := 0; i > 0; i-- {
		_, err := store.ReadSegment(t.dir, segs[i].Name, store.SegmentPos{}, func(rec store.Record, err error) bool {
			if err == nil && rec.Body.Kind != entry.KindFinding && rec.Body.Kind != entry.KindHeartbeat &&
				rec.Body.Kind != entry.KindSegmentHeader && t.m.match(Row{Event: rec}) {
				rows++
			}
			return true
		})
		if err != nil {
			return nil, err
		}
		if rows >= n {
			break
		}
	}
	fl.cur = segs[i]
	return fl, nil
}
