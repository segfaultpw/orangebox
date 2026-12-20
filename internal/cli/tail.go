package cli

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"regexp"
	"slices"
	"strconv"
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

// segmentPattern is the store's segment file name: the UTC date and the
// first seq of the segment.
var segmentPattern = regexp.MustCompile(`^\d{8}-(\d{12,20})\.jsonl$`)

type segFile struct {
	name  string
	first uint64
}

func (a segFile) compare(b segFile) int {
	return cmp.Or(cmp.Compare(a.first, b.first), cmp.Compare(a.name, b.name))
}

// segments lists the segment files of dir in the order store.Read reads
// them: by first seq, not by date, because the clock can step back.
func segments(dir string) ([]segFile, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var segs []segFile
	for _, e := range ents {
		if !e.Type().IsRegular() {
			continue
		}
		m := segmentPattern.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		first, err := strconv.ParseUint(m[1], 10, 64)
		if err != nil {
			continue
		}
		segs = append(segs, segFile{name: e.Name(), first: first})
	}
	slices.SortFunc(segs, segFile.compare)
	return segs, nil
}

// segRead is how far a segment has been read: the byte offset after the
// last complete line and the number of the next line.
type segRead struct {
	off  int64
	line int
	// partial is set when bytes follow the last complete line.
	partial bool
}

// readSegment passes every complete line of dir/name after pos to fn, as
// store.Read would, and returns the new position. stopped reports that fn
// returned false.
func readSegment(dir, name string, pos segRead, fn func(store.Record, error) bool) (segRead, bool, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return pos, false, err
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(name)
	if err != nil {
		return pos, false, err
	}
	defer func() { _ = f.Close() }()
	if _, err := f.Seek(pos.off, io.SeekStart); err != nil {
		return pos, false, err
	}
	r := bufio.NewReaderSize(f, 64<<10)
	pos.partial = false
	for {
		b, err := r.ReadBytes('\n')
		if err != nil {
			if errors.Is(err, io.EOF) {
				pos.partial = len(b) > 0
				return pos, false, nil
			}
			return pos, false, err
		}
		pos.off += int64(len(b))
		rec, perr := parseLine(b[:len(b)-1], name, pos.line)
		pos.line++
		if !fn(rec, perr) {
			return pos, true, nil
		}
	}
}

// parseLine reads one segment line as store.Read does.
func parseLine(b []byte, segment string, n int) (store.Record, error) {
	rec := store.Record{Segment: segment}
	if err := json.Unmarshal(b, &rec.Line); err != nil {
		return rec, &store.LineError{Segment: segment, Line: n, Err: err}
	}
	if len(rec.Line.Body) == 0 {
		return rec, &store.LineError{Segment: segment, Line: n, Err: errors.New("no body")}
	}
	body, err := rec.Line.Decode()
	if err != nil {
		return rec, &store.LineError{Segment: segment, Line: n, Err: err}
	}
	rec.Body = body
	return rec, nil
}

// follower reads a log as it grows: the current segment from where it
// stopped, then each newer segment in turn.
type follower struct {
	dir string
	cur segFile // zero before the first segment
	pos segRead
}

// poll passes every entry added since the last poll to fn.
func (fl *follower) poll(fn func(store.Record, error) bool) error {
	for {
		// Listing before reading matters: the store creates a new segment
		// only after its last write to the old one, so when the listing
		// shows a newer segment, the read that follows sees all of the old.
		segs, err := segments(fl.dir)
		if err != nil {
			return err
		}
		next, ok := fl.after(segs)
		if fl.cur.name != "" {
			pos, stopped, err := readSegment(fl.dir, fl.cur.name, fl.pos, fn)
			switch {
			case errors.Is(err, fs.ErrNotExist) && ok:
				// Retention removed the segment while it was being read; the
				// newer ones still hold everything after it.
			case err != nil:
				return err
			case stopped:
				fl.pos = pos
				return nil
			default:
				fl.pos = pos
				if ok && pos.partial && !fn(store.Record{Segment: fl.cur.name},
					&store.LineError{Segment: fl.cur.name, Line: pos.line, Err: errors.New("unterminated last line")}) {
					return nil
				}
			}
		}
		if !ok {
			return nil
		}
		fl.cur, fl.pos = next, segRead{line: 1}
	}
}

func (fl *follower) after(segs []segFile) (segFile, bool) {
	for _, s := range segs {
		if fl.cur.name == "" || s.compare(fl.cur) > 0 {
			return s, true
		}
	}
	return segFile{}, false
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
	segs, err := segments(t.dir)
	if err != nil {
		return nil, err
	}
	fl := &follower{dir: t.dir}
	if len(segs) == 0 {
		return fl, nil
	}
	i := len(segs) - 1
	for rows := 0; i > 0; i-- {
		_, _, err := readSegment(t.dir, segs[i].name, segRead{line: 1}, func(rec store.Record, err error) bool {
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
	fl.cur, fl.pos = segs[i], segRead{line: 1}
	return fl, nil
}
