package store

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"os"
	"syscall"

	"github.com/segfaultpw/orangebox/internal/entry"
)

// Record is one entry as read back from disk.
type Record struct {
	Line    entry.Line
	Body    entry.Body
	Segment string
}

// LineError reports a segment line that cannot be parsed. Any other error
// from Read is an I/O failure.
type LineError struct {
	Segment string
	Line    int
	Err     error
}

func (e *LineError) Error() string {
	return fmt.Sprintf("%s line %d: %v", e.Segment, e.Line, e.Err)
}

func (e *LineError) Unwrap() error { return e.Err }

// Tests replace this to simulate I/O failures, which file modes cannot do
// when the tests run as root.
var openSegment = openRegular

// segmentOpenHook is nil except in tests, which set it to act between the
// lstat and the open of a segment.
var segmentOpenHook func(name string)

// openRegular opens a segment for reading.
func openRegular(root *os.Root, name string) (*os.File, error) {
	return openRegularFlag(root, name, os.O_RDONLY)
}

// openRegularFlag opens a segment. Root follows links inside the directory
// and a FIFO would block the open, so the open does not block and the file
// must be the regular file the name held before it, not a link. Nothing is
// written or cut through a descriptor that fails this.
func openRegularFlag(root *os.Root, name string, flag int) (*os.File, error) {
	before, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", name)
	}
	if segmentOpenHook != nil {
		segmentOpenHook(name)
	}
	f, err := root.OpenFile(name, flag|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err == nil && (!fi.Mode().IsRegular() || !os.SameFile(before, fi)) {
		err = fmt.Errorf("%s changed while it was opened", name)
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// Read yields every entry of every segment in dir, oldest segment first.
//
// A line that cannot be parsed is yielded as a *LineError, with whatever of
// the Record could be filled in, and reading goes on with the next line. An
// unterminated last line of the newest segment is skipped: it is either being
// written or a torn tail that Open removes. The same in an older segment is
// yielded as a *LineError.
func Read(dir string) iter.Seq2[Record, error] {
	return func(yield func(Record, error) bool) {
		segs, err := listSegments(dir)
		if err != nil {
			yield(Record{}, err)
			return
		}
		for rec, err := range readSegments(dir, segs) {
			if !yield(rec, err) {
				return
			}
		}
	}
}

// readSegments reads segs in the given order and treats the last of them as
// the newest segment of the log.
func readSegments(dir string, segs []segment) iter.Seq2[Record, error] {
	return func(yield func(Record, error) bool) {
		root, err := os.OpenRoot(dir)
		if err != nil {
			yield(Record{}, fmt.Errorf("open log directory: %w", err))
			return
		}
		defer func() { _ = root.Close() }()
		for i, sg := range segs {
			if !readSegment(root, sg.name, i == len(segs)-1, yield) {
				return
			}
		}
	}
}

func readSegment(root *os.Root, name string, newest bool, yield func(Record, error) bool) bool {
	f, err := openSegment(root, name)
	// A segment listed and then gone was pruned in between. A reader that
	// needs every entry sees the hole in the seq numbers.
	if errors.Is(err, fs.ErrNotExist) {
		return true
	}
	if err != nil {
		return yield(Record{Segment: name}, fmt.Errorf("open segment: %w", err))
	}
	defer func() { _ = f.Close() }()
	end, err := scanSegment(f, name, SegmentPos{}, yield)
	switch {
	case err != nil:
		return yield(Record{Segment: name}, err)
	case end.Stopped:
		return false
	case end.Partial && !newest:
		return yield(Record{Segment: name}, &LineError{Segment: name, Line: end.Pos.Line, Err: errors.New("unterminated last line")})
	}
	return true
}

// SegmentPos is a place in a segment file: the byte offset of a line start
// and that line's number. The zero value is the start of the segment.
type SegmentPos struct {
	Offset int64
	Line   int // 1-based; 0 means 1
}

// SegmentEnd is how far ReadSegment got.
type SegmentEnd struct {
	// Pos is just after the last complete line read.
	Pos SegmentPos
	// Partial is set when bytes without a final newline follow Pos: a line
	// being written in the newest segment, a torn line in any other.
	Partial bool
	// Stopped is set when yield returned false; Pos is after the line it
	// was given.
	Stopped bool
}

// ErrSegmentShrank is returned by ReadSegment when the segment is shorter
// than the offset to read from. The store only appends, so the file was cut
// or replaced.
var ErrSegmentShrank = errors.New("segment is shorter than the offset read before")

// ReadSegment yields the entries of the complete lines of segment name in
// dir from pos on, as Read does: a line that cannot be parsed is yielded as
// a *LineError and reading goes on. Bytes after the last newline are not
// yielded; SegmentEnd.Partial reports them, and the caller decides whether
// they are a line still being written or a torn one.
func ReadSegment(dir, name string, pos SegmentPos, yield func(Record, error) bool) (SegmentEnd, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return SegmentEnd{Pos: pos}, fmt.Errorf("open log directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	f, err := openSegment(root, name)
	if err != nil {
		return SegmentEnd{Pos: pos}, fmt.Errorf("open segment: %w", err)
	}
	defer func() { _ = f.Close() }()
	if pos.Offset > 0 {
		fi, err := f.Stat()
		if err != nil {
			return SegmentEnd{Pos: pos}, fmt.Errorf("stat %s: %w", name, err)
		}
		if fi.Size() < pos.Offset {
			return SegmentEnd{Pos: pos}, fmt.Errorf("%s has %d bytes, read up to %d before: %w", name, fi.Size(), pos.Offset, ErrSegmentShrank)
		}
		if _, err := f.Seek(pos.Offset, io.SeekStart); err != nil {
			return SegmentEnd{Pos: pos}, fmt.Errorf("seek %s: %w", name, err)
		}
	}
	return scanSegment(f, name, pos, yield)
}

// MaxLineBytes is the longest line a reader takes into memory. The store
// writes one entry to a line, and the configuration bounds a message at
// config.MaxMessageBytes, which keeps an entry well below this. A longer
// line was not written by the store, and reading it whole would let one
// line of a segment exhaust the memory of every reader, root's verify and
// rekey included.
const MaxLineBytes = 256 << 20

// maxLineBytes is MaxLineBytes, lowered in tests.
var maxLineBytes = MaxLineBytes

// readLine reads the next line of r, its newline included. A line longer
// than limit is read to its end and not kept: long says so, and n is the
// line's length either way. With io.EOF, n counts the bytes that follow
// the last newline.
func readLine(r *bufio.Reader, limit int) (line []byte, n int64, long bool, err error) {
	for {
		part, err := r.ReadSlice('\n')
		n += int64(len(part))
		switch {
		case long:
		case len(line)+len(part) > limit:
			long, line = true, nil
		default:
			line = append(line, part...)
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return line, n, long, err
	}
}

// scanSegment reads f, positioned at pos, line by line.
func scanSegment(f *os.File, name string, pos SegmentPos, yield func(Record, error) bool) (SegmentEnd, error) {
	if pos.Line == 0 {
		pos.Line = 1
	}
	r := bufio.NewReaderSize(f, scanChunk)
	for {
		b, n, long, err := readLine(r, maxLineBytes)
		if err == nil {
			rec, perr := Record{Segment: name}, error(nil)
			if long {
				perr = &LineError{Segment: name, Line: pos.Line, Err: fmt.Errorf("the line is %d bytes long, more than the %d a reader takes", n, maxLineBytes)}
			} else {
				rec, perr = parseRecord(b[:len(b)-1], name, pos.Line)
			}
			pos.Offset += n
			pos.Line++
			if !yield(rec, perr) {
				return SegmentEnd{Pos: pos, Stopped: true}, nil
			}
			continue
		}
		if errors.Is(err, io.EOF) {
			return SegmentEnd{Pos: pos, Partial: n > 0}, nil
		}
		return SegmentEnd{Pos: pos}, fmt.Errorf("read %s: %w", name, err)
	}
}

func parseRecord(b []byte, segment string, n int) (Record, error) {
	rec := Record{Segment: segment}
	if err := json.Unmarshal(b, &rec.Line); err != nil {
		return rec, &LineError{Segment: segment, Line: n, Err: err}
	}
	if len(rec.Line.Body) == 0 {
		return rec, &LineError{Segment: segment, Line: n, Err: errors.New("no body")}
	}
	body, err := rec.Line.Decode()
	if err != nil {
		return rec, &LineError{Segment: segment, Line: n, Err: err}
	}
	rec.Body = body
	return rec, nil
}
