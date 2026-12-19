package store

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"os"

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
var openSegment = func(root *os.Root, name string) (*os.File, error) { return root.Open(name) }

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
	if err != nil {
		return yield(Record{Segment: name}, fmt.Errorf("open segment: %w", err))
	}
	defer func() { _ = f.Close() }()
	r := bufio.NewReaderSize(f, scanChunk)
	for n := 1; ; n++ {
		b, err := r.ReadBytes('\n')
		if err == nil {
			rec, perr := parseRecord(b[:len(b)-1], name, n)
			if !yield(rec, perr) {
				return false
			}
			continue
		}
		if errors.Is(err, io.EOF) {
			if len(b) > 0 && !newest {
				return yield(Record{Segment: name}, &LineError{Segment: name, Line: n, Err: errors.New("unterminated last line")})
			}
			return true
		}
		return yield(Record{Segment: name}, fmt.Errorf("read %s: %w", name, err))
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
