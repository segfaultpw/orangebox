package store

import (
	"bytes"
	"cmp"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"syscall"
	"time"
)

const (
	dateLayout  = "20060102"
	segmentMode = 0o640
)

var segmentPattern = regexp.MustCompile(`^(\d{8})-(\d{12,20})\.jsonl$`)

type segment struct {
	name  string
	date  string
	first uint64
}

func segmentName(date string, first uint64) string {
	return fmt.Sprintf("%s-%012d.jsonl", date, first)
}

func utcDate(t time.Time) string {
	return t.UTC().Format(dateLayout)
}

// Segment is one segment file of a log.
type Segment struct {
	Name string
	// Date is the UTC date in the name, as YYYYMMDD.
	Date string
	// First is the seq of the first entry written to it.
	First uint64
}

// ListSegments returns the segment files in dir in the order Read reads
// them: by first seq, not by date, because the clock can step back across
// midnight.
func ListSegments(dir string) ([]Segment, error) {
	segs, err := listSegments(dir)
	if err != nil {
		return nil, err
	}
	out := make([]Segment, len(segs))
	for i, sg := range segs {
		out[i] = Segment{Name: sg.name, Date: sg.date, First: sg.first}
	}
	return out, nil
}

// listSegments returns the segment files in dir ordered by first seq. The
// date in the name is not used for ordering because the clock can step back
// across midnight.
func listSegments(dir string) ([]segment, error) {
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
	ents, err := d.ReadDir(-1)
	if err != nil {
		return nil, fmt.Errorf("list log directory: %w", err)
	}
	var segs []segment
	for _, e := range ents {
		if !e.Type().IsRegular() {
			continue
		}
		m := segmentPattern.FindStringSubmatch(e.Name())
		if m == nil {
			continue
		}
		first, err := strconv.ParseUint(m[2], 10, 64)
		if err != nil {
			continue
		}
		segs = append(segs, segment{name: e.Name(), date: m[1], first: first})
	}
	slices.SortFunc(segs, func(a, b segment) int {
		return cmp.Or(cmp.Compare(a.first, b.first), cmp.Compare(a.name, b.name))
	})
	return segs, nil
}

func createSegment(root *os.Root, name string) (*os.File, error) {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_APPEND|os.O_CREATE|os.O_EXCL, segmentMode)
	if err != nil {
		return nil, fmt.Errorf("create segment: %w", err)
	}
	// The umask may have narrowed the mode, and group readers need 0640.
	if err := f.Chmod(segmentMode); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("chmod segment: %w", err)
	}
	if err := syncRootDir(root); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func syncRootDir(root *os.Root) error {
	d, err := root.Open(".")
	if err != nil {
		return fmt.Errorf("open log directory: %w", err)
	}
	if err := d.Sync(); err != nil {
		_ = d.Close()
		return fmt.Errorf("sync log directory: %w", err)
	}
	if err := d.Close(); err != nil {
		return fmt.Errorf("close log directory: %w", err)
	}
	return nil
}

func fdatasync(f *os.File) error {
	rc, err := f.SyscallConn()
	if err != nil {
		return fmt.Errorf("sync %s: %w", f.Name(), err)
	}
	var serr error
	if err := rc.Control(func(fd uintptr) { serr = syscall.Fdatasync(int(fd)) }); err != nil {
		return fmt.Errorf("sync %s: %w", f.Name(), err)
	}
	if serr != nil {
		return fmt.Errorf("sync %s: %w", f.Name(), serr)
	}
	return nil
}

const scanChunk = 64 << 10

func lastIndexByte(f *os.File, end int64, c byte) (int64, error) {
	buf := make([]byte, scanChunk)
	for end > 0 {
		n := min(int64(len(buf)), end)
		start := end - n
		if _, err := f.ReadAt(buf[:n], start); err != nil {
			return -1, fmt.Errorf("read %s: %w", f.Name(), err)
		}
		if i := bytes.LastIndexByte(buf[:n], c); i >= 0 {
			return start + int64(i), nil
		}
		end = start
	}
	return -1, nil
}
