package store

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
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
	// Two names can hold the same first seq when newSegment had to pad the
	// seq wider; the wider one is the later one.
	slices.SortFunc(segs, func(a, b segment) int {
		return cmp.Or(cmp.Compare(a.first, b.first), cmp.Compare(len(a.name), len(b.name)), cmp.Compare(a.name, b.name))
	})
	return segs, nil
}

func createSegment(root *os.Root, name string) (*os.File, error) {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_APPEND|os.O_CREATE|os.O_EXCL, segmentMode)
	if err != nil {
		return nil, fmt.Errorf("create segment: %w", err)
	}
	// The umask may have narrowed the mode, and group readers need 0640.
	err = f.Chmod(segmentMode)
	if err != nil {
		err = fmt.Errorf("chmod segment: %w", err)
	} else {
		err = syncRootDir(root)
	}
	if err != nil {
		// An empty file left at the name would be in the way of the next
		// attempt.
		_ = f.Close()
		_ = root.Remove(name)
		return nil, err
	}
	return f, nil
}

// maxSeqDigits is the widest seq a segment name may hold.
const maxSeqDigits = 20

// displaceRename moves what squats a segment name aside; tests replace it.
var displaceRename = renameNoReplace

// renameNoReplace renames from to to, two names in root, and fails with
// EEXIST when to is taken: a plain rename would replace what someone put
// there after the name was chosen. Neither name is followed when it is a
// link. A filesystem without the flag gets a check and a plain rename.
func renameNoReplace(root *os.Root, from, to string) error {
	d, err := root.Open(".")
	if err != nil {
		return fmt.Errorf("open log directory: %w", err)
	}
	defer func() { _ = d.Close() }()
	rc, err := d.SyscallConn()
	if err != nil {
		return err
	}
	var rerr error
	if err := rc.Control(func(fd uintptr) {
		rerr = unix.Renameat2(int(fd), from, int(fd), to, unix.RENAME_NOREPLACE) //nolint:gosec // descriptors fit in an int
	}); err != nil {
		return err
	}
	if errors.Is(rerr, unix.EINVAL) || errors.Is(rerr, unix.ENOSYS) {
		if _, err := root.Lstat(to); !errors.Is(err, fs.ErrNotExist) {
			return &os.LinkError{Op: "rename", Old: from, New: to, Err: unix.EEXIST}
		}
		return root.Rename(from, to)
	}
	if rerr != nil {
		return &os.LinkError{Op: "rename", Old: from, New: to, Err: rerr}
	}
	return nil
}

// newSegment creates the segment whose first entry is the next seq. The
// name may be taken by something the store did not put there, and recording
// must not stop for it: the squatter is renamed aside, which follows no
// link, and when that fails the segment gets the same seq padded wider,
// which the naming rule also allows. Either way a note says so.
func (s *Store) newSegment(date string) (*os.File, string, error) {
	name := segmentName(date, s.state.Seq)
	f, err := createSegment(s.root, name)
	if !errors.Is(err, fs.ErrExist) {
		return f, name, err
	}
	what := s.describe(name)
	aside, rerr := s.displace(name)
	if rerr == nil {
		// The note is owed for the rename, whatever becomes of the create.
		s.notes = append(s.notes, RecoveryNote{
			Rule: RuleLogCorrupt,
			Message: fmt.Sprintf("%s was found at the name of the next segment, %s; it was renamed to %s and the log continues in a new %s",
				what, name, aside, name),
		})
		if f, err = createSegment(s.root, name); !errors.Is(err, fs.ErrExist) {
			return f, name, err
		}
		what, rerr = s.describe(name), errors.New("the name was taken again after it was cleared")
	}
	for width := len(name) - len(date) - len("-.jsonl") + 1; width <= maxSeqDigits; width++ {
		alt := fmt.Sprintf("%s-%0*d.jsonl", date, width, s.state.Seq)
		if f, err = createSegment(s.root, alt); err == nil {
			s.notes = append(s.notes, RecoveryNote{
				Rule: RuleLogCorrupt,
				Message: fmt.Sprintf("%s was found at the name of the next segment, %s, and could not be moved out of the way (%v); the log continues in %s instead, and %s should be inspected and removed",
					what, name, rerr, alt, name),
			})
			return f, alt, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			break
		}
	}
	return nil, "", err
}

// displace renames name to a free name beside it that no reader takes for
// a segment.
func (s *Store) displace(name string) (string, error) {
	nanos := s.now().UnixNano()
	for range 16 {
		aside := fmt.Sprintf("%s.displaced-%d", name, nanos)
		err := displaceRename(s.root, name, aside)
		if err == nil {
			return aside, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return "", err
		}
		nanos++
	}
	return "", errors.New("no free name to rename it to")
}

func (s *Store) describe(name string) string {
	fi, err := s.root.Lstat(name)
	switch {
	case err != nil:
		return "something"
	case fi.Mode()&fs.ModeSymlink != 0:
		return "a symbolic link"
	case fi.IsDir():
		return "a directory"
	case fi.Mode()&fs.ModeNamedPipe != 0:
		return "a FIFO"
	case fi.Mode().IsRegular():
		return "a file the log did not create"
	}
	return "something that is not a file"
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
