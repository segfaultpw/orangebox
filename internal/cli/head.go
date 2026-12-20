package cli

import (
	"fmt"
	"io"

	"github.com/segfaultpw/orangebox/internal/store"
)

// headDamaged is the exit status of a head line printed although unreadable
// lines were seen on the way to it, so a job that stores the line notices.
const headDamaged = 3

// runHead prints the newest entry as one line, for users who keep it
// elsewhere to notice a log cut short or deleted.
func runHead(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("head", stderr)
	c := addCommon(fs)
	pos, err := parseArgs(fs, args)
	if err != nil {
		return usageStatus(err, 2)
	}
	if len(pos) > 0 {
		_, _ = fmt.Fprintf(stderr, "orangebox head: unexpected argument %q\n", pos[0])
		return 2
	}
	_, dir, err := c.load()
	if err != nil {
		return fail(stderr, "%v", err)
	}
	rec, found, problems, err := lastEntry(dir)
	for _, p := range problems {
		warnEntry(stderr, p)
	}
	if err != nil {
		return failRead(stderr, dir, err)
	}
	if !found {
		return fail(stderr, "the log in %s has no entries", dir)
	}
	_, err = fmt.Fprintf(stdout, "seq=%d ts=%s hash=%s\n", rec.Body.Seq, clean(rec.Body.TS), clean(rec.Line.Hash))
	if err != nil {
		return fail(stderr, "write output: %s", rootCause(err))
	}
	if len(problems) > 0 {
		return headDamaged
	}
	return 0
}

// lastEntry returns the newest readable entry, reading only the newest
// segment that holds one. problems are the unreadable lines met on the way,
// including a torn last line of a segment that is not the newest, which
// head still answers past but the user must hear about.
func lastEntry(dir string) (last store.Record, found bool, problems []error, err error) {
	segs, err := store.ListSegments(dir)
	if err != nil {
		return store.Record{}, false, nil, err
	}
	for i := len(segs) - 1; i >= 0 && !found; i-- {
		end, err := store.ReadSegment(dir, segs[i].Name, store.SegmentPos{}, func(rec store.Record, err error) bool {
			if err != nil {
				problems = append(problems, err)
				return true
			}
			last, found = rec, true
			return true
		})
		if err != nil {
			return store.Record{}, false, problems, err
		}
		if end.Partial && i < len(segs)-1 {
			problems = append(problems, tornLine(segs[i].Name, end.Pos))
		}
	}
	return last, found, problems, nil
}
