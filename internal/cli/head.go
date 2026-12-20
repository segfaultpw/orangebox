package cli

import (
	"fmt"
	"io"

	"github.com/segfaultpw/orangebox/internal/store"
)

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
	rec, found, err := lastEntry(dir)
	if err != nil {
		return failRead(stderr, dir, err)
	}
	if !found {
		return fail(stderr, "the log in %s has no entries", dir)
	}
	_, err = fmt.Fprintf(stdout, "seq=%d ts=%s hash=%s\n", rec.Body.Seq, rec.Body.TS, rec.Line.Hash)
	if err != nil {
		return fail(stderr, "write output: %s", rootCause(err))
	}
	return 0
}

// lastEntry returns the newest readable entry, reading only the newest
// segment that holds one.
func lastEntry(dir string) (store.Record, bool, error) {
	segs, err := segments(dir)
	if err != nil {
		return store.Record{}, false, err
	}
	for i := len(segs) - 1; i >= 0; i-- {
		var last store.Record
		found := false
		_, _, err := readSegment(dir, segs[i].name, segRead{line: 1}, func(rec store.Record, err error) bool {
			if err == nil {
				last, found = rec, true
			}
			return true
		})
		if err != nil {
			return store.Record{}, false, err
		}
		if found {
			return last, true, nil
		}
	}
	return store.Record{}, false, nil
}
