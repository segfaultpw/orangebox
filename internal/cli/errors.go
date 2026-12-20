package cli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"

	"github.com/segfaultpw/orangebox/internal/store"
)

const (
	groupHint      = `add your user to group "orangebox" (sudo usermod -aG orangebox $USER) and log in again`
	notInitialized = "orangebox: not initialized, run: sudo orangebox init"
)

// readError turns an error met while reading the log in dir into the one
// line the user sees. Only the innermost cause of other errors is shown, so
// no chain of Go wrapping reaches the user.
func readError(dir string, err error) string {
	switch {
	case errors.Is(err, fs.ErrPermission):
		return fmt.Sprintf("orangebox: cannot read %s: %s", dir, groupHint)
	case errors.Is(err, fs.ErrNotExist) && missing(dir):
		return notInitialized
	}
	return fmt.Sprintf("orangebox: cannot read %s: %s", dir, rootCause(err))
}

func missing(path string) bool {
	_, err := os.Stat(path)
	return errors.Is(err, fs.ErrNotExist)
}

func rootCause(err error) string {
	for {
		next := errors.Unwrap(err)
		if next == nil {
			return err.Error()
		}
		err = next
	}
}

// failRead prints readError and returns the exit status for it.
func failRead(stderr io.Writer, dir string, err error) int {
	_, _ = fmt.Fprintln(stderr, readError(dir, err))
	return 1
}

// warnEntry tells the user about an entry that could not be used, without
// stopping, and points at verify, which says whether it is damage or
// tampering.
func warnEntry(stderr io.Writer, err error) {
	var le *store.LineError
	var ee *EntryError
	switch {
	case errors.As(err, &le):
		_, _ = fmt.Fprintf(stderr, "orangebox: warning: %s line %d cannot be read; run orangebox verify\n", le.Segment, le.Line)
	case errors.As(err, &ee):
		_, _ = fmt.Fprintf(stderr, "orangebox: warning: entry %d in %s: %s; run orangebox verify\n", ee.Seq, ee.Segment, ee.Err)
	}
}

// fail prints a one-line message and returns 1.
func fail(stderr io.Writer, format string, args ...any) int {
	_, _ = fmt.Fprintf(stderr, "orangebox: "+format+"\n", args...)
	return 1
}
