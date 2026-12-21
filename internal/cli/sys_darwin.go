package cli

import (
	"errors"

	"golang.org/x/sys/unix"
)

// lockHolder is the pid of the process that holds the lock on the file
// lock describes, or 0 when no process holds it. Linux reads it from
// /proc/locks; macOS has no such list, and what takes its place there is
// not written yet.
func lockHolder(unix.Stat_t) (int, error) {
	return 0, errors.New("finding the running orangeboxd is not implemented on macOS")
}
