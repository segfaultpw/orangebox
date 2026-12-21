package store

import (
	"errors"

	"golang.org/x/sys/unix"
)

// renameExclusive renames from to to, two names in the directory dir is
// open on, and fails with EEXIST when to is taken.
func renameExclusive(dir int, from, to string) error {
	return unix.RenameatxNp(dir, from, dir, to, unix.RENAME_EXCL)
}

// renameExclusiveUnsupported reports whether err says the filesystem has
// no exclusive rename.
func renameExclusiveUnsupported(err error) bool {
	return errors.Is(err, unix.ENOTSUP) || errors.Is(err, unix.EINVAL)
}

// syncData has the data of fd on the disk when it returns. fsync on macOS
// hands the data to the drive and does not wait for the drive to write it;
// F_FULLFSYNC does. A filesystem without it gets fsync.
func syncData(fd int) error {
	if _, err := unix.FcntlInt(uintptr(fd), unix.F_FULLFSYNC, 0); err == nil { //nolint:gosec // a descriptor is not negative
		return nil
	}
	return unix.Fsync(fd)
}
