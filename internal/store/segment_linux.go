package store

import (
	"errors"

	"golang.org/x/sys/unix"
)

// renameExclusive renames from to to, two names in the directory dir is
// open on, and fails with EEXIST when to is taken.
func renameExclusive(dir int, from, to string) error {
	return unix.Renameat2(dir, from, dir, to, unix.RENAME_NOREPLACE)
}

// renameExclusiveUnsupported reports whether err says the filesystem or
// the kernel has no exclusive rename.
func renameExclusiveUnsupported(err error) bool {
	return errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOSYS)
}

// syncData has the data of fd, and the size that goes with it, on the disk
// when it returns.
func syncData(fd int) error {
	return unix.Fdatasync(fd)
}
