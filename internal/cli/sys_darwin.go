package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// lockHolder is the pid of the process that holds the lock on the file
// lock describes, or 0 when no process holds it. Linux reads it from
// /proc/locks; macOS has no such list, and what takes its place there is
// not written yet.
func lockHolder(unix.Stat_t) (int, error) {
	return 0, errors.New("finding the running orangeboxd is not implemented on macOS")
}

// readPath names the opened directory for code that takes a path, such as
// the store's readers.
//
// macOS has no path that stands for an open directory and under which
// names are looked up, so this is the directory's own name, and two checks
// make that name safe for root to use: nobody but root can replace any
// part of it, and it still leads to the directory that is open. The
// daemon's account owns the state directory itself and not the name it
// has in its parent. A process that is not root has no more rights than
// whoever could swap the name, so it skips the first check.
func (d *stateDir) readPath() (string, error) {
	return d.namedPath(os.Geteuid(), hostFiles{})
}

func (d *stateDir) namedPath(euid int, fsys files) (string, error) {
	path, err := filepath.Abs(d.path)
	if err != nil {
		return "", err
	}
	if euid == 0 {
		if err := rootOwned(filepath.Dir(path), fsys); err != nil {
			return "", fmt.Errorf("the state directory %s could be replaced by another while it is read: %w", path, err)
		}
	}
	var open, named unix.Stat_t
	if err := unix.Fstat(d.fd, &open); err != nil {
		return "", &fs.PathError{Op: "fstat", Path: path, Err: err}
	}
	if err := unix.Lstat(path, &named); err != nil {
		return "", &fs.PathError{Op: "lstat", Path: path, Err: err}
	}
	if open.Dev != named.Dev || open.Ino != named.Ino {
		return "", fmt.Errorf("%s is no longer the directory that was opened", path)
	}
	return path, nil
}
