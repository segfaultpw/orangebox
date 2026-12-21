package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// errNoLockHolder is why rekey cannot signal the daemon itself on macOS.
var errNoLockHolder = errors.New("rekey without launchd is not supported on macOS: the process that holds the state lock cannot be found there")

// lockHolder is the pid of the process that holds the lock on the file
// lock describes. Linux reads it from /proc/locks. macOS has no such list,
// F_GETLK does not name the holder of a flock, and a pid file would let the
// daemon's account choose the process root signals, so there is none: on
// macOS rekey reaches the daemon through launchd.
func lockHolder(unix.Stat_t) (int, error) {
	return 0, errNoLockHolder
}

func (h hostSystem) AddToGroup(name, group string) error {
	return dsAddToGroup(h.command, name, group)
}

// Systemctl carries out with launchd the three things init and rekey ask
// of the daemon's service, see System.
func (h hostSystem) Systemctl(args ...string) error {
	switch {
	case len(args) >= 2 && args[0] == "enable" && args[1] == "--now":
		return launchdStartDaemon(h.command)
	case len(args) >= 1 && args[0] == "is-active":
		if !launchdLoaded(h.command) {
			return errors.New("launchd does not hold the job " + daemonLabel)
		}
		return nil
	case len(args) >= 1 && args[0] == "reload":
		return launchdReloadDaemon(h.command)
	}
	return fmt.Errorf("launchd has no counterpart for %q", strings.Join(args, " "))
}

// SystemctlUser starts the notifier in the graphical session of the user
// name, see System.
func (h hostSystem) SystemctlUser(name string, args ...string) error {
	if len(args) < 2 || args[0] != "enable" || args[1] != "--now" {
		return fmt.Errorf("launchd has no counterpart for %q", strings.Join(args, " "))
	}
	uid, _, err := h.LookupUser(name)
	if err != nil {
		return err
	}
	return launchdStartNotifier(h.command, uid)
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
