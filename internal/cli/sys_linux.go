package cli

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/segfaultpw/orangebox/internal/fdpath"
)

// readPath names the opened directory for code that takes a path, such as
// the store's readers. It resolves to this directory even if its name is
// replaced, and those readers do not follow links out of it.
func (d *stateDir) readPath() (string, error) {
	return fdpath.Of(d.fd), nil
}

// lockHolder is the pid of the process that holds the lock on the file
// lock describes, or 0 when no process holds it.
func lockHolder(lock unix.Stat_t) (int, error) {
	locks, err := os.ReadFile("/proc/locks")
	if err != nil {
		return 0, err
	}
	for line := range strings.Lines(string(locks)) {
		// "1: FLOCK  ADVISORY  WRITE 1234 fd:01:5678 0 EOF". A waiter has
		// "->" after the number, so its fields do not match.
		f := strings.Fields(line)
		if len(f) < 6 || f[1] != "FLOCK" || f[3] != "WRITE" {
			continue
		}
		dev := strings.Split(f[5], ":")
		if len(dev) != 3 || dev[2] != strconv.FormatUint(lock.Ino, 10) {
			continue
		}
		pid, err := strconv.Atoi(f[4])
		if err != nil || pid <= 0 {
			continue
		}
		if hasOpen(pid, lock.Dev, lock.Ino) {
			return pid, nil
		}
	}
	return 0, nil
}

// hasOpen reports whether process pid has the file dev and ino open.
// /proc/locks names the device differently from stat on some file systems,
// btrfs subvolumes among them, so a lock on the same inode number is
// confirmed through the holder's open files.
func hasOpen(pid int, dev, ino uint64) bool {
	dir := filepath.Join("/proc", strconv.Itoa(pid), "fd")
	ents, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range ents {
		var st unix.Stat_t
		if unix.Stat(filepath.Join(dir, e.Name()), &st) == nil && st.Dev == dev && st.Ino == ino {
			return true
		}
	}
	return false
}

func (h hostSystem) AddToGroup(name, group string) error {
	return h.command("usermod", "-aG", group, name)
}

func (h hostSystem) Systemctl(args ...string) error {
	return h.command("systemctl", args...)
}

func (h hostSystem) SystemctlUser(name string, args ...string) error {
	return h.command("systemctl", append([]string{"--user", "--machine=" + name + "@"}, args...)...)
}
