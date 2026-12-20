package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/segfaultpw/orangebox/internal/daemon"
	"github.com/segfaultpw/orangebox/internal/seal"
)

// System is what init and rekey need from the machine besides the state
// directory: the root check, accounts, systemd and signals. Main uses the
// real one; MainWith takes a fake, so these commands run in tests without
// root or a system bus.
type System interface {
	Geteuid() int
	LookupUser(name string) (uid, gid int, err error)
	AddToGroup(user, group string) error
	Systemctl(args ...string) error
	SystemctlUser(user string, args ...string) error
	Chown(path string, uid, gid int) error
	Signal(pid int, sig syscall.Signal) error
}

// hostSystem is the machine orangebox runs on. command runs a program and
// is replaced in tests to see the command lines without running them.
type hostSystem struct {
	command func(name string, args ...string) error
}

func newHostSystem() hostSystem { return hostSystem{command: runCommand} }

func (hostSystem) Geteuid() int { return os.Geteuid() }

func (hostSystem) LookupUser(name string) (int, int, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, 0, err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return 0, 0, fmt.Errorf("user %s has a non-numeric uid %q", name, u.Uid)
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return 0, 0, fmt.Errorf("user %s has a non-numeric gid %q", name, u.Gid)
	}
	return uid, gid, nil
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

func (hostSystem) Chown(path string, uid, gid int) error { return os.Chown(path, uid, gid) }

func (hostSystem) Signal(pid int, sig syscall.Signal) error { return syscall.Kill(pid, sig) }

// runCommand runs a program and turns a failure into the last line it
// printed, which is where systemctl and usermod say what went wrong.
func runCommand(name string, args ...string) error {
	out, err := exec.CommandContext(context.Background(), name, args...).CombinedOutput() //nolint:gosec // the programs and arguments are fixed by init and rekey
	if err == nil {
		return nil
	}
	if last := lastLine(out); last != "" {
		return errors.New(last)
	}
	return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
}

// exists reports whether anything, a dangling link included, is at path.
func exists(path string) (bool, error) {
	_, err := os.Lstat(path)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	}
	return false, err
}

// checkOwned confirms that path is a file of the given type, owner and
// permissions, as the daemon, which runs as another user, needs it.
func checkOwned(path string, dir bool, uid, gid int, perm fs.FileMode) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	switch {
	case dir && !fi.IsDir():
		return fmt.Errorf("%s is not a directory", path)
	case !dir && !fi.Mode().IsRegular():
		return fmt.Errorf("%s is not a regular file", path)
	case fi.Mode().Perm() != perm:
		return fmt.Errorf("%s has mode %04o, want %04o", path, fi.Mode().Perm(), perm)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot read the owner of %s", path)
	}
	if int(st.Uid) != uid || int(st.Gid) != gid {
		return fmt.Errorf("%s is owned by %d:%d, want %d:%d", path, st.Uid, st.Gid, uid, gid)
	}
	return nil
}

// writeKeyFile creates a key file at path that must not exist yet, owned
// by uid and gid with mode 0600, and confirms both. On any failure the file
// is removed, so no key is left behind that nobody was shown.
func writeKeyFile(sys System, path string, s seal.State, uid, gid int) error {
	// Creating the name exclusively first means SaveState only ever writes
	// a file this call made, and the removal below cannot hit another one.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // path is inside the state directory
	if err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	err = seal.SaveState(path, s)
	if err == nil {
		err = sys.Chown(path, uid, gid)
	}
	if err == nil {
		err = checkOwned(path, false, uid, gid, 0o600)
	}
	if err == nil {
		err = syncDir(filepath.Dir(path))
	}
	if err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // the state directory
	if err != nil {
		return err
	}
	if err := d.Sync(); err != nil {
		_ = d.Close()
		return err
	}
	return d.Close()
}

// daemonPID returns the pid of the process that holds the state
// directory's lock, which only a running orangeboxd does, or 0 when no
// process holds it.
func daemonPID(stateDir string) (int, error) {
	lockPath := filepath.Join(stateDir, daemon.LockFileName)
	want, err := os.Stat(lockPath)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	st, ok := want.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, fmt.Errorf("cannot read the inode of %s", lockPath)
	}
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
		if len(dev) != 3 || dev[2] != strconv.FormatUint(st.Ino, 10) {
			continue
		}
		pid, err := strconv.Atoi(f[4])
		if err != nil || pid <= 0 {
			continue
		}
		if hasOpen(pid, want) {
			return pid, nil
		}
	}
	return 0, nil
}

// hasOpen reports whether process pid has the file want open. /proc/locks
// names the device differently from stat on some file systems, btrfs
// subvolumes among them, so a lock on the same inode number is confirmed
// through the holder's open files.
func hasOpen(pid int, want fs.FileInfo) bool {
	dir := filepath.Join("/proc", strconv.Itoa(pid), "fd")
	ents, err := os.ReadDir(dir)
	if err != nil {
		return false
	}
	for _, e := range ents {
		if fi, err := os.Stat(filepath.Join(dir, e.Name())); err == nil && os.SameFile(fi, want) {
			return true
		}
	}
	return false
}

// lastLine is the last line of b with surrounding space removed, or "".
func lastLine(b []byte) string {
	lines := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
	return string(bytes.TrimSpace(lines[len(lines)-1]))
}
