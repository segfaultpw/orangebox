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

	"golang.org/x/sys/unix"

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
	// Fchown changes the owner of an open file, never a path, so a name
	// replaced by a link cannot redirect it.
	Fchown(f *os.File, uid, gid int) error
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

func (hostSystem) Fchown(f *os.File, uid, gid int) error { return f.Chown(uid, gid) }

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

// lastLine is the last line of b with surrounding space removed, or "".
func lastLine(b []byte) string {
	lines := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
	return string(bytes.TrimSpace(lines[len(lines)-1]))
}

// stateDir is the state directory, opened once. The daemon's account owns
// it and must be treated as hostile to root, so root works in it only
// relative to this handle and through descriptors, and never follows a
// name in it that the account could have replaced with a link.
type stateDir struct {
	path string
	f    *os.File
	fd   int
}

// openStateDir opens path, which must be a directory and not a symbolic
// link.
func openStateDir(path string) (*stateDir, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if fi, lerr := os.Lstat(path); lerr == nil {
			if fi.Mode()&fs.ModeSymlink != 0 {
				return nil, fmt.Errorf("%s is a symbolic link, not a directory", path)
			}
			if !fi.IsDir() {
				return nil, fmt.Errorf("%s is not a directory", path)
			}
		}
		return nil, &fs.PathError{Op: "open", Path: path, Err: err}
	}
	return &stateDir{path: path, f: os.NewFile(uintptr(fd), path), fd: fd}, nil
}

func (d *stateDir) Close() error { return d.f.Close() }

// readPath names the opened directory for code that takes a path, such as
// the store's readers. It resolves to this directory even if its name is
// replaced, and those readers do not follow links out of it.
func (d *stateDir) readPath() string {
	return "/proc/self/fd/" + strconv.Itoa(d.fd)
}

func (d *stateDir) join(name string) string { return filepath.Join(d.path, name) }

// lstat stats name in the directory without following a link.
func (d *stateDir) lstat(name string) (unix.Stat_t, error) {
	var st unix.Stat_t
	err := unix.Fstatat(d.fd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if err != nil {
		return st, &fs.PathError{Op: "lstat", Path: d.join(name), Err: err}
	}
	return st, nil
}

// exists reports whether anything, a link included, is at name.
func (d *stateDir) exists(name string) (bool, error) {
	_, err := d.lstat(name)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	}
	return false, err
}

// create makes a new file at name; an existing entry of any kind, a link
// included, makes it fail.
func (d *stateDir) create(name string) (*os.File, error) {
	fd, err := unix.Openat(d.fd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, &fs.PathError{Op: "create", Path: d.join(name), Err: err}
	}
	return os.NewFile(uintptr(fd), d.join(name)), nil
}

// holds reports whether name is still the file fi describes.
func (d *stateDir) holds(name string, fi fs.FileInfo) bool {
	st, err := d.lstat(name)
	if err != nil {
		return false
	}
	want, ok := fi.Sys().(*syscall.Stat_t)
	return ok && st.Dev == want.Dev && st.Ino == want.Ino
}

// removeIfHeld removes name only while it is the file fi describes. removed
// is false when name is gone or is another file.
func (d *stateDir) removeIfHeld(name string, fi fs.FileInfo) (removed bool, err error) {
	if !d.holds(name, fi) {
		return false, nil
	}
	if err := unix.Unlinkat(d.fd, name, 0); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, &fs.PathError{Op: "remove", Path: d.join(name), Err: err}
	}
	return true, nil
}

// removeIfSame is removeIfHeld for a file known by its stat. A name that
// cannot be looked at any more counts as not holding that file.
func (d *stateDir) removeIfSame(name string, want unix.Stat_t) (removed bool, err error) {
	if st, serr := d.lstat(name); serr != nil || st.Dev != want.Dev || st.Ino != want.Ino {
		return false, nil //nolint:nilerr // gone or replaced: nothing of this file is left to remove
	}
	return d.removeStale(name)
}

// removeStale removes what is at name, which must not be a directory, and
// reports whether something was there.
func (d *stateDir) removeStale(name string) (removed bool, err error) {
	if err := unix.Unlinkat(d.fd, name, 0); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return false, nil
		}
		return false, &fs.PathError{Op: "remove", Path: d.join(name), Err: err}
	}
	return true, nil
}

// checkInfo confirms that fi, of the file at path, has the type, owner and
// permissions the daemon, which runs as another user, needs.
func checkInfo(path string, fi fs.FileInfo, dir bool, uid, gid int, perm fs.FileMode) error {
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

// keyFileBytes is the size of the seal key file format: a four byte magic,
// the seq and the key.
const keyFileBytes = 4 + 8 + len(seal.Key{})

// keyFileStep is nil except in tests, which set it to act on the state
// directory between the steps of writeKeyFile.
var keyFileStep func(step string)

func afterStep(step string) {
	if keyFileStep != nil {
		keyFileStep(step)
	}
}

// writeKeyFile creates the key file name in d, owned by uid and gid with
// mode 0600, and confirms it. Every step after the exclusive create works on
// the descriptor, so a name swapped for a link meanwhile cannot redirect a
// write, a chmod or a chown. On any failure the file is removed, if it is
// still the one created here, so no key is left behind that nobody was
// shown. It returns the file's identity for later checks of the name.
func writeKeyFile(sys System, d *stateDir, name string, s seal.State, uid, gid int) (fs.FileInfo, error) {
	return writeOwned(sys, d, name, func(f *os.File) error { return seal.WriteState(f, s) }, int64(keyFileBytes), 0o600, uid, gid)
}

// writeOwned is writeKeyFile for any content: write puts size bytes into
// the new file, which gets mode.
func writeOwned(sys System, d *stateDir, name string, write func(*os.File) error, size int64, mode fs.FileMode, uid, gid int) (fs.FileInfo, error) {
	f, err := d.create(name)
	if err != nil {
		return nil, err
	}
	created, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	afterStep("created")
	err = write(f)
	afterStep("written")
	if err == nil {
		err = f.Chmod(mode)
		afterStep("chmod")
	}
	if err == nil {
		err = sys.Fchown(f, uid, gid)
		afterStep("chown")
	}
	if err == nil {
		err = f.Sync()
	}
	if err == nil {
		err = checkKeyFile(f, size, mode, uid, gid)
	}
	if err == nil && !d.holds(name, created) {
		err = fmt.Errorf("%s was replaced while it was written", f.Name())
	}
	if err == nil {
		err = d.f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_, _ = d.removeIfHeld(name, created)
		return nil, err
	}
	return created, nil
}

// checkKeyFile confirms through the descriptor that the key file is what
// was written: a regular file with one name, 0600, the daemon's owner and
// the key file's size.
func checkKeyFile(f *os.File, size int64, mode fs.FileMode, uid, gid int) error {
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if err := checkInfo(f.Name(), fi, false, uid, gid, mode); err != nil {
		return err
	}
	if fi.Size() != size {
		return fmt.Errorf("%s has %d bytes, want %d", f.Name(), fi.Size(), size)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Nlink != 1 {
		return fmt.Errorf("%s does not have exactly one name", f.Name())
	}
	return nil
}

// daemonPID returns the pid of the process that holds the state
// directory's lock, which only a running orangeboxd does, or 0 when no
// process holds it.
func daemonPID(d *stateDir) (int, error) {
	lock, err := d.lstat(daemon.LockFileName)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	if lock.Mode&unix.S_IFMT != unix.S_IFREG {
		return 0, nil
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
