package cli

import (
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

func TestHostSystemCommandLines(t *testing.T) {
	var got []string
	h := hostSystem{command: func(name string, args ...string) error {
		got = append(got, strings.Join(append([]string{name}, args...), " "))
		return nil
	}}
	for _, err := range []error{
		h.AddToGroup("alice", "orangebox"),
		h.Systemctl("enable", "--now", "orangeboxd.socket"),
		h.SystemctlUser("alice", "enable", "--now", "orangebox-notify.service"),
		h.Systemctl("reload", "orangeboxd.service"),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	want := []string{
		"usermod -aG orangebox alice",
		"systemctl enable --now orangeboxd.socket",
		"systemctl --user --machine=alice@ enable --now orangebox-notify.service",
		"systemctl reload orangeboxd.service",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("commands %q, want %q", got, want)
	}
}

func TestRunCommandReportsTheLastLineItPrinted(t *testing.T) {
	if err := runCommand("sh", "-c", "echo fine"); err != nil {
		t.Fatalf("a command that succeeds: %v", err)
	}
	err := runCommand("sh", "-c", "echo starting; echo 'Failed to enable unit: Unit file x does not exist.' >&2; exit 1")
	if err == nil || err.Error() != "Failed to enable unit: Unit file x does not exist." {
		t.Fatalf("error %v", err)
	}
	err = runCommand("sh", "-c", "exit 3")
	if err == nil || err.Error() != "sh -c exit 3: exit status 3" {
		t.Fatalf("silent failure: %v", err)
	}
	if err := runCommand(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Fatal("a missing program succeeded")
	}
}

func TestHostSystemAccountsAndFiles(t *testing.T) {
	h := newHostSystem()
	if h.Geteuid() != os.Geteuid() {
		t.Fatal("Geteuid is not the process's")
	}
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	uid, gid, err := h.LookupUser(me.Username)
	if err != nil || strconv.Itoa(uid) != me.Uid || strconv.Itoa(gid) != me.Gid {
		t.Fatalf("LookupUser(%s) = %d %d %v, want %s %s", me.Username, uid, gid, err, me.Uid, me.Gid)
	}
	if _, _, err := h.LookupUser("orangebox-no-such-user"); err == nil {
		t.Fatal("an unknown user was found")
	}
	path := filepath.Join(t.TempDir(), "f")
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := h.Fchown(f, os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}
	fi, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if err := checkInfo(path, fi, false, os.Getuid(), os.Getgid(), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.Signal(os.Getpid(), syscall.Signal(0)); err != nil {
		t.Fatalf("signal 0 to this process: %v", err)
	}
}

func TestCheckInfo(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "f")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	uid, gid := os.Getuid(), os.Getgid()
	for _, c := range []struct {
		path string
		dir  bool
		uid  int
		perm os.FileMode
		want string
	}{
		{file, false, uid, 0o600, ""},
		{dir, true, uid, 0o750, ""},
		{file, true, uid, 0o600, file + " is not a directory"},
		{dir, false, uid, 0o750, dir + " is not a regular file"},
		{file, false, uid, 0o640, file + " has mode 0600, want 0640"},
		{file, false, uid + 1, 0o600, file + " is owned by " + strconv.Itoa(uid) + ":" + strconv.Itoa(gid) + ", want " + strconv.Itoa(uid+1) + ":" + strconv.Itoa(gid)},
	} {
		fi, err := os.Lstat(c.path)
		if err != nil {
			t.Fatal(err)
		}
		err = checkInfo(c.path, fi, c.dir, c.uid, gid, c.perm)
		if (c.want == "" && err != nil) || (c.want != "" && (err == nil || err.Error() != c.want)) {
			t.Errorf("checkInfo(%s, dir=%v, uid=%d, %o) = %v, want %q", c.path, c.dir, c.uid, c.perm, err, c.want)
		}
	}
}
