package cli

import (
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// needsLockHolder skips a test that finds the running daemon by the lock
// it holds, which macOS cannot.
func needsLockHolder(t *testing.T) {
	t.Helper()
	t.Skip(errNoLockHolder.Error())
}

// TestHostSystemCommandLines: the four things init and rekey ask of the
// service manager, carried out with launchd, and anything else refused.
func TestHostSystemCommandLines(t *testing.T) {
	var got []string
	h := hostSystem{command: func(name string, args ...string) error {
		got = append(got, strings.Join(append([]string{name}, args...), " "))
		return nil
	}}
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	for _, err := range []error{
		h.AddToGroup("alice", "_orangebox"),
		h.Systemctl(append([]string{"enable", "--now"}, daemonUnits...)...),
		h.SystemctlUser(me.Username, "enable", "--now", notifyUnit),
		h.Systemctl("is-active", "--quiet", "orangeboxd.service"),
		h.Systemctl("reload", "orangeboxd.service"),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	want := []string{
		"/usr/sbin/dseditgroup -o edit -a alice -t user _orangebox",
		"/bin/launchctl enable system/pw.segfault.orangeboxd",
		"/bin/launchctl bootstrap system /Library/LaunchDaemons/pw.segfault.orangeboxd.plist",
		"/bin/launchctl bootstrap gui/" + me.Uid + " /Library/LaunchAgents/pw.segfault.orangebox.notify.plist",
		"/bin/launchctl print system/pw.segfault.orangeboxd",
		"/bin/launchctl kill HUP system/pw.segfault.orangeboxd",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("commands %q, want %q", got, want)
	}
	got = nil
	if err := h.Systemctl("stop", "orangeboxd.service"); err == nil || len(got) != 0 {
		t.Fatalf("stop: %v after %q", err, got)
	}
	if err := h.SystemctlUser(me.Username, "disable", notifyUnit); err == nil || len(got) != 0 {
		t.Fatalf("disable for a user: %v after %q", err, got)
	}
	if err := h.SystemctlUser("orangebox-no-such-user", "enable", "--now", notifyUnit); err == nil || len(got) != 0 {
		t.Fatalf("an unknown user: %v after %q", err, got)
	}
	h.command = func(string, ...string) error { return os.ErrNotExist }
	if err := h.Systemctl("is-active", "--quiet", "orangeboxd.service"); err == nil {
		t.Fatal("a job launchctl cannot print counts as active")
	}
}

// TestReadPathIsTheOpenedDirectory: the path root reads the log by is the
// directory's name while that name still leads to the directory opened.
func TestReadPathIsTheOpenedDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	d, err := openStateDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if got, err := d.readPath(); err != nil || got != dir {
		t.Fatalf("readPath = %q %v, want %q", got, err, dir)
	}
	// Another directory takes the name.
	if err := os.Rename(dir, dir+".moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if got, err := d.readPath(); err == nil || !strings.Contains(err.Error(), dir+" is no longer the directory that was opened") {
		t.Fatalf("readPath after the name was taken = %q %v", got, err)
	}
}

// TestReadPathAsRootNeedsARootOwnedName: root does not read the log by a
// name that someone else could point elsewhere between the check and the
// read.
func TestReadPathAsRootNeedsARootOwnedName(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	d, err := openStateDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	parent := filepath.Dir(dir)
	owned := fakeFiles{}
	for _, p := range prefixes(parent) {
		owned[p] = node{0, fs.ModeDir | 0o755, ""}
	}
	if got, err := d.namedPath(0, owned); err != nil || got != dir {
		t.Fatalf("with a root-owned parent: %q %v", got, err)
	}
	owned[parent] = node{501, fs.ModeDir | 0o755, ""}
	_, err = d.namedPath(0, owned)
	if err == nil || !strings.Contains(err.Error(), "could be replaced by another while it is read") ||
		!strings.Contains(err.Error(), parent+" is owned by uid 501, not by root") {
		t.Fatalf("with a user's parent: %v", err)
	}
}
