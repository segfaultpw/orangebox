package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
	"github.com/segfaultpw/orangebox/internal/verify"
)

// fakeSystem records what init and rekey ask of the machine. Accounts map
// to the uid and gid of the test process, so the files init chowns can be
// checked without root.
type fakeSystem struct {
	mu    sync.Mutex
	euid  int
	users map[string][2]int
	calls []string
	// fail makes the call whose record starts with the key return the
	// error.
	fail map[string]error
	// onCall runs on every call after it is recorded, outside the lock.
	onCall func(call string)
}

func newFakeSystem() *fakeSystem {
	self := [2]int{os.Getuid(), os.Getgid()}
	return &fakeSystem{users: map[string][2]int{wantAccount: self, "alice": self}, fail: map[string]error{}}
}

func (f *fakeSystem) record(call string) error {
	f.mu.Lock()
	f.calls = append(f.calls, call)
	var err error
	for prefix, e := range f.fail {
		if strings.HasPrefix(call, prefix) {
			err = e
		}
	}
	hook := f.onCall
	f.mu.Unlock()
	if hook != nil {
		hook(call)
	}
	return err
}

func (f *fakeSystem) recorded() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.calls)
}

func (f *fakeSystem) Geteuid() int { return f.euid }

func (f *fakeSystem) LookupUser(name string) (int, int, error) {
	if err := f.record("lookup " + name); err != nil {
		return 0, 0, err
	}
	ids, ok := f.users[name]
	if !ok {
		return 0, 0, user.UnknownUserError(name)
	}
	return ids[0], ids[1], nil
}

func (f *fakeSystem) AddToGroup(user, group string) error {
	return f.record("addgroup " + user + " " + group)
}

func (f *fakeSystem) Systemctl(args ...string) error {
	return f.record("systemctl " + strings.Join(args, " "))
}

func (f *fakeSystem) SystemctlUser(user string, args ...string) error {
	return f.record("systemctl-user " + user + " " + strings.Join(args, " "))
}

func (f *fakeSystem) Fchown(file *os.File, uid, gid int) error {
	return f.record(fmt.Sprintf("chown %s %d:%d", file.Name(), uid, gid))
}

// present reports whether anything, a link included, is at path.
func present(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func (f *fakeSystem) Signal(pid int, sig syscall.Signal) error {
	return f.record(fmt.Sprintf("signal %d %s", pid, sig))
}

func runAdmin(sys System, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := MainWith(args, nil, &out, &errb, sys)
	return code, out.String(), errb.String()
}

// initDir is a state directory that does not exist yet, under a fresh
// temporary directory, and a configuration that names nothing else.
func initDir(t *testing.T) (dir, cfg string) {
	t.Helper()
	base := t.TempDir()
	cfg = filepath.Join(base, "config.toml")
	if err := os.WriteFile(cfg, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(base, "state"), cfg
}

func initArgs(dir, cfg string, extra ...string) []string {
	return append([]string{"init", "--state-dir", dir, "--config", cfg}, extra...)
}

func wantInitBlock(k seal.Key) string {
	return "orangebox verification key (shown once, never stored on this machine):\n" +
		"\n" +
		"  " + seal.EncodeRoot(k, 0) + "\n" +
		"\n" +
		"Store it somewhere off this machine: a password manager or your phone.\n" +
		"You need it for \"orangebox verify\". Without it, tampering by a process\n" +
		"with root cannot be detected. If you lose it, run \"sudo orangebox rekey\".\n" +
		"\n" +
		"Log out and back in so your user picks up the \"" + wantAccount + "\" group, then run:\n" +
		"  orangebox status\n" +
		"Claude Code is recorded from its next session on. To record Codex,\n" +
		"Gemini CLI and OpenCode as well, run:\n" +
		"  sudo orangebox harness install\n"
}

var recoveryCode = regexp.MustCompile(`obx1(-[A-Z2-7]{4})+`)

func loadKey(t *testing.T, dir string) seal.State {
	t.Helper()
	st, err := seal.LoadState(filepath.Join(dir, store.KeyFileName))
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// printedKey is the root key init printed in out, once. It checks that the
// key file holds the seal start state of that root at seq 1, and not the
// root, and that the chain record names chain 0 with the root's tag.
func printedKey(t *testing.T, dir, out string) seal.Key {
	t.Helper()
	codes := recoveryCode.FindAllString(out, -1)
	if len(codes) != 1 {
		t.Fatalf("the key is printed %d times:\n%s", len(codes), out)
	}
	held, err := seal.DecodeRoot(codes[0])
	if err != nil || held.Chain != 0 {
		t.Fatalf("printed key %q is of chain %d: %v", codes[0], held.Chain, err)
	}
	root := held.Key
	if st := loadKey(t, dir); st != (seal.State{Seq: 1, Key: seal.Start(root)}) || st.Key == root {
		t.Fatalf("key file holds seq %d and %x; want seq 1 and the seal start state of the printed key, never the key itself", st.Seq, st.Key)
	}
	chain, err := os.ReadFile(filepath.Join(dir, store.ChainFileName))
	if want := `{"ordinal":0,"start":1,"tag":"` + store.ChainTag(root, 0) + `"}` + "\n"; err != nil || string(chain) != want {
		t.Fatalf("%s holds %q (%v), want %q", store.ChainFileName, chain, err, want)
	}
	return root
}

func checkMode(t *testing.T, path string, want fs.FileMode) {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode() & (fs.ModeType | fs.ModePerm); got != want {
		t.Fatalf("%s mode %v, want %v", path, got, want)
	}
}

func TestInitRefusesWithoutRoot(t *testing.T) {
	dir, cfg := initDir(t)
	sys := newFakeSystem()
	sys.euid = 1000
	code, out, errs := runAdmin(sys, initArgs(dir, cfg)...)
	if code != 1 || out != "" || errs != "orangebox init must run as root: sudo orangebox init\n" {
		t.Fatalf("init as a user: %d %q %q", code, out, errs)
	}
	if calls := sys.recorded(); len(calls) != 0 {
		t.Fatalf("calls without root: %v", calls)
	}
	if present(dir) {
		t.Fatal("init without root created the state directory")
	}
}

func TestInitCreatesKeyAndPrintsItOnce(t *testing.T) {
	t.Setenv("SUDO_USER", "alice")
	dir, cfg := initDir(t)
	sys := newFakeSystem()
	code, out, errs := runAdmin(sys, initArgs(dir, cfg)...)
	if code != 0 || errs != "" {
		t.Fatalf("init: %d %q %q", code, out, errs)
	}
	printed := printedKey(t, dir, out)
	if !strings.HasPrefix(out, wantInitBlock(printed)) {
		t.Fatalf("stdout:\n%s\nwant it to start with:\n%s", out, wantInitBlock(printed))
	}
	checkMode(t, dir, fs.ModeDir|0o750)
	keyPath, chainPath := filepath.Join(dir, store.KeyFileName), filepath.Join(dir, store.ChainFileName)
	checkMode(t, keyPath, 0o600)
	checkMode(t, chainPath, 0o640)
	owner := fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())
	calls := sys.recorded()
	for _, want := range []string{"chown " + dir + " " + owner, "chown " + keyPath + " " + owner, "chown " + chainPath + " " + owner} {
		if !slices.Contains(calls, want) {
			t.Fatalf("calls %v lack %q", calls, want)
		}
	}
	ents, err := os.ReadDir(dir)
	if err != nil || len(ents) != 2 {
		t.Fatalf("state directory holds %v, %v; want only the key file and the chain record", ents, err)
	}
	// The daemon's first start puts the chain init named into the first
	// header, and the log verifies with the printed key.
	st, _, err := store.Open(store.Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Append(store.Draft{Kind: entry.KindHeartbeat}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if rep, err := verify.Run(verify.Options{Dir: dir, Roots: seal.Roots(printed)}); err != nil || !rep.OK() || len(rep.UnusedRoots) != 0 ||
		rep.FirstChain != store.InitialChain(printed) {
		t.Fatalf("verify with the printed key: %+v %v", rep, err)
	}
}

func TestInitRefusesWhenAlreadyInitialized(t *testing.T) {
	dir, cfg := initDir(t)
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	root := seedKey(t, dir)
	sys := newFakeSystem()
	code, out, errs := runAdmin(sys, initArgs(dir, cfg)...)
	if code != 1 || out != "" || errs != "orangebox: already initialized; use \"sudo orangebox rekey\" to start a new key\n" {
		t.Fatalf("init over a key: %d %q %q", code, out, errs)
	}
	if st := loadKey(t, dir); st.Key != seal.Start(root) || st.Seq != 1 {
		t.Fatal("init changed the existing key file")
	}
	if calls := sys.recorded(); len(calls) != 0 {
		t.Fatalf("calls after refusing: %v", calls)
	}
}

func TestInitRefusesInterruptedRekey(t *testing.T) {
	dir, cfg := initDir(t)
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	next := filepath.Join(dir, store.NextKeyFileName)
	if err := os.WriteFile(next, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	sys := newFakeSystem()
	code, out, errs := runAdmin(sys, initArgs(dir, cfg)...)
	if code != 1 || out != "" || errs != "orangebox: "+next+" exists, left by an interrupted rekey; do not run init over it\n" {
		t.Fatalf("init over a side file: %d %q %q", code, out, errs)
	}
	if present(filepath.Join(dir, store.KeyFileName)) || len(sys.recorded()) != 0 {
		t.Fatalf("init went on: calls %v", sys.recorded())
	}
}

func TestInitRefusesLogWithoutKey(t *testing.T) {
	l := newTestLog(t)
	l.event(bash("ls", "s"), "")
	l.close()
	if err := os.Remove(filepath.Join(l.dir, store.KeyFileName)); err != nil {
		t.Fatal(err)
	}
	_, cfg := initDir(t)
	sys := newFakeSystem()
	code, out, errs := runAdmin(sys, initArgs(l.dir, cfg)...)
	if code != 1 || out != "" || errs != "orangebox: the log in "+l.dir+" exists but its key is missing; do not run init over it\n" {
		t.Fatalf("init over a log: %d %q %q", code, out, errs)
	}
	if present(filepath.Join(l.dir, store.KeyFileName)) {
		t.Fatal("init wrote a key next to an existing log")
	}
}

func TestInitAddsSudoUserToGroupAndEnablesUnits(t *testing.T) {
	t.Setenv("SUDO_USER", "alice")
	dir, cfg := initDir(t)
	sys := newFakeSystem()
	keyPath := filepath.Join(dir, store.KeyFileName)
	// Unit conditions are checked when a unit starts, so the key must be in
	// place before any systemctl call.
	sys.onCall = func(call string) {
		if strings.HasPrefix(call, "systemctl") {
			if !present(keyPath) {
				t.Errorf("%q ran before the key file existed", call)
			}
		}
	}
	code, out, errs := runAdmin(sys, initArgs(dir, cfg)...)
	if code != 0 || errs != "" {
		t.Fatalf("init: %d %q %q", code, out, errs)
	}
	var steps []string
	for _, c := range sys.recorded() {
		if !strings.HasPrefix(c, "chown ") && !strings.HasPrefix(c, "lookup ") {
			steps = append(steps, c)
		}
	}
	want := []string{
		"addgroup alice orangebox",
		"systemctl enable --now orangeboxd.socket orangeboxd-alerts.socket orangeboxd.service",
		"systemctl-user alice enable --now orangebox-notify.service",
	}
	if !slices.Equal(steps, want) {
		t.Fatalf("steps %q, want %q", steps, want)
	}
}

func TestInitNotifyFailureIsOnlyAWarning(t *testing.T) {
	t.Setenv("SUDO_USER", "alice")
	dir, cfg := initDir(t)
	sys := newFakeSystem()
	sys.fail["systemctl-user"] = errors.New("Failed to connect to bus: No medium found")
	code, out, errs := runAdmin(sys, initArgs(dir, cfg)...)
	if code != 0 {
		t.Fatalf("init exit %d: %q %q", code, out, errs)
	}
	if !strings.HasPrefix(out, wantInitBlock(printedKey(t, dir, out))) {
		t.Fatalf("stdout %q", out)
	}
	want := "orangebox: warning: the desktop notifier was not enabled for alice: Failed to connect to bus: No medium found. " +
		"Findings are still recorded; enable it later as alice with: systemctl --user enable --now orangebox-notify.service\n"
	if errs != want {
		t.Fatalf("stderr %q, want %q", errs, want)
	}
}

func TestInitStepFailureKeepsThePrintedKey(t *testing.T) {
	cases := map[string]struct {
		fail string
		want string
	}{
		"group": {
			fail: "addgroup",
			want: "orangebox: adding alice to group " + wantAccount + " failed: boom. The key printed above is still the valid key for this installation.\n",
		},
		"units": {
			fail: "systemctl enable",
			want: "orangebox: enabling and starting orangeboxd.socket orangeboxd-alerts.socket orangeboxd.service failed: boom. " +
				"The key printed above is still the valid key for this installation.\n",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Setenv("SUDO_USER", "alice")
			dir, cfg := initDir(t)
			sys := newFakeSystem()
			sys.fail[c.fail] = errors.New("boom")
			code, out, errs := runAdmin(sys, initArgs(dir, cfg)...)
			if code != 1 || errs != c.want {
				t.Fatalf("init: %d %q, want stderr %q", code, errs, c.want)
			}
			if !strings.HasPrefix(out, wantInitBlock(printedKey(t, dir, out))) {
				t.Fatalf("stdout %q", out)
			}
			// The steps do not depend on each other, so a failed one does not
			// skip the rest.
			if calls := sys.recorded(); !slices.Contains(calls, "systemctl-user alice enable --now orangebox-notify.service") {
				t.Fatalf("calls %v", calls)
			}
		})
	}
}

func TestInitWithUnknownSudoUser(t *testing.T) {
	t.Setenv("SUDO_USER", "bob")
	dir, cfg := initDir(t)
	sys := newFakeSystem()
	code, out, errs := runAdmin(sys, initArgs(dir, cfg)...)
	want := "orangebox: the account bob does not exist, so it was not added to group " + wantAccount + "; " +
		"add your own account with: " + wantGroupAdd("<name>") + ". The key printed above is still the valid key for this installation.\n"
	if code != 1 || errs != want {
		t.Fatalf("init: %d %q, want stderr %q", code, errs, want)
	}
	if !strings.HasPrefix(out, wantInitBlock(printedKey(t, dir, out))) {
		t.Fatalf("stdout %q", out)
	}
	var steps []string
	for _, c := range sys.recorded() {
		if !strings.HasPrefix(c, "chown ") {
			steps = append(steps, c)
		}
	}
	want2 := []string{
		"lookup orangebox",
		"lookup bob",
		"systemctl enable --now orangeboxd.socket orangeboxd-alerts.socket orangeboxd.service",
	}
	if !slices.Equal(steps, want2) {
		t.Fatalf("steps %q, want %q", steps, want2)
	}
}

func TestInitWithoutSudoUser(t *testing.T) {
	for _, user := range []string{"", "root"} {
		t.Run("SUDO_USER="+user, func(t *testing.T) {
			t.Setenv("SUDO_USER", user)
			dir, cfg := initDir(t)
			sys := newFakeSystem()
			code, out, errs := runAdmin(sys, initArgs(dir, cfg)...)
			if code != 0 || errs != "" {
				t.Fatalf("init: %d %q %q", code, out, errs)
			}
			want := wantInitBlock(printedKey(t, dir, out)) + "\n" +
				"No sudo user was found, so no account was added to group \"" + wantAccount + "\". Add yours with:\n" +
				"  " + wantGroupAdd("<user>") + "\n" +
				"and enable the desktop notifier as that user with:\n" +
				"  systemctl --user enable --now orangebox-notify.service\n"
			if out != want {
				t.Fatalf("stdout:\n%s\nwant:\n%s", out, want)
			}
			for _, c := range sys.recorded() {
				if strings.HasPrefix(c, "addgroup") || strings.HasPrefix(c, "systemctl-user") {
					t.Fatalf("call %q without a sudo user", c)
				}
			}
		})
	}
}

func TestInitWithoutSystemd(t *testing.T) {
	t.Setenv("SUDO_USER", "alice")
	dir, cfg := initDir(t)
	sys := newFakeSystem()
	code, out, errs := runAdmin(sys, initArgs(dir, cfg, "--no-systemd")...)
	if code != 0 || errs != "" {
		t.Fatalf("init: %d %q %q", code, out, errs)
	}
	want := wantInitBlock(printedKey(t, dir, out)) + "\n" +
		"No units were enabled (--no-systemd). Start them with:\n" +
		"  systemctl enable --now orangeboxd.socket orangeboxd-alerts.socket orangeboxd.service\n" +
		"  systemctl --user enable --now orangebox-notify.service   (as alice)\n" +
		"or, without systemd, run orangeboxd as user orangebox.\n"
	if out != want {
		t.Fatalf("stdout:\n%s\nwant:\n%s", out, want)
	}
	for _, c := range sys.recorded() {
		if strings.HasPrefix(c, "systemctl") {
			t.Fatalf("systemctl call %q with --no-systemd", c)
		}
	}
	if !slices.Contains(sys.recorded(), "addgroup alice orangebox") {
		t.Fatalf("calls %v", sys.recorded())
	}
}

func TestInitKeyFileFailurePrintsNoKey(t *testing.T) {
	cases := map[string]struct {
		prepare func(sys *fakeSystem, keyPath string)
		want    string
	}{
		"chown fails": {
			prepare: func(sys *fakeSystem, keyPath string) {
				sys.fail["chown "+keyPath] = errors.New("operation not permitted")
			},
			want: "operation not permitted",
		},
		// A file that does not end up as intended is caught by the check
		// after the chown.
		"mode changed": {
			prepare: func(sys *fakeSystem, keyPath string) {
				sys.onCall = func(call string) {
					if call == fmt.Sprintf("chown %s %d:%d", keyPath, os.Getuid(), os.Getgid()) {
						if err := os.Chmod(keyPath, 0o644); err != nil {
							t.Error(err)
						}
					}
				}
			},
			want: "has mode 0644, want 0600",
		},
		"owner not applied": {
			prepare: func(sys *fakeSystem, keyPath string) {
				sys.users[wantAccount] = [2]int{os.Getuid() + 1, os.Getgid()}
			},
			want: "cannot prepare the state directory: ",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Setenv("SUDO_USER", "alice")
			dir, cfg := initDir(t)
			if err := os.Mkdir(dir, 0o750); err != nil {
				t.Fatal(err)
			}
			sys := newFakeSystem()
			c.prepare(sys, filepath.Join(dir, store.KeyFileName))
			code, out, errs := runAdmin(sys, initArgs(dir, cfg)...)
			if code != 1 || out != "" || !strings.HasPrefix(errs, "orangebox: ") || !strings.Contains(errs, c.want) || recoveryCode.MatchString(errs) {
				t.Fatalf("init: %d %q %q", code, out, errs)
			}
			if present(filepath.Join(dir, store.KeyFileName)) {
				t.Fatal("a key file nobody was shown was left behind")
			}
			for _, c := range sys.recorded() {
				if strings.HasPrefix(c, "systemctl") || strings.HasPrefix(c, "addgroup") {
					t.Fatalf("call %q after the key file failed", c)
				}
			}
		})
	}
}

func TestInitWithoutDaemonUser(t *testing.T) {
	dir, cfg := initDir(t)
	sys := newFakeSystem()
	delete(sys.users, wantAccount)
	code, out, errs := runAdmin(sys, initArgs(dir, cfg)...)
	want := "orangebox: user \"orangebox\" does not exist; install the orangebox package (or run sudo make install) first\n"
	if code != 1 || out != "" || errs != want {
		t.Fatalf("init: %d %q %q", code, out, errs)
	}
	if present(dir) {
		t.Fatal("init created the state directory without the daemon's user")
	}
	sys = newFakeSystem()
	sys.fail["lookup orangebox"] = errors.New("open /etc/passwd: permission denied")
	code, out, errs = runAdmin(sys, initArgs(dir, cfg)...)
	want = "orangebox: cannot look up user \"orangebox\": open /etc/passwd: permission denied\n"
	if code != 1 || out != "" || errs != want {
		t.Fatalf("init: %d %q %q", code, out, errs)
	}
}

func TestInitFixesExistingStateDirectory(t *testing.T) {
	dir, cfg := initDir(t)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "unrelated"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runAdmin(newFakeSystem(), initArgs(dir, cfg)...)
	if code != 0 || errs != "" {
		t.Fatalf("init: %d %q %q", code, out, errs)
	}
	checkMode(t, dir, fs.ModeDir|0o750)
}

func TestInitRefusesStateDirThatIsNotADirectory(t *testing.T) {
	dir, cfg := initDir(t)
	if err := os.Symlink(t.TempDir(), dir); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runAdmin(newFakeSystem(), initArgs(dir, cfg)...)
	want := "orangebox: cannot prepare the state directory: " + dir + " is a symbolic link, not a directory\n"
	if code != 1 || out != "" || errs != want {
		t.Fatalf("init: %d %q %q, want %q", code, out, errs, want)
	}
}

func TestInitUsesStateDirFromConfig(t *testing.T) {
	dir, cfg := initDir(t)
	if err := os.WriteFile(cfg, []byte(fmt.Sprintf("state_dir = %q\n", dir)), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runAdmin(newFakeSystem(), "init", "--config", cfg, "--no-systemd")
	if code != 0 || errs != "" {
		t.Fatalf("init: %d %q %q", code, out, errs)
	}
	loadKey(t, dir)
}

func TestInitUsage(t *testing.T) {
	sys := newFakeSystem()
	if code, _, errs := runAdmin(sys, "init", "extra"); code != 2 || errs != "orangebox init: unexpected argument \"extra\"\n" {
		t.Fatalf("init extra: %d %q", code, errs)
	}
	if code, _, _ := runAdmin(sys, "init", "--bogus"); code != 2 {
		t.Fatalf("init --bogus: %d", code)
	}
}
