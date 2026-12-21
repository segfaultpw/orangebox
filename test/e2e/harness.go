// Package e2e drives the real orangebox and orangeboxd binaries. TestMain
// builds them; Start runs a daemon on temporary directories, without root,
// network or systemd.
package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
	"github.com/segfaultpw/orangebox/internal/verify"
)

// Paths of the binaries built by TestMain.
var (
	OrangeboxBin  string
	OrangeboxdBin string
)

const (
	readyTimeout = 10 * time.Second
	stopTimeout  = 10 * time.Second
)

// FixtureDir holds the recorded Claude Code hook payloads.
var FixtureDir = filepath.Join("..", "..", "testdata", "claudecode")

var trackOnce sync.Once

// trackSources reads every source file of the module from inside a test.
// go test caches a package's result by the files its tests open, and the
// binaries are built by a subprocess it cannot see, so without this a
// change to the daemon would leave a stale cached pass.
func trackSources(t *testing.T) {
	t.Helper()
	trackOnce.Do(func() {
		root := filepath.Join("..", "..")
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if path != root && strings.HasPrefix(d.Name(), ".") {
					return filepath.SkipDir
				}
				return nil
			}
			if strings.HasSuffix(path, ".go") || d.Name() == "go.mod" || d.Name() == "go.sum" {
				_, err = os.ReadFile(path) //nolint:gosec // walking the module's own tree
			}
			return err
		})
		if err != nil {
			t.Fatalf("read module sources: %v", err)
		}
	})
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// Instance is one orangeboxd under test.
type Instance struct {
	t          *testing.T
	StateDir   string
	RunDir     string
	RulesDir   string
	ConfigPath string
	Root       seal.Key

	socket string
	cmd    *exec.Cmd
	stderr *syncBuffer
	exited chan struct{}
	err    error
}

// Prepare writes a config and a fresh key under a new temporary directory
// without starting the daemon. extra is TOML appended to the config.
func Prepare(t *testing.T, extra string) *Instance {
	t.Helper()
	trackSources(t)
	// Unix socket paths are limited to 108 bytes, which a test's TempDir can
	// exceed.
	base, err := os.MkdirTemp("", "obx-e2e")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	i := &Instance{
		t: t,
		// Only the sockets need the short path; the log goes where the
		// test's own files go.
		StateDir:   filepath.Join(t.TempDir(), "state"),
		RunDir:     filepath.Join(base, "run"),
		RulesDir:   filepath.Join(base, "rules.d"),
		ConfigPath: filepath.Join(base, "config.toml"),
	}
	i.socket = filepath.Join(i.RunDir, "ingest.sock")
	if err := os.Mkdir(i.StateDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if i.Root, err = seal.NewRoot(); err != nil {
		t.Fatal(err)
	}
	if err := store.Seed(i.StateDir, i.Root); err != nil {
		t.Fatal(err)
	}
	text := fmt.Sprintf("state_dir = %q\nrun_dir = %q\nrules_dir = %q\n", i.StateDir, i.RunDir, i.RulesDir) + extra
	if !strings.Contains(extra, "[storage]") {
		// The free space of the machine that runs the tests must not put
		// the daemon into degraded mode.
		text += "\n[storage]\nfloor_bytes = 0\nfloor_percent = 0\n"
	}
	if err := os.WriteFile(i.ConfigPath, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(i.kill)
	return i
}

// Start prepares an instance with the default settings and starts it.
func Start(t *testing.T) *Instance {
	t.Helper()
	i := Prepare(t, "")
	i.Restart()
	return i
}

// Socket is the ingest socket hooks of this instance send to.
func (i *Instance) Socket() string { return i.socket }

// SetSocket points Hook at another ingest socket, such as one passed to the
// daemon by socket activation.
func (i *Instance) SetSocket(path string) { i.socket = path }

// Restart starts the daemon again on the same directories and waits until
// it has written its start entries.
func (i *Instance) Restart() {
	i.t.Helper()
	cmd := exec.CommandContext(context.Background(), OrangeboxdBin, "--config", i.ConfigPath) //nolint:gosec // the binary TestMain built
	i.Launch(cmd)
}

// Launch starts cmd, which must run orangeboxd for this instance, and waits
// until the daemon has written its start entries.
func (i *Instance) Launch(cmd *exec.Cmd) {
	i.t.Helper()
	if i.cmd != nil {
		i.t.Fatal("daemon is already running")
	}
	before := len(i.rulesLoads())
	i.stderr = &syncBuffer{}
	cmd.Stdout, cmd.Stderr = i.stderr, i.stderr
	// The daemon watches logind on a system bus that is not there, so no
	// test depends on or listens to the machine's own bus.
	cmd.Env = append(cmd.Environ(), "DBUS_SYSTEM_BUS_ADDRESS=unix:path="+filepath.Join(i.RunDir, "no-system-bus"))
	if err := cmd.Start(); err != nil {
		i.t.Fatal(err)
	}
	i.cmd, i.exited, i.err = cmd, make(chan struct{}), nil
	go func() {
		i.err = cmd.Wait()
		close(i.exited)
	}()
	deadline := time.Now().Add(readyTimeout)
	for {
		// The load of the rules is the last thing a start records, with its
		// findings after it.
		if len(i.rulesLoads()) > before {
			return
		}
		select {
		case <-i.exited:
			i.cmd = nil
			i.t.Fatalf("orangeboxd exited during start: %v\n%s", i.err, i.stderr.String())
		default:
		}
		if time.Now().After(deadline) {
			i.t.Fatalf("orangeboxd not ready after %v\n%s", readyTimeout, i.stderr.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// rulesLoads are the config_load entries of the rules directory.
func (i *Instance) rulesLoads() []store.Record {
	i.t.Helper()
	var out []store.Record
	for _, r := range i.Log() {
		if r.Body.Kind != entry.KindConfigLoad {
			continue
		}
		var data struct {
			File string `json:"file"`
		}
		if err := json.Unmarshal(r.Body.Data, &data); err != nil {
			i.t.Fatalf("config_load %d: %v", r.Body.Seq, err)
		}
		if data.File == "rules.d" {
			out = append(out, r)
		}
	}
	return out
}

// WriteRule writes a file of the rules directory.
func (i *Instance) WriteRule(name, text string) {
	i.t.Helper()
	if err := os.MkdirAll(i.RulesDir, 0o700); err != nil {
		i.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(i.RulesDir, name), []byte(text), 0o600); err != nil {
		i.t.Fatal(err)
	}
}

// Reload sends SIGHUP and returns the config_load entry of the rules that
// the daemon then writes.
func (i *Instance) Reload() store.Record {
	i.t.Helper()
	if i.cmd == nil {
		i.t.Fatal("daemon is not running")
	}
	before := len(i.rulesLoads())
	if err := i.cmd.Process.Signal(syscall.SIGHUP); err != nil {
		i.t.Fatal(err)
	}
	var loads []store.Record
	i.WaitFor("the rules to load again", func() bool {
		loads = i.rulesLoads()
		return len(loads) > before
	})
	return loads[len(loads)-1]
}

// WaitFor polls cond until it holds, and fails the test after
// readyTimeout or when the daemon exits.
func (i *Instance) WaitFor(what string, cond func() bool) {
	i.t.Helper()
	deadline := time.Now().Add(readyTimeout)
	for !cond() {
		select {
		case <-i.exited:
			i.t.Fatalf("orangeboxd exited while waiting for %s: %v\n%s", what, i.err, i.stderr.String())
		default:
		}
		if time.Now().After(deadline) {
			i.t.Fatalf("timed out waiting for %s\n%s", what, i.stderr.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Stop sends SIGTERM and requires a clean exit.
func (i *Instance) Stop() {
	i.t.Helper()
	if i.cmd == nil {
		i.t.Fatal("daemon is not running")
	}
	if err := i.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		i.t.Fatal(err)
	}
	select {
	case <-i.exited:
	case <-time.After(stopTimeout):
		i.t.Fatalf("orangeboxd did not stop within %v\n%s", stopTimeout, i.stderr.String())
	}
	i.cmd = nil
	if i.err != nil {
		i.t.Fatalf("orangeboxd exited with %v\n%s", i.err, i.stderr.String())
	}
}

// Stderr is what the daemon has written to stdout and stderr so far.
func (i *Instance) Stderr() string { return i.stderr.String() }

// noBusPrefix begins the line the daemon writes, at a time of its own,
// each time it fails to reach logind on the system bus that Launch points
// it at, where nothing listens.
const noBusPrefix = "orangeboxd: cannot watch logind for suspend and resume, trying again: "

// StderrLines are the whole lines the daemon has written to stdout and
// stderr so far, without those of the missing system bus.
func (i *Instance) StderrLines() []string {
	var out []string
	text := i.stderr.String()
	// A line still being written has no newline yet.
	text = text[:strings.LastIndexByte(text, '\n')+1]
	for line := range strings.Lines(text) {
		line = strings.TrimSuffix(line, "\n")
		if !strings.HasPrefix(line, noBusPrefix) {
			out = append(out, line)
		}
	}
	return out
}

// WaitStderr waits until the daemon has written a line that begins with
// prefix and returns every such line. What the daemon writes reaches the
// test through a pipe, so a line it wrote before an entry the test has
// read may still be on its way.
func (i *Instance) WaitStderr(prefix string) []string {
	i.t.Helper()
	var found []string
	i.WaitFor(fmt.Sprintf("a line beginning %q from the daemon", prefix), func() bool {
		found = found[:0]
		for _, line := range i.StderrLines() {
			if strings.HasPrefix(line, prefix) {
				found = append(found, line)
			}
		}
		return len(found) > 0
	})
	return found
}

func (i *Instance) kill() {
	if i.cmd == nil {
		return
	}
	_ = i.cmd.Process.Kill()
	<-i.exited
	i.cmd = nil
}

// Log reads every entry. Any unreadable line fails the test.
func (i *Instance) Log() []store.Record {
	i.t.Helper()
	var out []store.Record
	for rec, err := range store.Read(i.StateDir) {
		if err != nil {
			i.t.Fatal(err)
		}
		out = append(out, rec)
	}
	return out
}

// Verify checks the log with the instance's root key.
func (i *Instance) Verify() verify.Report {
	i.t.Helper()
	r, err := verify.Run(verify.Options{Dir: i.StateDir, Roots: seal.Roots(i.Root)})
	if err != nil {
		i.t.Fatal(err)
	}
	return r
}

// HookResult is what one orangebox hook run did.
type HookResult struct {
	Code           int
	Stdout, Stderr string
	Took           time.Duration
}

// Hook runs orangebox hook for Claude Code with a fixture from
// testdata/claudecode, named without its extension.
func (i *Instance) Hook(fixture string) HookResult {
	i.t.Helper()
	raw, err := os.ReadFile(filepath.Join(FixtureDir, fixture+".json")) //nolint:gosec // fixture names come from the tests
	if err != nil {
		i.t.Fatal(err)
	}
	return RunHook(i.t, raw, "--harness", "claude-code", "--socket", i.socket)
}

// CLIResult is what one run of an orangebox command did.
type CLIResult struct {
	Code           int
	Stdout, Stderr string
}

// RunCLI runs orangebox with args and stdin, which is not a terminal.
func RunCLI(t *testing.T, stdin []byte, args ...string) CLIResult {
	t.Helper()
	trackSources(t)
	cmd := exec.CommandContext(context.Background(), OrangeboxBin, args...) //nolint:gosec // the binary TestMain built
	cmd.Stdin = bytes.NewReader(stdin)
	// status fails for a harness that is installed and not recorded, and
	// finds one by its program in PATH. The tests must pass whatever the
	// machine has installed, so the commands are given a PATH that holds
	// nothing.
	cmd.Env = append(os.Environ(), "PATH="+emptyPath(t))
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	res := CLIResult{Stdout: stdout.String(), Stderr: stderr.String()}
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		res.Code = ee.ExitCode()
	case err != nil:
		t.Fatalf("run orangebox %v: %v", args, err)
	}
	return res
}

var (
	emptyPathOnce sync.Once
	emptyPathDir  string
)

// emptyPath is a directory with nothing in it, for the PATH of a command.
func emptyPath(t *testing.T) string {
	t.Helper()
	emptyPathOnce.Do(func() {
		dir, err := os.MkdirTemp("", "orangebox-empty-path")
		if err != nil {
			t.Fatal(err)
		}
		emptyPathDir = dir
	})
	return emptyPathDir
}

// CLI runs an orangebox command on this instance's log and configuration.
func (i *Instance) CLI(args ...string) CLIResult {
	i.t.Helper()
	return RunCLI(i.t, nil, append(args, "--dir", i.StateDir, "--config", i.ConfigPath)...)
}

// RunHook runs orangebox hook with the given stdin and arguments.
func RunHook(t *testing.T, stdin []byte, args ...string) HookResult {
	t.Helper()
	trackSources(t)
	cmd := exec.CommandContext(context.Background(), OrangeboxBin, append([]string{"hook"}, args...)...) //nolint:gosec // the binary TestMain built
	cmd.Stdin = bytes.NewReader(stdin)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	start := time.Now()
	err := cmd.Run()
	res := HookResult{Took: time.Since(start), Stdout: stdout.String(), Stderr: stderr.String()}
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		res.Code = ee.ExitCode()
	case err != nil:
		t.Fatalf("run orangebox hook: %v", err)
	}
	return res
}
