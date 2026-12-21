package cli

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

// recorder is a runner that keeps the command lines it was given and
// fails those that start with a key of fail.
type recorder struct {
	lines []string
	fail  map[string]error
}

func (r *recorder) run(name string, args ...string) error {
	line := strings.Join(append([]string{name}, args...), " ")
	r.lines = append(r.lines, line)
	for prefix, err := range r.fail {
		if strings.HasPrefix(line, prefix) {
			return err
		}
	}
	return nil
}

func TestLaunchdStartsTheDaemon(t *testing.T) {
	r := &recorder{}
	if err := launchdStartDaemon(r.run); err != nil {
		t.Fatal(err)
	}
	want := []string{
		"/bin/launchctl enable system/pw.segfault.orangeboxd",
		"/bin/launchctl bootstrap system /Library/LaunchDaemons/pw.segfault.orangeboxd.plist",
	}
	if !slices.Equal(r.lines, want) {
		t.Fatalf("commands %q, want %q", r.lines, want)
	}
}

// TestLaunchdStartsAJobThatIsAlreadyLoaded: bootstrap fails for a job
// launchd already holds, and the job is then started where it is.
func TestLaunchdStartsAJobThatIsAlreadyLoaded(t *testing.T) {
	boom := errors.New("Bootstrap failed: 5: Input/output error")
	r := &recorder{fail: map[string]error{"/bin/launchctl bootstrap": boom}}
	if err := launchdStartDaemon(r.run); err != nil {
		t.Fatal(err)
	}
	if got, want := r.lines[len(r.lines)-1], "/bin/launchctl kickstart system/pw.segfault.orangeboxd"; got != want {
		t.Fatalf("last command %q, want %q", got, want)
	}
	// When that fails too, the error is the one bootstrap gave: it says
	// why the job could not be loaded.
	r = &recorder{fail: map[string]error{"/bin/launchctl bootstrap": boom, "/bin/launchctl kickstart": errors.New("no such job")}}
	if err := launchdStartDaemon(r.run); !errors.Is(err, boom) {
		t.Fatalf("got %v, want the bootstrap error", err)
	}
	// A job that cannot be enabled is not bootstrapped.
	r = &recorder{fail: map[string]error{"/bin/launchctl enable": boom}}
	if err := launchdStartDaemon(r.run); !errors.Is(err, boom) || len(r.lines) != 1 {
		t.Fatalf("got %v after %q", err, r.lines)
	}
}

func TestLaunchdReloadAndLoaded(t *testing.T) {
	r := &recorder{}
	if err := launchdReloadDaemon(r.run); err != nil {
		t.Fatal(err)
	}
	if !launchdLoaded(r.run) {
		t.Fatal("a job that launchctl prints is loaded")
	}
	want := []string{
		"/bin/launchctl kill HUP system/pw.segfault.orangeboxd",
		"/bin/launchctl print system/pw.segfault.orangeboxd",
	}
	if !slices.Equal(r.lines, want) {
		t.Fatalf("commands %q, want %q", r.lines, want)
	}
	r = &recorder{fail: map[string]error{"/bin/launchctl print": errors.New("Could not find service")}}
	if launchdLoaded(r.run) {
		t.Fatal("a job launchctl cannot print counts as loaded")
	}
}

func TestLaunchdStartsTheNotifierForOneUser(t *testing.T) {
	r := &recorder{}
	if err := launchdStartNotifier(r.run, 501); err != nil {
		t.Fatal(err)
	}
	want := []string{"/bin/launchctl bootstrap gui/501 /Library/LaunchAgents/pw.segfault.orangebox.notify.plist"}
	if !slices.Equal(r.lines, want) {
		t.Fatalf("commands %q, want %q", r.lines, want)
	}
	// Already loaded at that user's login: started where it is.
	r = &recorder{fail: map[string]error{"/bin/launchctl bootstrap": errors.New("Bootstrap failed: 5")}}
	if err := launchdStartNotifier(r.run, 501); err != nil {
		t.Fatal(err)
	}
	if got, want := r.lines[len(r.lines)-1], "/bin/launchctl kickstart gui/501/pw.segfault.orangebox.notify"; got != want {
		t.Fatalf("last command %q, want %q", got, want)
	}
}

func TestDirectoryServiceAddsAUserToTheGroup(t *testing.T) {
	r := &recorder{}
	if err := dsAddToGroup(r.run, "alice", "_orangebox"); err != nil {
		t.Fatal(err)
	}
	want := []string{"/usr/sbin/dseditgroup -o edit -a alice -t user _orangebox"}
	if !slices.Equal(r.lines, want) {
		t.Fatalf("commands %q, want %q", r.lines, want)
	}
}
