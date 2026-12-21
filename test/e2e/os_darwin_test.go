package e2e

import (
	"context"
	"os/exec"
	"testing"
)

// wantGroupHint is what a reader outside the daemon's group is told on macOS.
const wantGroupHint = `add your user to group "_orangebox" (sudo dseditgroup -o edit -a $USER -t user _orangebox) and log in again`

// wantStartHint is how rekey says to start a daemon that is not running.
const wantStartHint = "Start it with \"sudo launchctl bootstrap system /Library/LaunchDaemons/pw.segfault.orangeboxd.plist\" and run rekey again"

// needsLockHolder skips a test that finds the running daemon by the lock
// it holds, which macOS cannot: rekey reaches the daemon through launchd
// there, and these tests run it without a service manager.
func needsLockHolder(t *testing.T) {
	t.Helper()
	t.Skip("rekey without launchd is not supported on macOS: the process that holds the state lock cannot be found there")
}

// On macOS the notifier would show the test's alert on the desktop of
// whoever runs the tests, through osascript, and succeed without a word.
// It is started so that the alert, which is high, is below what it shows:
// the test then covers that it connects, stays, and leaves on SIGTERM, and
// the stream's own subscriber covers that the alert is delivered.
var (
	notifierArgs  = []string{"--min-severity", "critical"}
	notifierFails = false
)

// firstRun runs a program that was just built once, whatever it answers.
// macOS examines a program it has not seen before when it first runs,
// which took 0.7 s on the Mac this was measured on against 35 ms for
// every later run. The tests bound the time of single hooks, and the
// first of them would pay for that.
func firstRun(bin string, args ...string) {
	_ = exec.CommandContext(context.Background(), bin, args...).Run() //nolint:gosec // the binary TestMain built
}
