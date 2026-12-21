package e2e

import "testing"

// wantGroupHint is what a reader outside the daemon's group is told on Linux.
const wantGroupHint = `add your user to group "orangebox" (sudo usermod -aG orangebox $USER) and log in again`

// wantStartHint is how rekey says to start a daemon that is not running.
const wantStartHint = "Start it with \"sudo systemctl start orangeboxd.service\" and run rekey again"

// needsLockHolder is for tests that find the running daemon by the lock it
// holds, which Linux can.
func needsLockHolder(*testing.T) {}

// With no session bus the notifier cannot show the alert and says so,
// which is how the test sees that the alert reached it.
var (
	notifierArgs  []string
	notifierFails = true
)

// firstRun is for a system that makes the first run of a new program slow.
func firstRun(string, ...string) {}
