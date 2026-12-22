package daemon

import (
	"errors"
	"syscall"
	"testing"
)

// TestLaunchdSocketOutsideAJob calls the function of the system: a process
// that is no launchd job with such a socket is told so. The smoke script
// has it give the sockets of the real job.
func TestLaunchdSocketOutsideAJob(t *testing.T) {
	fds, err := launchdSocket(ingestName)
	if len(fds) != 0 || !errors.Is(err, syscall.ESRCH) && !errors.Is(err, syscall.ENOENT) {
		t.Fatalf("launchdSocket = %v, %v; want ESRCH or ENOENT", fds, err)
	}
	if _, err := launchdSocket("a\x00b"); err == nil {
		t.Fatal("a name with a NUL was accepted")
	}
}
