package daemon

import "testing"

// TestSleepIsReadOffTheClock: nothing announces sleep to the daemon on
// macOS, so it has no sleep source and watches the clocks.
func TestSleepIsReadOffTheClock(t *testing.T) {
	if systemSleepSource() != nil {
		t.Fatalf("the sleep source is %T, want none", systemSleepSource())
	}
	if !systemClockSleep() {
		t.Fatal("the clock watcher is off")
	}
}
