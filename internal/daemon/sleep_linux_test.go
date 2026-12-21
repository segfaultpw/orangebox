package daemon

import "testing"

func TestSystemSleepSourceIsLogind(t *testing.T) {
	if _, ok := systemSleepSource().(logindSource); !ok {
		t.Fatalf("the sleep source is %T, want logind", systemSleepSource())
	}
}

func TestSleepIsNotReadOffTheClockWhereLogindAnnouncesIt(t *testing.T) {
	if systemClockSleep() {
		t.Fatal("the clock watcher is on although logind announces sleep")
	}
}
