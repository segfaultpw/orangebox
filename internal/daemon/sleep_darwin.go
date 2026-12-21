package daemon

// systemSleepSource is where this system says that the machine is about
// to sleep and that it woke. macOS says so through IOKit, which is not
// reachable without C, so nothing is watched; see systemClockSleep.
func systemSleepSource() sleepSource { return nil }

// systemClockSleep reports whether sleep is read off the clocks after the
// fact, because nothing announces it to the daemon.
func systemClockSleep() bool { return true }
