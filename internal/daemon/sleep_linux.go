package daemon

// systemSleepSource is where this system says that the machine is about
// to sleep and that it woke: logind.
func systemSleepSource() sleepSource { return logindSource{} }

// systemClockSleep reports whether sleep is read off the clocks after the
// fact, because nothing announces it to the daemon. logind announces it.
func systemClockSleep() bool { return false }
