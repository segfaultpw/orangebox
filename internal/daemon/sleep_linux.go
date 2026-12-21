package daemon

// systemSleepSource is where this system says that the machine is about
// to sleep and that it woke: logind.
func systemSleepSource() sleepSource { return logindSource{} }
