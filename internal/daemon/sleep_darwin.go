package daemon

// systemSleepSource is where this system says that the machine is about
// to sleep and that it woke. macOS has no logind, and what takes its place
// there is not written yet, so nothing is watched: a sleep shows in the
// log as a gap between heartbeats, without suspend and resume entries.
func systemSleepSource() sleepSource { return nil }
