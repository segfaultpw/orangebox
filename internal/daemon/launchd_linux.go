package daemon

// launchdSocket gives nothing: only macOS has launchd.
func launchdSocket(string) ([]int, error) { return nil, nil }
