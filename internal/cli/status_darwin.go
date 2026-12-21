package cli

import (
	"path/filepath"

	"github.com/segfaultpw/orangebox/internal/config"
	"github.com/segfaultpw/orangebox/internal/harness"
)

// managedPreferencesDir is where macOS keeps the preferences that
// device-management profiles deliver; tests replace it.
var managedPreferencesDir = "/Library/Managed Preferences"

// installedPaths are what make install puts in place and the agent's own
// user must not be able to change: the programs, the launchd jobs, the
// Claude Code hooks, the configuration, and the directory the sockets'
// directory has its name in.
func installedPaths(cfg config.Config) []string {
	bin := filepath.Dir(harness.DefaultBin)
	return []string{
		harness.DefaultBin, filepath.Join(bin, "orangeboxd"),
		daemonPlist, notifyPlist,
		cfg.ManagedSettingsPath,
		filepath.Dir(config.DefaultPath),
		filepath.Dir(cfg.RunDir),
	}
}

// platformChecks are the lines of status that only this system has.
func platformChecks(cfg config.Config) []check {
	return []check{installCheck(installedPaths(cfg), hostFiles{}), policyCheck(managedPreferencesDir)}
}
