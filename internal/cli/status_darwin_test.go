package cli

import (
	"slices"
	"testing"

	"github.com/segfaultpw/orangebox/internal/config"
)

// TestInstalledPaths: status checks every file the agent's user must not
// be able to replace.
func TestInstalledPaths(t *testing.T) {
	got := installedPaths(config.Default())
	want := []string{
		"/opt/orangebox/bin/orangebox", "/opt/orangebox/bin/orangeboxd",
		"/Library/LaunchDaemons/pw.segfault.orangeboxd.plist", "/Library/LaunchAgents/pw.segfault.orangebox.notify.plist",
		"/Library/Application Support/ClaudeCode/managed-settings.d/50-orangebox.json",
		"/etc/orangebox", "/opt/orangebox",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("installed paths %q\nwant            %q", got, want)
	}
}

// TestPlatformChecksAreInstallAndPolicy: on a Mac where orangebox is not
// installed the install line fails and names a path; the policy line
// follows the managed-preferences directory.
func TestPlatformChecksAreInstallAndPolicy(t *testing.T) {
	old := managedPreferencesDir
	managedPreferencesDir = t.TempDir()
	t.Cleanup(func() { managedPreferencesDir = old })
	got := platformChecks(config.Default())
	if len(got) != 2 || got[0].name != "install" || got[1].name != "policy" || !got[1].ok {
		t.Fatalf("checks %+v", got)
	}
}
