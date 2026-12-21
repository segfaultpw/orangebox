package packaging

import (
	"slices"
	"strings"
	"testing"
)

// settingsOf returns the commented-out settings of a configuration file in
// their order, as key and value; a table header is a key without a value.
func settingsOf(t *testing.T, name string) [][2]string {
	t.Helper()
	var out [][2]string
	for line := range strings.Lines(string(readFile(t, name))) {
		m := settingLine.FindStringSubmatch(strings.TrimRight(line, "\n"))
		if m == nil {
			continue
		}
		k, v, _ := strings.Cut(m[1], " = ")
		out = append(out, [2]string{k, v})
	}
	return out
}

// TestMacConfigDiffersFromLinuxOnlyInPaths: the two default configurations
// document the same settings with the same defaults; only where things
// live differs.
func TestMacConfigDiffersFromLinuxOnlyInPaths(t *testing.T) {
	linux, mac := settingsOf(t, "config.toml"), settingsOf(t, "macos/config.toml")
	if len(linux) == 0 || len(linux) != len(mac) {
		t.Fatalf("%d settings on Linux, %d on macOS", len(linux), len(mac))
	}
	paths := map[string]string{
		"state_dir":             `"/var/db/orangebox"`,
		"run_dir":               `"/opt/orangebox/run"`,
		"managed_settings_path": `"/Library/Application Support/ClaudeCode/managed-settings.d/50-orangebox.json"`,
	}
	var seen []string
	for i := range linux {
		if linux[i][0] != mac[i][0] {
			t.Fatalf("setting %d is %s on Linux and %s on macOS", i, linux[i][0], mac[i][0])
		}
		want, isPath := paths[mac[i][0]]
		if !isPath {
			want = linux[i][1]
		} else {
			seen = append(seen, mac[i][0])
		}
		if mac[i][1] != want {
			t.Errorf("%s = %s on macOS, want %s", mac[i][0], mac[i][1], want)
		}
	}
	if slices.Sort(seen); len(seen) != len(paths) {
		t.Fatalf("the macOS configuration sets only %v of its own paths", seen)
	}
	text := string(readFile(t, "macos/config.toml"))
	for _, linuxOnly := range []string{"systemd", "systemctl", "/var/lib/orangebox", "/run/orangebox", "/etc/claude-code"} {
		if strings.Contains(text, linuxOnly) {
			t.Errorf("the macOS configuration mentions %s", linuxOnly)
		}
	}
}
