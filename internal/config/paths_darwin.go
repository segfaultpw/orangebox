package config

// DefaultPath is where the daemon reads its configuration.
//
// The macOS paths in this file were chosen so that the tree builds. No
// package installs to them yet, and the macOS port settles them, the
// place of Claude Code's managed settings among them.
const DefaultPath = "/usr/local/etc/orangebox/config.toml"

// The paths of Default.
const (
	defaultStateDir        = "/usr/local/var/lib/orangebox"
	defaultRunDir          = "/var/run/orangebox"
	defaultRulesDir        = "/usr/local/etc/orangebox/rules.d"
	defaultManagedSettings = "/Library/Application Support/ClaudeCode/managed-settings.d/50-orangebox.json"
)
