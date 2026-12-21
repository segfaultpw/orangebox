package config

// The paths TestDefaultsMatchSpec expects on macOS.
const (
	wantDefaultPath     = "/etc/orangebox/config.toml"
	wantStateDir        = "/var/db/orangebox"
	wantRunDir          = "/opt/orangebox/run"
	wantRulesDir        = "/etc/orangebox/rules.d"
	wantManagedSettings = "/Library/Application Support/ClaudeCode/managed-settings.d/50-orangebox.json"
)
