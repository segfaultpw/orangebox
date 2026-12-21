package config

// The paths TestDefaultsMatchSpec expects on Linux.
const (
	wantDefaultPath     = "/etc/orangebox/config.toml"
	wantStateDir        = "/var/lib/orangebox"
	wantRunDir          = "/run/orangebox"
	wantRulesDir        = "/etc/orangebox/rules.d"
	wantManagedSettings = "/etc/claude-code/managed-settings.d/50-orangebox.json"
)
