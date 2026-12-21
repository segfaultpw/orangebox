package config

// DefaultPath is where the daemon reads its configuration.
const DefaultPath = "/etc/orangebox/config.toml"

// The paths of Default. The package's files, units and tmpfiles.d entry
// use the same ones.
const (
	defaultStateDir        = "/var/lib/orangebox"
	defaultRunDir          = "/run/orangebox"
	defaultRulesDir        = "/etc/orangebox/rules.d"
	defaultManagedSettings = "/etc/claude-code/managed-settings.d/50-orangebox.json"
)
