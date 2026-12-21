package config

// DefaultPath is where the daemon reads its configuration.
const DefaultPath = "/etc/orangebox/config.toml"

// The paths of Default. The installation's files and launchd jobs use the
// same ones. /var/run is emptied at every boot and the daemon is not root,
// so the sockets are in a directory that stays.
const (
	defaultStateDir        = "/var/db/orangebox"
	defaultRunDir          = "/opt/orangebox/run"
	defaultRulesDir        = "/etc/orangebox/rules.d"
	defaultManagedSettings = "/Library/Application Support/ClaudeCode/managed-settings.d/50-orangebox.json"
)
