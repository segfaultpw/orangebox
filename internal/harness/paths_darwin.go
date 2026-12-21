package harness

// The macOS paths in this file were chosen so that the tree builds. Where
// each harness reads its system-wide files on macOS was not checked: the
// ones below that start with /etc are the Linux paths, and the macOS port
// replaces those that differ.

// DefaultBin is where the package installs the hook client.
const DefaultBin = "/usr/local/bin/orangebox"

// The system-wide files of the harnesses: what each reads for every user
// and no user's own configuration overrides.
const (
	claudeFile = "/Library/Application Support/ClaudeCode/managed-settings.d/50-orangebox.json"
	codexFile  = "/etc/codex/hooks.json"
	// codexRequirements is the file whose settings no user of Codex can
	// override. Hooks are a feature a config.toml can turn off, a user's
	// own included, unless this file requires it on.
	codexRequirements  = "/etc/codex/requirements.toml"
	geminiFile         = "/etc/gemini-cli/settings.json"
	opencodePluginFile = "/etc/opencode/plugins/orangebox.js"
	opencodeConfig     = "/etc/opencode/opencode.json"
	opencodeConfigC    = "/etc/opencode/opencode.jsonc"
)
