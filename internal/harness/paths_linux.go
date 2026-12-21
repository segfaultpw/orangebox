package harness

// DefaultBin is where the package installs the hook client.
const DefaultBin = "/usr/bin/orangebox"

// The system-wide files of the harnesses: what each reads for every user
// and no user's own configuration overrides.
const (
	claudeFile = "/etc/claude-code/managed-settings.d/50-orangebox.json"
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
