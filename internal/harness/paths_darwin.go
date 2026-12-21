package harness

// DefaultBin is where the installation puts the hook client. Every
// directory above it is root's: /usr/local/bin belongs to the user on a
// Mac with Homebrew, and a hook client there could be replaced by the
// agent it records.
const DefaultBin = "/opt/orangebox/bin/orangebox"

// The system-wide files of the harnesses: what each reads for every user
// and no user's own configuration overrides. Claude Code and OpenCode
// document theirs, Gemini CLI's is in its source, and Codex reads /etc on
// every Unix.
const (
	claudeFile = "/Library/Application Support/ClaudeCode/managed-settings.d/50-orangebox.json"
	codexFile  = "/etc/codex/hooks.json"
	// codexRequirements is the file whose settings no user of Codex can
	// override. Hooks are a feature a config.toml can turn off, a user's
	// own included, unless this file requires it on.
	codexRequirements  = "/etc/codex/requirements.toml"
	geminiFile         = "/Library/Application Support/GeminiCli/settings.json"
	opencodePluginFile = "/Library/Application Support/opencode/plugins/orangebox.js"
	opencodeConfig     = "/Library/Application Support/opencode/opencode.json"
	opencodeConfigC    = "/Library/Application Support/opencode/opencode.jsonc"
)
