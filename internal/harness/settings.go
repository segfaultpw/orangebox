package harness

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
)

// codexRequirements is the file whose settings no user of Codex can
// override. Hooks are a feature a config.toml can turn off, a user's own
// included, unless this file requires it on.
const codexRequirements = "/etc/codex/requirements.toml"

const requireHooks = "[features]\nhooks = true\n"

var featuresHeader = regexp.MustCompile(`(?m)^[ \t]*\[features\][ \t]*(#.*)?$`)

// codexHooksRequired reads whether the requirements file below root
// requires hooks: the value of features.hooks, and whether it is set.
func codexHooksRequired(root string) (on, set bool, text string, err error) {
	on, set, _, text, err = codexFeatures(root)
	return on, set, text, err
}

// codexFeatures is codexHooksRequired, and whether the file has a
// features table at all.
func codexFeatures(root string) (on, set, table bool, text string, err error) {
	path := filepath.Join(root, codexRequirements)
	data, err := os.ReadFile(path) //nolint:gosec // the requirements file of Codex
	if errors.Is(err, fs.ErrNotExist) {
		return false, false, false, "", nil
	}
	if err != nil {
		return false, false, false, "", err
	}
	var req struct {
		Features map[string]any `toml:"features"`
	}
	if _, err := toml.Decode(string(data), &req); err != nil {
		return false, false, false, "", fmt.Errorf("%s is not valid TOML: %w", path, err)
	}
	v, set := req.Features["hooks"]
	on, _ = v.(bool)
	return on, set, req.Features != nil, string(data), nil
}

// codexRequire makes the requirements file below root require hooks. It
// adds one key and changes none: a file that turns hooks off was written
// that way by someone, and is reported instead.
func codexRequire(root string) (string, error) {
	path := filepath.Join(root, codexRequirements)
	on, set, table, text, err := codexFeatures(root)
	cannot := fmt.Errorf("%s has a features table orangebox cannot add to; add \"hooks = true\" to it to record Codex", path)
	switch {
	case err != nil:
		return "", err
	case on:
		return "", nil
	case table && !featuresHeader.MatchString(text):
		// The table is written as dotted keys or inline. A second
		// definition of it is an error to a strict TOML reader, which
		// would cost Codex the whole file.
		return "", cannot
	case set:
		return "", fmt.Errorf("%s sets features.hooks to something other than true, which turns the hooks of Codex off; "+
			"orangebox does not change it, set it to true to record Codex", path)
	}
	var next string
	switch at := featuresHeader.FindStringIndex(text); {
	case at != nil:
		next = text[:at[1]] + "\nhooks = true" + text[at[1]:]
	case text == "":
		next = requireHooks
	default:
		next = strings.TrimRight(text, "\n") + "\n\n" + requireHooks
	}
	// The edit is made on the text, to keep the administrator's comments
	// and layout; reading it back is what says it did what was meant.
	var check struct {
		Features map[string]any `toml:"features"`
	}
	if _, err := toml.Decode(next, &check); err != nil || check.Features["hooks"] != true {
		return "", cannot
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // every user's Codex reads it
		return "", err
	}
	if err := writeFile(path, []byte(next)); err != nil {
		return "", err
	}
	return path + " now requires features.hooks = true, so no user configuration turns the hooks off", nil
}

func codexProblems(root string, _ map[string]json.RawMessage) []string {
	on, _, _, err := codexHooksRequired(root)
	switch {
	case err != nil:
		return []string{err.Error()}
	case !on:
		return []string{filepath.Join(root, codexRequirements) +
			" does not require features.hooks = true, so a user's config.toml can turn the hooks off"}
	}
	return nil
}

// geminiSettings turns the hooks system on in the system settings, which
// take precedence over a user's and a project's, and takes the recorder
// out of the list of disabled hooks.
func geminiSettings(doc map[string]json.RawMessage) error {
	cfg := map[string]json.RawMessage{}
	if raw, ok := doc["hooksConfig"]; ok {
		if err := json.Unmarshal(raw, &cfg); err != nil || cfg == nil {
			return errors.New(`"hooksConfig" is not an object`)
		}
	}
	cfg["enabled"] = json.RawMessage("true")
	if raw, ok := cfg["disabled"]; ok {
		var names []string
		if err := json.Unmarshal(raw, &names); err != nil {
			return errors.New(`"hooksConfig.disabled" is not a list of names`)
		}
		names = slices.DeleteFunc(names, disablesRecorder)
		if len(names) == 0 {
			delete(cfg, "disabled")
		} else {
			cfg["disabled"], _ = json.Marshal(names)
		}
	}
	var err error
	doc["hooksConfig"], err = json.Marshal(cfg)
	return err
}

// disablesRecorder reports an entry of hooksConfig.disabled that names the
// recorder's hook: Gemini CLI matches the hook's name, or its command when
// it has none.
func disablesRecorder(name string) bool {
	return name == hookName || IsRecorder(name)
}

// userHome is replaced in tests.
var userHome = os.UserHomeDir

// geminiProblems reports the two settings that stop registered hooks. The
// list of disabled hooks is the union of every settings file, so the
// system file cannot take a name out that a user's file puts in; the
// file of the user running status is read for it.
func geminiProblems(root string, doc map[string]json.RawMessage) []string {
	var problems []string
	if on, names := geminiHooksConfig(doc); !on {
		problems = append(problems, filepath.Join(root, "/etc/gemini-cli/settings.json")+" turns hooks off (hooksConfig.enabled)")
	} else if slices.ContainsFunc(names, disablesRecorder) {
		problems = append(problems, filepath.Join(root, "/etc/gemini-cli/settings.json")+" disables the orangebox hook (hooksConfig.disabled)")
	}
	home, err := userHome()
	if err != nil || root != "" {
		return problems
	}
	path := filepath.Join(home, ".gemini", "settings.json")
	data, err := os.ReadFile(path) //nolint:gosec // the user's own Gemini CLI settings
	if err != nil {
		return problems
	}
	var user map[string]json.RawMessage
	if json.Unmarshal(data, &user) != nil {
		return problems
	}
	if _, names := geminiHooksConfig(user); slices.ContainsFunc(names, disablesRecorder) {
		problems = append(problems, path+" disables the orangebox hook (hooksConfig.disabled)")
	}
	return problems
}

// geminiHooksConfig reads hooksConfig of a settings document: whether the
// hooks system is on, which it is unless set to false, and the disabled
// names.
func geminiHooksConfig(doc map[string]json.RawMessage) (on bool, disabled []string) {
	var cfg struct {
		Enabled  *bool    `json:"enabled"`
		Disabled []string `json:"disabled"`
	}
	_ = json.Unmarshal(doc["hooksConfig"], &cfg)
	return cfg.Enabled == nil || *cfg.Enabled, cfg.Disabled
}

// writeFile writes data to path through a temporary file in the same
// directory.
func writeFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".orangebox-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Chmod(0o644) //nolint:gosec // every user's harness reads it
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
