package harness

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// OpenCode runs no hook commands. It loads plugins, and every file in the
// plugins directory of its system configuration is one, for every user.
// The recorder's plugin is that file.
//
// A user's or a project's opencode.json can turn any plugin off by its id.
// The system configuration is applied last, so the plugin named there is
// on whatever the others say; Install names it there.

//go:embed opencode_plugin.js
var opencodePlugin string

const (
	opencodePluginFile = "/etc/opencode/plugins/orangebox.js"
	opencodeConfig     = "/etc/opencode/opencode.json"
	opencodeConfigC    = "/etc/opencode/opencode.jsonc"
	// opencodeID is the id the plugin defines, by which a configuration
	// turns it on and off.
	opencodeID = "orangebox"
	// pluginBin is the line of the plugin that names the hook client.
	pluginBin = `const BIN = "` + DefaultBin + `"`
)

// renderPlugin is the plugin with bin as the hook client it runs.
func renderPlugin(bin string) string {
	quoted, _ := json.Marshal(bin)
	return strings.Replace(opencodePlugin, pluginBin, "const BIN = "+string(quoted), 1)
}

// pluginOf reads a plugin file: whether it is the recorder's at all, and
// whether it is the one this version writes, for some hook client.
func pluginOf(text string) (recorder, current bool) {
	head, tail, ok := strings.Cut(opencodePlugin, pluginBin)
	if !ok {
		return false, false
	}
	recorder = strings.Contains(text, `"--harness", "opencode"`)
	rest, found := strings.CutPrefix(text, head)
	if !found {
		return recorder, false
	}
	line, after, _ := strings.Cut(rest, "\n")
	_, afterTail, _ := strings.Cut(tail, "\n")
	var bin string
	quoted, isBin := strings.CutPrefix(line, "const BIN = ")
	if !isBin || json.Unmarshal([]byte(quoted), &bin) != nil || !IsRecorder(bin) {
		return recorder, false
	}
	return recorder, after == afterTail
}

// pluginMatches reports whether the configuration entry pattern names the
// plugin id: the id itself, "*" for every plugin, or a prefix ending in
// ".*".
func pluginMatches(pattern, id string) bool {
	if prefix, ok := strings.CutSuffix(pattern, ".*"); ok {
		return strings.HasPrefix(id, prefix+".")
	}
	return pattern == "*" || pattern == id
}

// pluginOn reads the plugins list of a configuration document as OpenCode
// does, entry by entry: whether an entry turns the recorder's plugin on,
// and no later one turns it off.
func pluginOn(doc map[string]json.RawMessage) (bool, error) {
	entries, err := pluginEntries(doc)
	if err != nil {
		return false, err
	}
	on := false
	for _, raw := range entries {
		var s string
		if json.Unmarshal(raw, &s) != nil {
			continue
		}
		if off, isOff := strings.CutPrefix(s, "-"); isOff {
			if pluginMatches(off, opencodeID) {
				on = false
			}
		} else if pluginMatches(s, opencodeID) {
			on = true
		}
	}
	return on, nil
}

func pluginEntries(doc map[string]json.RawMessage) ([]json.RawMessage, error) {
	var entries []json.RawMessage
	if raw, ok := doc["plugins"]; ok {
		if err := json.Unmarshal(raw, &entries); err != nil {
			return nil, errors.New(`"plugins" is not a list`)
		}
	}
	return entries, nil
}

// namesRecorder reports a plugins entry that is the recorder's id, turned
// on or off.
func namesRecorder(raw json.RawMessage) bool {
	var s string
	return json.Unmarshal(raw, &s) == nil && strings.TrimPrefix(s, "-") == opencodeID
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func opencodeState(h Harness, root string) (State, error) {
	path := h.Path(root)
	data, err := os.ReadFile(path) //nolint:gosec // the recorder's plugin for OpenCode
	if errors.Is(err, fs.ErrNotExist) {
		return State{}, nil
	}
	if err != nil {
		return State{}, err
	}
	st := State{Exists: true}
	recorder, current := pluginOf(string(data))
	if !recorder {
		st.Missing = h.Events
		return st, nil
	}
	st.Registered = len(h.Events)
	if !current {
		st.Problems = append(st.Problems, fmt.Sprintf(
			"%s is not the plugin this version of orangebox installs: run sudo orangebox harness install %s", path, h.Name))
	}
	config := filepath.Join(root, opencodeConfig)
	doc, _, err := load(config)
	if err != nil {
		return st, err
	}
	on, err := pluginOn(doc)
	switch {
	case err != nil:
		return st, fmt.Errorf("%s: %w", config, err)
	case !on && fileExists(filepath.Join(root, opencodeConfigC)):
		st.Problems = append(st.Problems, fmt.Sprintf(
			`%s is a file orangebox does not read; unless "plugins" in it ends with %q, a user's or a project's opencode.json can turn the recorder off`,
			filepath.Join(root, opencodeConfigC), opencodeID))
	case !on:
		st.Problems = append(st.Problems, fmt.Sprintf(
			"%s does not turn the %s plugin on, so a user's or a project's opencode.json can turn the recorder off", config, opencodeID))
	}
	return st, nil
}

func opencodeInstall(h Harness, root, bin string) ([]string, error) {
	path := h.Path(root)
	want := renderPlugin(bin)
	var notes []string
	if data, err := os.ReadFile(path); err == nil && string(data) == want { //nolint:gosec // as in opencodeState
		notes = append(notes, fmt.Sprintf("%s already runs orangebox on all %d hook events", path, len(h.Events)))
	} else {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // every user's OpenCode reads it
			return nil, err
		}
		if err := writeFile(path, []byte(want)); err != nil {
			return nil, err
		}
		notes = append(notes, fmt.Sprintf("%s now runs orangebox on all %d hook events", path, len(h.Events)))
	}

	config := filepath.Join(root, opencodeConfig)
	if !fileExists(config) && fileExists(filepath.Join(root, opencodeConfigC)) {
		// A second configuration file beside one with comments could change
		// what the administrator's file means.
		return notes, fmt.Errorf(`%s has comments orangebox would lose by rewriting it: add %q as the last entry of "plugins" in it, `+
			"or a user's or a project's opencode.json can turn the recorder off", filepath.Join(root, opencodeConfigC), opencodeID)
	}
	doc, _, err := load(config)
	if err != nil {
		return notes, err
	}
	on, err := pluginOn(doc)
	if err != nil {
		return notes, fmt.Errorf("%s: %w", config, err)
	}
	if on {
		return notes, nil
	}
	// A later entry wins, so the id goes last, and an entry that turns it
	// off is of no use to anyone once it does.
	entries, _ := pluginEntries(doc)
	kept := entries[:0:0]
	for _, raw := range entries {
		if !namesRecorder(raw) {
			kept = append(kept, raw)
		}
	}
	id, _ := json.Marshal(opencodeID)
	if doc["plugins"], err = json.Marshal(append(kept, id)); err != nil {
		return notes, err
	}
	if still, _ := pluginOn(doc); !still {
		return notes, fmt.Errorf("%s: cannot turn the %s plugin on", config, opencodeID)
	}
	if err := store(config, doc); err != nil {
		return notes, err
	}
	return append(notes, fmt.Sprintf("%s now turns the %s plugin on, so no user or project configuration turns it off", config, opencodeID)), nil
}

func opencodeRemove(h Harness, root string) (bool, error) {
	path := h.Path(root)
	removed := false
	if data, err := os.ReadFile(path); err == nil { //nolint:gosec // as in opencodeState
		if recorder, _ := pluginOf(string(data)); !recorder {
			return false, fmt.Errorf("%s is not the plugin orangebox installs, so it is left alone", path)
		}
		if err := os.Remove(path); err != nil {
			return false, err
		}
		removed = true
	} else if !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}

	config := filepath.Join(root, opencodeConfig)
	doc, there, err := load(config)
	if err != nil || !there {
		return removed, err
	}
	entries, err := pluginEntries(doc)
	if err != nil {
		return removed, fmt.Errorf("%s: %w", config, err)
	}
	kept := entries[:0:0]
	for _, raw := range entries {
		if !namesRecorder(raw) {
			kept = append(kept, raw)
		}
	}
	if len(kept) == len(entries) {
		return removed, nil
	}
	if len(kept) == 0 {
		delete(doc, "plugins")
	} else if doc["plugins"], err = json.Marshal(kept); err != nil {
		return removed, err
	}
	if len(doc) == 0 {
		return true, os.Remove(config)
	}
	return true, store(config, doc)
}
