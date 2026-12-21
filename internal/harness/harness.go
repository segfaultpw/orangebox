// Package harness knows where each supported harness reads its
// system-wide hooks from, and registers the recorder there.
//
// Claude Code reads a directory of drop-ins, so the package ships its file.
// Codex and Gemini CLI read one file each, which may hold an
// administrator's own settings: orangebox adds its hooks to that file and
// takes only its own out again. OpenCode loads plugins and runs no hook
// commands: orangebox writes its plugin, see opencode.go.
package harness

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/segfaultpw/orangebox/internal/adapter/claudecode"
	"github.com/segfaultpw/orangebox/internal/adapter/codex"
	"github.com/segfaultpw/orangebox/internal/adapter/gemini"
	"github.com/segfaultpw/orangebox/internal/adapter/opencode"
)

// DefaultBin is where the package installs the hook client.
const DefaultBin = "/usr/bin/orangebox"

// hookName is the name the recorder's hook carries where a harness names
// its hooks.
const hookName = "orangebox"

// Harness is one supported harness.
type Harness struct {
	// Name is the name of its adapter, as orangebox hook --harness takes it.
	Name string
	// Title is its name in prose.
	Title string
	// Program is the command that starts it.
	Program string
	// File is the system-wide file its hooks are read from.
	File string
	// Events are the hook events the recorder is registered on.
	Events []string
	// Packaged says File is the recorder's own and comes with its package:
	// Install and Remove leave it alone.
	Packaged bool

	// timeout is the hook's time limit in the unit the harness reads:
	// seconds for Claude Code and Codex, milliseconds for Gemini CLI.
	timeout int
	// matcher, when set, is written into each group; named says a hook
	// carries a name.
	matcher string
	named   bool
	// settings changes the other members of the file the hooks depend on.
	settings func(doc map[string]json.RawMessage) error
	// problems reports what in the file, read as doc, keeps the hooks from
	// running although they are registered.
	problems func(root string, doc map[string]json.RawMessage) []string
	// require sets what the harness needs outside File, and returns a note
	// on what it did.
	require func(root string) (string, error)
	// own, when set, replaces all of the above: the harness is not
	// registered by hook commands in a settings file.
	own *ownWay
}

// ownWay is how a harness that takes no hook commands is read, installed
// and removed.
type ownWay struct {
	state   func(h Harness, root string) (State, error)
	install func(h Harness, root, bin string) ([]string, error)
	remove  func(h Harness, root string) (bool, error)
}

// All returns the supported harnesses.
func All() []Harness {
	return []Harness{
		{
			Name: claudecode.Name, Title: "Claude Code", Program: "claude",
			File:   "/etc/claude-code/managed-settings.d/50-orangebox.json",
			Events: claudecode.HookEvents(), Packaged: true, timeout: 2, matcher: "*",
		},
		{
			Name: codex.Name, Title: "Codex", Program: "codex",
			File:   "/etc/codex/hooks.json",
			Events: codex.HookEvents(), timeout: 2,
			problems: codexProblems, require: codexRequire,
		},
		{
			Name: gemini.Name, Title: "Gemini CLI", Program: "gemini",
			File:   "/etc/gemini-cli/settings.json",
			Events: gemini.HookEvents(), timeout: 2000, matcher: "*", named: true,
			settings: geminiSettings, problems: geminiProblems,
		},
		{
			Name: opencode.Name, Title: "OpenCode", Program: "opencode",
			File:   opencodePluginFile,
			Events: opencode.HookEvents(),
			own:    &ownWay{state: opencodeState, install: opencodeInstall, remove: opencodeRemove},
		},
	}
}

// Lookup returns the harness of that name.
func Lookup(name string) (Harness, bool) {
	for _, h := range All() {
		if h.Name == name {
			return h, true
		}
	}
	return Harness{}, false
}

// Names returns the names of the supported harnesses.
func Names() []string {
	var names []string
	for _, h := range All() {
		names = append(names, h.Name)
	}
	return names
}

// Path is File below root, the directory a package is staged in; root is
// empty for the running system.
func (h Harness) Path(root string) string { return filepath.Join(root, h.File) }

// Command is the hook command that runs the client bin for h.
func (h Harness) Command(bin string) string { return bin + " hook --harness " + h.Name }

// State is what the file of a harness says about the recorder's hooks.
type State struct {
	// Exists says the file is there.
	Exists bool
	// Registered counts the events that run the recorder, and Missing
	// names those that do not.
	Registered int
	Missing    []string
	// Problems are settings that keep registered hooks from running.
	Problems []string
}

// OK reports that every event runs the recorder and nothing stops it.
func (s State) OK() bool { return s.Exists && len(s.Missing) == 0 && len(s.Problems) == 0 }

// State reads the file of h below root.
func (h Harness) State(root string) (State, error) {
	if h.own != nil {
		return h.own.state(h, root)
	}
	doc, exists, err := load(h.Path(root))
	if err != nil || !exists {
		return State{}, err
	}
	hooks, err := hooksOf(doc)
	if err != nil {
		return State{}, fmt.Errorf("%s: %w", h.Path(root), err)
	}
	st := State{Exists: true}
	for _, name := range h.Events {
		if runsRecorder(hooks[name]) {
			st.Registered++
		} else {
			st.Missing = append(st.Missing, name)
		}
	}
	if h.problems != nil && st.Registered > 0 {
		st.Problems = h.problems(root, doc)
	}
	return st, nil
}

// Install registers the recorder on every event of h in its file below
// root, creating the file and its directory when they are not there. What
// else the file holds is kept, and an event that already runs the recorder
// is left as it is. It returns what it did, one line each.
func (h Harness) Install(root, bin string) ([]string, error) {
	if h.Packaged {
		return nil, fmt.Errorf("the hooks of %s come with the orangebox package, in %s", h.Title, h.File)
	}
	if h.own != nil {
		return h.own.install(h, root, bin)
	}
	path := h.Path(root)
	doc, exists, err := load(path)
	if err != nil {
		return nil, err
	}
	hooks, err := hooksOf(doc)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	group, err := json.Marshal(h.group(bin))
	if err != nil {
		return nil, err
	}
	added := 0
	for _, name := range h.Events {
		if !runsRecorder(hooks[name]) {
			hooks[name] = append(hooks[name], group)
			added++
		}
	}
	if doc["hooks"], err = json.Marshal(hooks); err != nil {
		return nil, err
	}
	before, _ := json.Marshal(doc)
	if h.settings != nil {
		if err := h.settings(doc); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	after, _ := json.Marshal(doc)
	var notes []string
	switch {
	case added == 0 && bytes.Equal(before, after) && exists:
		notes = append(notes, fmt.Sprintf("%s already runs orangebox on all %d hook events", path, len(h.Events)))
	default:
		if err := store(path, doc); err != nil {
			return nil, err
		}
		notes = append(notes, fmt.Sprintf("%s now runs orangebox on all %d hook events", path, len(h.Events)))
	}
	if h.require != nil {
		note, err := h.require(root)
		if err != nil {
			return notes, err
		}
		if note != "" {
			notes = append(notes, note)
		}
	}
	return notes, nil
}

// Remove takes the recorder's hooks out of the file of h below root and
// keeps everything else. A file that is left with nothing is removed. It
// reports whether the file held any.
func (h Harness) Remove(root string) (bool, error) {
	if h.Packaged {
		return false, fmt.Errorf("the hooks of %s come with the orangebox package, in %s; removing the package removes them", h.Title, h.File)
	}
	if h.own != nil {
		return h.own.remove(h, root)
	}
	path := h.Path(root)
	doc, exists, err := load(path)
	if err != nil || !exists {
		return false, err
	}
	hooks, err := hooksOf(doc)
	if err != nil {
		return false, fmt.Errorf("%s: %w", path, err)
	}
	changed := false
	for name, groups := range hooks {
		kept := groups[:0:0]
		for _, g := range groups {
			rest, had, err := withoutRecorder(g)
			if err != nil {
				return false, fmt.Errorf("%s: hooks.%s: %w", path, name, err)
			}
			changed = changed || had
			if rest != nil {
				kept = append(kept, rest)
			}
		}
		if len(kept) == 0 {
			delete(hooks, name)
		} else {
			hooks[name] = kept
		}
	}
	if !changed {
		return false, nil
	}
	if len(hooks) == 0 {
		delete(doc, "hooks")
	} else if doc["hooks"], err = json.Marshal(hooks); err != nil {
		return false, err
	}
	if len(doc) == 0 || h.onlyOwnSettings(doc) {
		return true, os.Remove(path)
	}
	return true, store(path, doc)
}

// onlyOwnSettings reports a file that holds nothing but what Install
// itself put there besides the hooks.
func (h Harness) onlyOwnSettings(doc map[string]json.RawMessage) bool {
	if h.settings == nil {
		return false
	}
	own := map[string]json.RawMessage{}
	if err := h.settings(own); err != nil {
		return false
	}
	if len(doc) != len(own) {
		return false
	}
	for k, v := range own {
		var a, b any
		if json.Unmarshal(doc[k], &a) != nil || json.Unmarshal(v, &b) != nil {
			return false
		}
		x, _ := json.Marshal(a)
		y, _ := json.Marshal(b)
		if !bytes.Equal(x, y) {
			return false
		}
	}
	return true
}

type handler struct {
	Name    string `json:"name,omitempty"`
	Type    string `json:"type"`
	Command string `json:"command"`
	Timeout int    `json:"timeout"`
}

type group struct {
	Matcher string    `json:"matcher,omitempty"`
	Hooks   []handler `json:"hooks"`
}

func (h Harness) group(bin string) group {
	hd := handler{Type: "command", Command: h.Command(bin), Timeout: h.timeout}
	if h.named {
		hd.Name = hookName
	}
	return group{Matcher: h.matcher, Hooks: []handler{hd}}
}

// load reads the JSON object in the file at path. A file that is not
// there, or is empty, is an empty object.
func load(path string) (doc map[string]json.RawMessage, exists bool, err error) {
	data, err := os.ReadFile(path) //nolint:gosec // the system-wide settings file of a harness
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]json.RawMessage{}, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return map[string]json.RawMessage{}, true, nil
	}
	if err := json.Unmarshal(data, &doc); err != nil || doc == nil {
		// Some harnesses take comments in their settings; this does not,
		// and rewriting the file would lose them.
		return nil, true, fmt.Errorf("%s is not a plain JSON object, so orangebox will not rewrite it", path)
	}
	return doc, true, nil
}

func hooksOf(doc map[string]json.RawMessage) (map[string][]json.RawMessage, error) {
	hooks := map[string][]json.RawMessage{}
	if raw, ok := doc["hooks"]; ok {
		if err := json.Unmarshal(raw, &hooks); err != nil || hooks == nil {
			return nil, errors.New(`"hooks" is not an object of lists`)
		}
	}
	return hooks, nil
}

// store writes doc to path through a temporary file in the same
// directory, so that a harness never reads half a file.
func store(path string, doc map[string]json.RawMessage) error {
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // every user's harness reads it
		return err
	}
	return writeFile(path, append(data, '\n'))
}

// IsRecorder reports a hook command that runs the orangebox client.
func IsRecorder(command string) bool {
	fields := strings.Fields(command)
	return len(fields) > 0 && filepath.Base(strings.Trim(fields[0], `"'`)) == "orangebox"
}

func runsRecorder(groups []json.RawMessage) bool {
	for _, raw := range groups {
		var g group
		if json.Unmarshal(raw, &g) != nil {
			continue
		}
		if slices.ContainsFunc(g.Hooks, func(h handler) bool { return IsRecorder(h.Command) }) {
			return true
		}
	}
	return false
}

// withoutRecorder returns the group raw without the handlers that run the
// recorder, nil when none is left, and whether it had any.
func withoutRecorder(raw json.RawMessage) (rest json.RawMessage, had bool, err error) {
	var g map[string]json.RawMessage
	if err := json.Unmarshal(raw, &g); err != nil {
		return raw, false, nil //nolint:nilerr // a group this cannot read is not the recorder's
	}
	var handlers []json.RawMessage
	if err := json.Unmarshal(g["hooks"], &handlers); err != nil {
		return raw, false, nil //nolint:nilerr // as above
	}
	kept := handlers[:0:0]
	for _, hraw := range handlers {
		var hd handler
		if json.Unmarshal(hraw, &hd) == nil && IsRecorder(hd.Command) {
			had = true
			continue
		}
		kept = append(kept, hraw)
	}
	if !had {
		return raw, false, nil
	}
	if len(kept) == 0 {
		return nil, true, nil
	}
	if g["hooks"], err = json.Marshal(kept); err != nil {
		return nil, true, err
	}
	rest, err = json.Marshal(g)
	return rest, true, err
}
