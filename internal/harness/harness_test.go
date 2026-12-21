package harness

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"
)

func must(t *testing.T, name string) Harness {
	t.Helper()
	h, ok := Lookup(name)
	if !ok {
		t.Fatalf("no harness %q", name)
	}
	return h
}

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func decode(t *testing.T, path string) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(read(t, path)), &doc); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return doc
}

func noHome(t *testing.T) {
	t.Helper()
	old := userHome
	userHome = func() (string, error) { return t.TempDir(), nil }
	t.Cleanup(func() { userHome = old })
}

func TestTheHarnesses(t *testing.T) {
	if got := Names(); !reflect.DeepEqual(got, []string{"claude-code", "codex", "gemini-cli", "opencode"}) {
		t.Fatalf("names %q", got)
	}
	for _, h := range All() {
		if len(h.Events) == 0 || !filepath.IsAbs(h.File) || h.Program == "" || h.Title == "" || (h.timeout == 0 && h.own == nil) {
			t.Errorf("%s is incomplete: %+v", h.Name, h)
		}
		if got := h.Command("/usr/bin/orangebox"); got != "/usr/bin/orangebox hook --harness "+h.Name || !IsRecorder(got) {
			t.Errorf("%s: command %q", h.Name, got)
		}
	}
	// The file the package ships for Claude Code is what its definition
	// describes.
	cc := must(t, "claude-code")
	st, err := cc.State(filepath.Join("..", "..", "packaging", "root"))
	if err != nil || st.Exists {
		t.Fatalf("a root that holds nothing: %+v, %v", st, err)
	}
	if _, err := cc.Install(t.TempDir(), DefaultBin); err == nil {
		t.Error("Install of the packaged harness gave no error")
	}
	if _, err := cc.Remove(t.TempDir()); err == nil {
		t.Error("Remove of the packaged harness gave no error")
	}
}

func TestIsRecorder(t *testing.T) {
	for cmd, want := range map[string]bool{
		"/usr/bin/orangebox hook --harness codex": true, `"/usr/local/bin/orangebox" hook`: true, "orangebox hook": true,
		"/usr/bin/orangeboxd": false, "": false, "sh -c orangebox": false, "/opt/orangebox/run.sh": false,
	} {
		if got := IsRecorder(cmd); got != want {
			t.Errorf("IsRecorder(%q) = %v, want %v", cmd, got, want)
		}
	}
}

func TestCodexInstallAndRemove(t *testing.T) {
	root := t.TempDir()
	h := must(t, "codex")
	if st, err := h.State(root); err != nil || st.Exists || st.OK() {
		t.Fatalf("before install: %+v, %v", st, err)
	}
	notes, err := h.Install(root, DefaultBin)
	if err != nil || len(notes) != 2 || !strings.Contains(notes[0], "now runs orangebox on all 10 hook events") ||
		!strings.Contains(notes[1], "now requires features.hooks = true") {
		t.Fatalf("install: %q, %v", notes, err)
	}
	doc := decode(t, h.Path(root))
	hooks := doc["hooks"].(map[string]any)
	if len(hooks) != len(h.Events) {
		t.Fatalf("%d events registered, want %d", len(hooks), len(h.Events))
	}
	want := map[string]any{"hooks": []any{map[string]any{
		"type": "command", "command": "/usr/bin/orangebox hook --harness codex", "timeout": float64(2),
	}}}
	if got := hooks["PreToolUse"].([]any)[0]; !reflect.DeepEqual(got, want) {
		t.Errorf("group %v, want %v", got, want)
	}
	if got := read(t, filepath.Join(root, codexRequirements)); got != "[features]\nhooks = true\n" {
		t.Errorf("requirements %q", got)
	}
	if fi, err := os.Stat(h.Path(root)); err != nil || fi.Mode().Perm() != 0o644 {
		t.Errorf("mode of the hooks file: %v, %v", fi.Mode(), err)
	}
	if st, err := h.State(root); err != nil || !st.OK() || st.Registered != 10 {
		t.Fatalf("after install: %+v, %v", st, err)
	}
	// A second install changes nothing.
	before := read(t, h.Path(root))
	notes, err = h.Install(root, DefaultBin)
	if err != nil || len(notes) != 1 || !strings.Contains(notes[0], "already runs orangebox") || read(t, h.Path(root)) != before {
		t.Fatalf("second install: %q, %v", notes, err)
	}
	removed, err := h.Remove(root)
	if err != nil || !removed {
		t.Fatalf("remove: %v, %v", removed, err)
	}
	if _, err := os.Stat(h.Path(root)); !os.IsNotExist(err) {
		t.Errorf("a file that held only the recorder's hooks is still there: %v", err)
	}
	if removed, err := h.Remove(root); err != nil || removed {
		t.Errorf("second remove: %v, %v", removed, err)
	}
}

// TestInstallKeepsWhatTheFileHolds: the file is the administrator's, and
// may run other hooks on the same events.
func TestInstallKeepsWhatTheFileHolds(t *testing.T) {
	root := t.TempDir()
	h := must(t, "codex")
	write(t, h.Path(root), `{
  "description": "site policy",
  "hooks": {
    "PreToolUse": [{"matcher": "^Bash$", "hooks": [{"type": "command", "command": "/opt/policy/check", "timeout": 30}]}],
    "Stop": [{"hooks": [{"type": "command", "command": "/usr/bin/orangebox hook --harness codex", "timeout": 5},
                        {"type": "command", "command": "/opt/policy/stop"}]}],
    "Interrupt": [{"hooks": [{"type": "command", "command": "/opt/policy/int"}]}]
  }
}`)
	if st, err := h.State(root); err != nil || st.Registered != 1 || len(st.Missing) != 9 || st.OK() {
		t.Fatalf("partly registered: %+v, %v", st, err)
	}
	if _, err := h.Install(root, "/usr/local/bin/orangebox"); err != nil {
		t.Fatal(err)
	}
	doc := decode(t, h.Path(root))
	hooks := doc["hooks"].(map[string]any)
	if doc["description"] != "site policy" || len(hooks["Interrupt"].([]any)) != 1 {
		t.Errorf("other members were lost: %v", doc)
	}
	pre := hooks["PreToolUse"].([]any)
	if len(pre) != 2 || pre[0].(map[string]any)["matcher"] != "^Bash$" ||
		!strings.Contains(read(t, h.Path(root)), "/usr/local/bin/orangebox hook --harness codex") {
		t.Errorf("PreToolUse: %v", pre)
	}
	// Stop already ran the recorder and is left as it was.
	if stop := hooks["Stop"].([]any); len(stop) != 1 || len(stop[0].(map[string]any)["hooks"].([]any)) != 2 {
		t.Errorf("Stop: %v", stop)
	}
	removed, err := h.Remove(root)
	if err != nil || !removed {
		t.Fatalf("remove: %v, %v", removed, err)
	}
	doc = decode(t, h.Path(root))
	hooks = doc["hooks"].(map[string]any)
	text := read(t, h.Path(root))
	if strings.Contains(text, "orangebox") || len(hooks) != 3 || doc["description"] != "site policy" ||
		!strings.Contains(text, "/opt/policy/check") || !strings.Contains(text, "/opt/policy/stop") || !strings.Contains(text, "/opt/policy/int") {
		t.Errorf("after remove: %s", text)
	}
}

func TestInstallRefusesAFileItCannotRewrite(t *testing.T) {
	for name, text := range map[string]string{
		"comments":      "{\n  // site policy\n  \"hooks\": {}\n}",
		"not an object": `[1, 2]`,
		"hooks a list":  `{"hooks": []}`,
		"null":          `null`,
	} {
		root := t.TempDir()
		h := must(t, "gemini-cli")
		write(t, h.Path(root), text)
		if _, err := h.Install(root, DefaultBin); err == nil {
			t.Errorf("%s: install gave no error", name)
		}
		if got := read(t, h.Path(root)); got != text {
			t.Errorf("%s: the file was changed to %q", name, got)
		}
		if _, err := h.State(root); err == nil {
			t.Errorf("%s: State gave no error", name)
		}
		if _, err := h.Remove(root); err == nil {
			t.Errorf("%s: remove gave no error", name)
		}
	}
	// An empty file is an empty object.
	root := t.TempDir()
	h := must(t, "gemini-cli")
	write(t, h.Path(root), "\n")
	if _, err := h.Install(root, DefaultBin); err != nil {
		t.Errorf("an empty file: %v", err)
	}
}

func TestCodexRequirements(t *testing.T) {
	for _, tc := range []struct {
		name, before, after, errHas string
	}{
		{"absent", "", "[features]\nhooks = true\n", ""},
		{"already", "[features]\nhooks = true\n", "[features]\nhooks = true\n", ""},
		{"other tables", "allow_managed_hooks_only = false\n\n[hooks]\nmanaged_dir = \"/opt\"\n",
			"allow_managed_hooks_only = false\n\n[hooks]\nmanaged_dir = \"/opt\"\n\n[features]\nhooks = true\n", ""},
		{"no final newline", "x = 1", "x = 1\n\n[features]\nhooks = true\n", ""},
		{"features table", "# policy\n[features] # ours\nweb_search = false\n\n[other]\ny = 2\n",
			"# policy\n[features] # ours\nhooks = true\nweb_search = false\n\n[other]\ny = 2\n", ""},
		{"turned off", "[features]\nhooks = false\n", "[features]\nhooks = false\n", "turns the hooks of Codex off"},
		{"dotted", "features.web_search = false\n", "features.web_search = false\n", "cannot add to"},
		{"not toml", "[features\n", "[features\n", "not valid TOML"},
	} {
		root := t.TempDir()
		path := filepath.Join(root, codexRequirements)
		if tc.name != "absent" {
			write(t, path, tc.before)
		}
		note, err := codexRequire(root)
		switch {
		case tc.errHas != "" && (err == nil || !strings.Contains(err.Error(), tc.errHas)):
			t.Errorf("%s: error %v, want one with %q", tc.name, err, tc.errHas)
		case tc.errHas == "" && err != nil:
			t.Errorf("%s: %v", tc.name, err)
		}
		if got := read(t, path); got != tc.after {
			t.Errorf("%s: file %q, want %q", tc.name, got, tc.after)
		}
		if changed := tc.before != tc.after; (note != "") != changed {
			t.Errorf("%s: note %q for a file that changed: %v", tc.name, note, changed)
		}
		if tc.errHas == "" {
			var req struct {
				Features map[string]any `toml:"features"`
			}
			if _, err := toml.Decode(read(t, path), &req); err != nil || req.Features["hooks"] != true {
				t.Errorf("%s: the result does not require hooks: %v", tc.name, err)
			}
		}
	}
}

func TestCodexProblems(t *testing.T) {
	root := t.TempDir()
	h := must(t, "codex")
	if _, err := h.Install(root, DefaultBin); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(root, codexRequirements), "[features]\nhooks = false\n")
	st, err := h.State(root)
	if err != nil || st.OK() || len(st.Problems) != 1 || !strings.Contains(st.Problems[0], "does not require features.hooks = true") {
		t.Fatalf("requirements that turn hooks off: %+v, %v", st, err)
	}
	if _, err := h.Install(root, DefaultBin); err == nil || !strings.Contains(err.Error(), "turns the hooks of Codex off") {
		t.Errorf("install over requirements that turn hooks off: %v", err)
	}
}

func TestGeminiInstall(t *testing.T) {
	noHome(t)
	root := t.TempDir()
	h := must(t, "gemini-cli")
	write(t, h.Path(root), `{"general": {"vimMode": true}, "hooksConfig": {"enabled": false, "notifications": false,
		"disabled": ["orangebox", "lint", "/usr/bin/orangebox hook --harness gemini-cli"]}}`)
	if _, err := h.Install(root, DefaultBin); err != nil {
		t.Fatal(err)
	}
	doc := decode(t, h.Path(root))
	cfg := doc["hooksConfig"].(map[string]any)
	if cfg["enabled"] != true || cfg["notifications"] != false || !reflect.DeepEqual(cfg["disabled"], []any{"lint"}) {
		t.Errorf("hooksConfig %v", cfg)
	}
	if doc["general"].(map[string]any)["vimMode"] != true {
		t.Errorf("other settings were lost: %v", doc)
	}
	want := map[string]any{"matcher": "*", "hooks": []any{map[string]any{
		"name": "orangebox", "type": "command", "command": "/usr/bin/orangebox hook --harness gemini-cli", "timeout": float64(2000),
	}}}
	hooks := doc["hooks"].(map[string]any)
	if got := hooks["BeforeTool"].([]any)[0]; !reflect.DeepEqual(got, want) || len(hooks) != 8 {
		t.Errorf("group %v, want %v; %d events", got, want, len(hooks))
	}
	if st, err := h.State(root); err != nil || !st.OK() {
		t.Fatalf("after install: %+v, %v", st, err)
	}
	if removed, err := h.Remove(root); err != nil || !removed {
		t.Fatalf("remove: %v, %v", removed, err)
	}
	if doc := decode(t, h.Path(root)); doc["hooks"] != nil || doc["general"] == nil {
		t.Errorf("after remove: %v", doc)
	}

	// A file that install made holds nothing of anyone else's, and goes.
	fresh := t.TempDir()
	if _, err := h.Install(fresh, DefaultBin); err != nil {
		t.Fatal(err)
	}
	if removed, err := h.Remove(fresh); err != nil || !removed {
		t.Fatalf("remove: %v, %v", removed, err)
	}
	if _, err := os.Stat(h.Path(fresh)); !os.IsNotExist(err) {
		t.Errorf("the file install made is still there: %v", err)
	}
}

func TestGeminiProblems(t *testing.T) {
	h := must(t, "gemini-cli")
	home := t.TempDir()
	old := userHome
	userHome = func() (string, error) { return home, nil }
	t.Cleanup(func() { userHome = old })

	root := t.TempDir()
	if _, err := h.Install(root, DefaultBin); err != nil {
		t.Fatal(err)
	}
	doc := decode(t, h.Path(root))
	doc["hooksConfig"] = map[string]any{"enabled": false}
	b, _ := json.Marshal(doc)
	write(t, h.Path(root), string(b))
	st, err := h.State(root)
	if err != nil || st.OK() || len(st.Problems) != 1 || !strings.Contains(st.Problems[0], "turns hooks off") {
		t.Fatalf("hooks turned off: %+v, %v", st, err)
	}
	doc["hooksConfig"] = map[string]any{"disabled": []string{"orangebox"}}
	b, _ = json.Marshal(doc)
	write(t, h.Path(root), string(b))
	if st, _ := h.State(root); len(st.Problems) != 1 || !strings.Contains(st.Problems[0], "disables the orangebox hook") {
		t.Fatalf("the hook disabled by name: %+v", st)
	}

	// The user's own file is read on the running system only, where root
	// is empty; the union of the disabled lists is what Gemini CLI applies.
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(read(t, h.Path(root))), &top); err != nil {
		t.Fatal(err)
	}
	delete(top, "hooksConfig")
	if got := geminiProblems("", top); got != nil {
		t.Fatalf("no user file: %q", got)
	}
	user := filepath.Join(home, ".gemini", "settings.json")
	write(t, user, `{"hooksConfig": {"disabled": ["lint"]}}`)
	if got := geminiProblems("", top); got != nil {
		t.Fatalf("a user file that disables another hook: %q", got)
	}
	write(t, user, `{"hooksConfig": {"disabled": ["lint", "orangebox"]}}`)
	if got := geminiProblems("", top); len(got) != 1 || !strings.Contains(got[0], user+" disables the orangebox hook") {
		t.Fatalf("a user file that disables the recorder: %q", got)
	}
	write(t, user, "{ // comment\n}")
	if got := geminiProblems("", top); got != nil {
		t.Fatalf("a user file that is not plain JSON: %q", got)
	}
}
