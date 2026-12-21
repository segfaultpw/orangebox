package cli

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/segfaultpw/orangebox/internal/harness"
)

// The tests of this package must not depend on which harnesses the
// machine they run on has installed: none is found unless a test says so.
func init() {
	lookPath = func(string) (string, error) { return "", exec.ErrNotFound }
}

// found makes the named programs be in PATH and the system files be read
// below root for the rest of the test.
func found(t *testing.T, root string, programs ...string) {
	t.Helper()
	oldLook, oldRoot := lookPath, harnessRoot
	lookPath = func(name string) (string, error) {
		for _, p := range programs {
			if p == name {
				return "/usr/bin/" + name, nil
			}
		}
		return "", exec.ErrNotFound
	}
	harnessRoot = root
	t.Cleanup(func() { lookPath, harnessRoot = oldLook, oldRoot })
}

func runHarnessAs(euid int, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	sys := newFakeSystem()
	sys.euid = euid
	code := MainWith(append([]string{"harness"}, args...), nil, &out, &errb, sys)
	return code, out.String(), errb.String()
}

func TestHarnessCommand(t *testing.T) {
	root := t.TempDir()
	found(t, root, "codex")

	code, out, errs := runHarnessAs(1000, "list", "--root", root)
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if code != 0 || errs != "" || len(lines) != 4 ||
		!strings.HasPrefix(lines[0], "claude-code  not in PATH") || !strings.Contains(lines[0], "not recorded: ") ||
		!strings.HasPrefix(lines[1], "codex        /usr/bin/codex") || !strings.HasPrefix(lines[2], "gemini-cli   not in PATH") ||
		!strings.HasPrefix(lines[3], "opencode     not in PATH") || !strings.Contains(lines[3], "etc/opencode/plugins/orangebox.js does not run orangebox") {
		t.Fatalf("list: %d %q\n%s", code, errs, out)
	}

	// Without a name, install takes what is in PATH: Codex only.
	code, out, errs = runHarnessAs(1000, "install", "--root", root)
	if code != 0 || errs != "" || !strings.Contains(out, "codex: "+filepath.Join(root, "etc/codex/hooks.json")+" now runs orangebox on all 10 hook events") ||
		!strings.Contains(out, "now requires features.hooks = true") || strings.Contains(out, "gemini-cli") ||
		!strings.HasSuffix(out, "new sessions are recorded.\n") {
		t.Fatalf("install: %d %q\n%s", code, errs, out)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/gemini-cli/settings.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a harness that is not installed was given hooks: %v", err)
	}
	// By name, with the program the hooks run given.
	code, out, errs = runHarnessAs(1000, "install", "gemini-cli", "claude-code", "--root", root, "--bin", "/usr/local/bin/orangebox")
	if code != 0 || errs != "" || !strings.Contains(out, "gemini-cli: ") || !strings.Contains(out, "claude-code: its hooks come with the orangebox package") {
		t.Fatalf("install by name: %d %q\n%s", code, errs, out)
	}
	data, err := os.ReadFile(filepath.Join(root, "etc/gemini-cli/settings.json"))
	if err != nil || !strings.Contains(string(data), `"/usr/local/bin/orangebox hook --harness gemini-cli"`) {
		t.Fatalf("the settings of Gemini CLI: %v\n%s", err, data)
	}
	// OpenCode takes a plugin and an entry in its system configuration.
	code, out, errs = runHarnessAs(1000, "install", "opencode", "--root", root)
	if code != 0 || errs != "" || !strings.Contains(out, "opencode: "+filepath.Join(root, "etc/opencode/plugins/orangebox.js")+" now runs orangebox on all 9 hook events") ||
		!strings.Contains(out, "etc/opencode/opencode.json now turns the orangebox plugin on") {
		t.Fatalf("install opencode: %d %q\n%s", code, errs, out)
	}
	code, out, _ = runHarnessAs(1000, "list", "--root", root)
	if code != 0 || strings.Count(out, " runs orangebox on all ") != 3 {
		t.Fatalf("list after install: %d\n%s", code, out)
	}

	code, out, errs = runHarnessAs(1000, "remove", "codex", "--root", root)
	if code != 0 || errs != "" || !strings.Contains(out, "codex: the orangebox hooks were taken out of ") {
		t.Fatalf("remove: %d %q\n%s", code, errs, out)
	}
	code, out, _ = runHarnessAs(1000, "remove", "codex", "--root", root)
	if code != 0 || !strings.Contains(out, "holds no orangebox hooks") {
		t.Fatalf("second remove: %d\n%s", code, out)
	}
	// Without a name, remove takes every harness that has the hooks and
	// says nothing of the others.
	code, out, errs = runHarnessAs(1000, "remove", "--root", root)
	if code != 0 || errs != "" || out != "gemini-cli: the orangebox hooks were taken out of "+filepath.Join(root, "etc/gemini-cli/settings.json")+"\n"+
		"opencode: the orangebox hooks were taken out of "+filepath.Join(root, "etc/opencode/plugins/orangebox.js")+"\n" {
		t.Fatalf("remove all: %d %q\n%s", code, errs, out)
	}
}

func TestHarnessCommandErrors(t *testing.T) {
	for _, tc := range []struct {
		euid    int
		args    []string
		code    int
		errsHas string
	}{
		{0, nil, 2, "usage: orangebox harness list"},
		{0, []string{"frobnicate"}, 2, `unknown command "frobnicate"`},
		{0, []string{"install", "cursor"}, 2, `unknown harness "cursor"; the names are claude-code, codex, gemini-cli, opencode`},
		{0, []string{"list", "codex"}, 2, "unexpected argument"},
		{0, []string{"install", "--nope"}, 2, "flag provided but not defined"},
		// The system's files are root's; a staging directory is not.
		{1000, []string{"install", "codex"}, 1, "must run as root: sudo orangebox harness install"},
		{1000, []string{"remove"}, 1, "must run as root: sudo orangebox harness remove"},
	} {
		code, out, errs := runHarnessAs(tc.euid, tc.args...)
		if code != tc.code || out != "" || !strings.Contains(errs, tc.errsHas) {
			t.Errorf("%q: %d %q %q, want %d and %q", tc.args, code, out, errs, tc.code, tc.errsHas)
		}
	}
	for _, arg := range []string{"-h", "--help", "help"} {
		if code, out, errs := runHarnessAs(1000, arg); code != 0 || errs != "" || !strings.HasPrefix(out, "usage: orangebox harness list") {
			t.Errorf("harness %s: %d %q %q", arg, code, out, errs)
		}
	}
	// A file that cannot be rewritten fails the command and is left alone.
	root := t.TempDir()
	path := filepath.Join(root, "etc/gemini-cli/settings.json")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{ // ours\n}"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runHarnessAs(1000, "install", "gemini-cli", "--root", root)
	if code != 1 || out != "" || !strings.Contains(errs, "is not a plain JSON object, so orangebox will not rewrite it") {
		t.Fatalf("a settings file with comments: %d %q %q", code, out, errs)
	}
	// Nothing in PATH and no name: nothing is done, and the command says how
	// to name one.
	code, out, errs = runHarnessAs(0, "install", "--root", t.TempDir())
	if code != 0 || errs != "" || !strings.Contains(out, "sudo orangebox harness install <name>   (codex, gemini-cli, opencode)") {
		t.Fatalf("nothing found: %d %q %q", code, out, errs)
	}
}

func TestCheckHarnesses(t *testing.T) {
	root := t.TempDir()
	// Neither installed nor registered: no line.
	found(t, root)
	if got := checkHarnesses(); got != nil {
		t.Fatalf("nothing installed: %+v", got)
	}
	// Installed and not recorded is what status is there to say.
	found(t, root, "codex", "gemini")
	got := checkHarnesses()
	if len(got) != 2 || got[0].ok || got[0].name != "codex" ||
		got[0].text != "Codex is installed and not recorded: run sudo orangebox harness install codex" ||
		got[1].ok || got[1].name != "gemini-cli" || !strings.Contains(got[1].text, "sudo orangebox harness install gemini-cli") {
		t.Fatalf("installed, not recorded: %+v", got)
	}
	codex, _ := harness.Lookup("codex")
	if _, err := codex.Install(root, harness.DefaultBin); err != nil {
		t.Fatal(err)
	}
	// OpenCode: installed and not recorded, then recorded, then a plugin a
	// configuration can turn off.
	found(t, root, "opencode")
	ofHarness := func(name string) []check {
		return slices.DeleteFunc(checkHarnesses(), func(c check) bool { return c.name != name })
	}
	if got = ofHarness("opencode"); len(got) != 1 || got[0].ok || got[0].text != "OpenCode is installed and not recorded: run sudo orangebox harness install opencode" {
		t.Fatalf("opencode installed, not recorded: %+v", got)
	}
	oc, _ := harness.Lookup("opencode")
	if _, err := oc.Install(root, harness.DefaultBin); err != nil {
		t.Fatal(err)
	}
	if got = ofHarness("opencode"); len(got) != 1 || !got[0].ok || !strings.HasSuffix(got[0].text, "etc/opencode/plugins/orangebox.js runs orangebox on all 9 hook events") {
		t.Fatalf("opencode recorded: %+v", got)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/opencode/opencode.json"), []byte(`{"plugins":["-orangebox"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if got = ofHarness("opencode"); len(got) != 1 || got[0].ok || !strings.Contains(got[0].text, "does not turn the orangebox plugin on") {
		t.Fatalf("opencode plugin turned off: %+v", got)
	}
	if removed, err := oc.Remove(root); err != nil || !removed {
		t.Fatalf("remove: %v %v", removed, err)
	}
	// Registered hooks are checked whether or not the program is in PATH:
	// it may be installed in a user's home.
	found(t, root)
	got = checkHarnesses()
	if len(got) != 1 || !got[0].ok || !strings.HasSuffix(got[0].text, "etc/codex/hooks.json runs orangebox on all 10 hook events") {
		t.Fatalf("recorded: %+v", got)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/codex/requirements.toml"), []byte("[features]\nhooks = false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got = checkHarnesses(); len(got) != 1 || got[0].ok || !strings.Contains(got[0].text, "does not require features.hooks = true") {
		t.Fatalf("hooks that a user can turn off: %+v", got)
	}
	if err := os.WriteFile(codex.Path(root), []byte(`{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"orangebox hook"}]}]}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if got = checkHarnesses(); len(got) != 1 || got[0].ok || !strings.Contains(got[0].text, "runs orangebox on 1 of 10 hook events; these are not recorded: PermissionRequest, ") {
		t.Fatalf("partly registered: %+v", got)
	}
	if err := os.WriteFile(codex.Path(root), []byte(`{"hooks":`), 0o644); err != nil {
		t.Fatal(err)
	}
	if got = checkHarnesses(); len(got) != 1 || got[0].ok || !strings.Contains(got[0].text, "is not a plain JSON object") {
		t.Fatalf("an unreadable file: %+v", got)
	}
}
