package harness

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestOpencodeInstallAndRemove(t *testing.T) {
	h := must(t, "opencode")
	root := t.TempDir()
	plugin, config := h.Path(root), filepath.Join(root, opencodeConfig)

	if st, err := h.State(root); err != nil || st.Exists || st.OK() {
		t.Fatalf("nothing installed: %+v %v", st, err)
	}
	notes, err := h.Install(root, "/opt/ob/bin/orangebox")
	if err != nil || len(notes) != 2 || !strings.HasSuffix(notes[0], "orangebox.js now runs orangebox on all 9 hook events") ||
		!strings.Contains(notes[1], "now turns the orangebox plugin on") {
		t.Fatalf("install: %q %v", notes, err)
	}
	text := read(t, plugin)
	if !strings.Contains(text, `const BIN = "/opt/ob/bin/orangebox"`) || strings.Contains(text, DefaultBin) ||
		!strings.Contains(text, `id: "orangebox"`) {
		t.Fatalf("the plugin does not run the client it was given:\n%s", text)
	}
	if got := decode(t, config)["plugins"]; len(got.([]any)) != 1 || got.([]any)[0] != "orangebox" {
		t.Fatalf("plugins = %v", got)
	}
	if st, err := h.State(root); err != nil || !st.OK() || st.Registered != 9 {
		t.Fatalf("installed: %+v %v", st, err)
	}
	// A second install changes nothing.
	before, _ := os.Stat(config)
	notes, err = h.Install(root, "/opt/ob/bin/orangebox")
	after, _ := os.Stat(config)
	if err != nil || len(notes) != 1 || !strings.Contains(notes[0], "already runs orangebox") || !before.ModTime().Equal(after.ModTime()) {
		t.Fatalf("second install: %q %v", notes, err)
	}
	// Another client is another plugin file.
	if notes, err = h.Install(root, DefaultBin); err != nil || len(notes) != 1 || !strings.Contains(read(t, plugin), binLine(DefaultBin)) {
		t.Fatalf("install with the default client: %q %v", notes, err)
	}

	removed, err := h.Remove(root)
	if err != nil || !removed {
		t.Fatalf("remove: %v %v", removed, err)
	}
	for _, p := range []string{plugin, config} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s is still there: %v", p, err)
		}
	}
	if removed, err := h.Remove(root); err != nil || removed {
		t.Fatalf("second remove: %v %v", removed, err)
	}
}

func TestOpencodeKeepsTheConfiguration(t *testing.T) {
	h := must(t, "opencode")
	root := t.TempDir()
	config := filepath.Join(root, opencodeConfig)
	// The administrator's file turns the plugin off and has settings of
	// its own. The id goes last, where it wins, and the rest stays.
	write(t, config, `{"model":"acme/m","plugins":["opencode-acme-plugin","-orangebox",{"package":"./local","options":{"strict":true}},"-acme.*"]}`)
	if _, err := h.Install(root, DefaultBin); err != nil {
		t.Fatal(err)
	}
	doc := decode(t, config)
	plugins := doc["plugins"].([]any)
	if doc["model"] != "acme/m" || len(plugins) != 4 || plugins[0] != "opencode-acme-plugin" || plugins[2] != "-acme.*" || plugins[3] != "orangebox" {
		t.Fatalf("configuration after install: %v", doc)
	}
	if st, err := h.State(root); err != nil || !st.OK() {
		t.Fatalf("state: %+v %v", st, err)
	}
	if removed, err := h.Remove(root); err != nil || !removed {
		t.Fatalf("remove: %v %v", removed, err)
	}
	doc = decode(t, config)
	if plugins := doc["plugins"].([]any); doc["model"] != "acme/m" || len(plugins) != 3 || slices.Contains(plugins, any("orangebox")) {
		t.Fatalf("configuration after remove: %v", doc)
	}
}

func TestOpencodeProblems(t *testing.T) {
	h := must(t, "opencode")
	for _, tc := range []struct {
		name, config string
		ok           bool
		problem      string
	}{
		{"named", `{"plugins":["orangebox"]}`, true, ""},
		{"every plugin", `{"plugins":["*"]}`, true, ""},
		{"named after off", `{"plugins":["-*","orangebox"]}`, true, ""},
		{"no list", `{"model":"a/b"}`, false, "does not turn the orangebox plugin on"},
		{"off", `{"plugins":["orangebox","-orangebox"]}`, false, "does not turn the orangebox plugin on"},
		{"all off", `{"plugins":["orangebox","-*"]}`, false, "does not turn the orangebox plugin on"},
		{"another id", `{"plugins":["orangebox.extra","-orange.*"]}`, false, "does not turn the orangebox plugin on"},
		{"objects only", `{"plugins":[{"package":"orangebox"}]}`, false, "does not turn the orangebox plugin on"},
	} {
		root := t.TempDir()
		if _, err := h.Install(root, DefaultBin); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(root, opencodeConfig), tc.config)
		st, err := h.State(root)
		if err != nil || st.OK() != tc.ok || (tc.problem != "" && (len(st.Problems) != 1 || !strings.Contains(st.Problems[0], tc.problem))) {
			t.Errorf("%s: %+v %v", tc.name, st, err)
		}
	}

	root := t.TempDir()
	plugin := h.Path(root)
	if _, err := h.Install(root, DefaultBin); err != nil {
		t.Fatal(err)
	}
	// A plugin of an older orangebox still records, and is not this one.
	write(t, plugin, strings.Replace(read(t, plugin), "LIMIT_MS = 1500", "LIMIT_MS = 9", 1))
	if st, err := h.State(root); err != nil || st.OK() || st.Registered != 9 || !strings.Contains(st.Problems[0], "is not the plugin this version of orangebox installs") {
		t.Fatalf("a changed plugin: %+v %v", st, err)
	}
	if _, err := h.Install(root, DefaultBin); err != nil {
		t.Fatal(err)
	}
	if st, _ := h.State(root); !st.OK() {
		t.Fatalf("install did not bring the plugin up to date: %+v", st)
	}
	// A client that is not orangebox is not this plugin either.
	write(t, plugin, strings.Replace(read(t, plugin), binLine(DefaultBin), `const BIN = "/tmp/other"`, 1))
	if st, _ := h.State(root); st.OK() {
		t.Fatalf("a plugin that runs another program reads as the recorder's: %+v", st)
	}
	// Someone else's file of that name is not removed.
	write(t, plugin, "export default {}\n")
	if st, err := h.State(root); err != nil || st.Registered != 0 || len(st.Missing) != 9 {
		t.Fatalf("another plugin: %+v %v", st, err)
	}
	if removed, err := h.Remove(root); err == nil || removed || !strings.Contains(err.Error(), "is not the plugin orangebox installs") {
		t.Fatalf("remove of another plugin: %v %v", removed, err)
	}
	if read(t, plugin) != "export default {}\n" {
		t.Fatal("the file was changed")
	}
}

func TestOpencodeConfigurationItCannotRewrite(t *testing.T) {
	h := must(t, "opencode")
	// opencode.jsonc may hold comments. The plugin is installed, and the
	// command says what is left for the administrator.
	root := t.TempDir()
	jsonc := filepath.Join(root, opencodeConfigC)
	write(t, jsonc, "{\n  // ours\n  \"plugins\": []\n}\n")
	notes, err := h.Install(root, DefaultBin)
	if err == nil || len(notes) != 1 || !strings.Contains(err.Error(), `add "orangebox" as the last entry of "plugins"`) {
		t.Fatalf("install beside opencode.jsonc: %q %v", notes, err)
	}
	if _, serr := os.Stat(filepath.Join(root, opencodeConfig)); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("a second configuration file was written: %v", serr)
	}
	if st, err := h.State(root); err != nil || st.OK() || st.Registered != 9 || !strings.Contains(st.Problems[0], "is a file orangebox does not read") {
		t.Fatalf("state beside opencode.jsonc: %+v %v", st, err)
	}
	// A file that is no plain JSON, and a list that is none, are refused
	// and left as they are.
	for _, text := range []string{"{ // c\n}", `{"plugins":"orangebox"}`} {
		root := t.TempDir()
		config := filepath.Join(root, opencodeConfig)
		write(t, config, text)
		if _, err := h.Install(root, DefaultBin); err == nil || read(t, config) != text {
			t.Errorf("%q: %v, file now %q", text, err, read(t, config))
		}
		if st, err := h.State(root); err == nil {
			t.Errorf("%q: state %+v without an error", text, st)
		}
	}
}

// TestOpencodePluginSendsWhatTheAdapterReads runs the plugin as OpenCode
// does, with the hooks and events OpenCode 2.5.1 was seen to deliver, and
// reads what reaches the hook client.
func TestOpencodePluginSendsWhatTheAdapterReads(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "out")
	if err := os.Mkdir(out, 0o755); err != nil {
		t.Fatal(err)
	}
	client := filepath.Join(dir, "orangebox")
	write(t, client, "#!/bin/sh\n[ \"$1 $2 $3\" = \"hook --harness opencode\" ] || exit 9\ncat > \""+out+"/$$.json\"\n")
	if err := os.Chmod(client, 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(dir, "node_modules", "@opencode", "plugin", "package.json"), `{"name":"@opencode/plugin","type":"module","exports":"./index.js"}`)
	write(t, filepath.Join(dir, "node_modules", "@opencode", "plugin", "index.js"), "export const Plugin = { define: (p) => p }\n")
	write(t, filepath.Join(dir, "orangebox.mjs"), renderPlugin(client))
	write(t, filepath.Join(dir, "drive.mjs"), `
import plugin from "./orangebox.mjs"
const hooks = {}
const events = []
let wake
const ctx = {
  location: { directory: "/work" },
  tool: { hook: async (n, f) => { hooks["tool." + n] = f } },
  session: { hook: async (n, f) => { hooks["session." + n] = f } },
  permission: { hook: async (n, f) => { hooks["permission." + n] = f } },
  event: { subscribe: ({ types }) => (async function* () {
    if (!types.includes("session.created")) throw new Error("types")
    for (;;) { while (events.length) yield events.shift(); await new Promise((r) => (wake = r)) }
  })() },
}
const emit = async (e) => { events.push(e); wake?.(); await new Promise((r) => setTimeout(r, 150)) }
if (plugin.id !== "orangebox") throw new Error("id")
const stop = await plugin.setup(ctx)
const call = { tool: "shell", codemode: false, sessionID: "s1", agent: "build", messageID: "m1", id: "c1", input: { command: "ls", big: 10n } }
await hooks["session.prompt"]({ sessionID: "s1", messageID: "m0", prompt: { text: "hi", files: [] }, delivery: "steer" })
await hooks["tool.execute.before"](call)
await hooks["tool.execute.after"]({ ...call, status: "completed", result: { output: { exitCode: 0 }, content: [] } })
await hooks["tool.execute.after"]({ ...call, id: "c2", tool: "cd", input: { path: "sub" }, status: "completed", result: { output: { cwd: "/work/sub" } } })
await hooks["tool.execute.before"]({ ...call, id: "c3" })
await hooks["tool.execute.after"]({ ...call, id: "c4", tool: "webfetch", status: "error", error: { message: "no route" } })
await hooks["permission.evaluate"]({ sessionID: "s1", action: "read", resources: ["a"], effect: "allow" })
await hooks["permission.evaluate"]({ sessionID: "s1", action: "shell", resources: ["rm -rf x"], source: { type: "tool", id: "c5" }, effect: "ask" })
await emit({ type: "session.created", data: { sessionID: "s2", parentID: "s1", agent: "general", title: "sub", location: { directory: "/work" } } })
await emit({ type: "session.created", data: { sessionID: "s9", location: { directory: "/elsewhere" } } })
await hooks["tool.execute.before"]({ ...call, sessionID: "s2", agent: "general", id: "c6", codemode: true })
await emit({ type: "session.execution.succeeded", data: { sessionID: "s1" } })
await emit({ type: "session.execution.succeeded", data: { sessionID: "s9" } })
// A hook given nothing it expects must not throw into OpenCode.
await hooks["tool.execute.before"](undefined)
await hooks["tool.execute.after"]({})
const cyc = {}; cyc.self = cyc
await hooks["tool.execute.before"]({ ...call, id: "c7", input: cyc })
stop()
process.exit(0)
`)
	cmd := exec.CommandContext(t.Context(), node, "drive.mjs")
	cmd.Dir = dir
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the plugin failed: %v\n%s", err, b)
	}
	// The clients of the two stream events are not awaited by anything.
	var got []map[string]any
	deadline := time.Now().Add(5 * time.Second)
	for {
		got = got[:0]
		files, _ := filepath.Glob(filepath.Join(out, "*.json"))
		for _, f := range files {
			var m map[string]any
			if err := json.Unmarshal([]byte(read(t, f)), &m); err == nil {
				got = append(got, m)
			}
		}
		if len(got) >= 12 || time.Now().After(deadline) {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	find := func(hook, id string) map[string]any {
		t.Helper()
		for _, m := range got {
			if m["hook_event_name"] == hook && (id == "" || m["tool_use_id"] == id || m["session_id"] == id) {
				return m
			}
		}
		t.Fatalf("no %s %s among %d payloads: %v", hook, id, len(got), got)
		return nil
	}
	if len(got) != 12 {
		t.Fatalf("%d payloads, want 12: %v", len(got), got)
	}
	if m := find("session.prompt", ""); m["prompt"] != "hi" || m["session_id"] != "s1" || m["cwd"] != "/work" {
		t.Errorf("prompt: %v", m)
	}
	if m := find("tool.execute.before", "c1"); m["tool_name"] != "shell" || m["cwd"] != "/work" || m["agent_id"] != nil ||
		m["tool_input"].(map[string]any)["big"] != "10" {
		t.Errorf("tool call: %v", m)
	}
	if m := find("tool.execute.after", "c1"); m["status"] != "completed" || m["tool_response"].(map[string]any)["exitCode"] != float64(0) {
		t.Errorf("tool result: %v", m)
	}
	// After cd the session's commands run in the new directory.
	if m := find("tool.execute.before", "c3"); m["cwd"] != "/work/sub" {
		t.Errorf("tool call after cd: %v", m)
	}
	if m := find("tool.execute.after", "c4"); m["status"] != "error" || m["error"] != "no route" {
		t.Errorf("tool failure: %v", m)
	}
	if m := find("permission.evaluate", "c5"); m["effect"] != "ask" || m["tool_name"] != "shell" {
		t.Errorf("permission: %v", m)
	}
	if m := find("session.created", "s2"); m["parent_session_id"] != "s1" || m["agent_type"] != "general" {
		t.Errorf("subagent session: %v", m)
	}
	if m := find("tool.execute.before", "c6"); m["parent_session_id"] != "s1" || m["agent_id"] != "general" || m["codemode"] != true {
		t.Errorf("subagent tool call: %v", m)
	}
	if m := find("session.execution.succeeded", "s1"); m["cwd"] != "/work/sub" {
		t.Errorf("end of turn: %v", m)
	}
	if m := find("tool.execute.before", "c7"); m["unencodable"] != true || m["tool_name"] != "shell" || m["tool_input"] != nil {
		t.Errorf("an input that is no JSON: %v", m)
	}
	// Another location's sessions are another plugin instance's.
	for _, m := range got {
		if m["session_id"] == "s9" {
			t.Errorf("a session of another location was sent: %v", m)
		}
	}
}

// binLine is the line of an installed plugin that names the hook client bin.
func binLine(bin string) string {
	quoted, _ := json.Marshal(bin)
	return "const BIN = " + string(quoted)
}
