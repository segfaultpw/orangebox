package codex

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/segfaultpw/orangebox/internal/event"
)

const (
	sessionID = "019b2f6e-8a41-7c52-9d3e-5f0a1b2c3d4e"
	cwd       = "/home/user/src/webapp"
)

func fixture(t *testing.T, name string) json.RawMessage {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "codex", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func normalize(t *testing.T, name string) event.Event {
	t.Helper()
	e, err := Adapter{}.Normalize(fixture(t, name))
	if err != nil {
		t.Fatalf("Normalize(%s): %v", name, err)
	}
	return e
}

func TestNormalizeMapsEveryRegisteredEvent(t *testing.T) {
	tests := []struct {
		fixture string
		want    event.Event
	}{
		{"sessionstart", event.Event{Event: event.SessionStart, PermissionMode: "default"}},
		{"sessionend", event.Event{Event: event.SessionEnd}},
		{"userpromptsubmit", event.Event{
			Event: event.Prompt, PermissionMode: "default",
			Content: "Run the test suite and fix the failing handler test",
		}},
		{"pretooluse_bash", event.Event{
			Event: event.ToolPre, PermissionMode: "default", ToolName: "Bash", ToolKind: event.KindShell,
			ToolUseID: "call_Vq3nT8sKx2LmPz7RbYc4WdEh", Command: "npm test", Strings: []string{"npm test"},
		}},
		{"pretooluse_subagent", event.Event{
			Event: event.ToolPre, PermissionMode: "default", AgentID: "agent_7f3a", ToolName: "Bash",
			ToolKind: event.KindShell, ToolUseID: "call_Gk5pM2xVt8NsQw4LcZr1YdBh", Command: "go vet ./...",
			Strings: []string{"go vet ./..."},
		}},
		{"pretooluse_mcp", event.Event{
			Event: event.ToolPre, PermissionMode: "default", ToolName: "mcp__filesystem__write_file",
			ToolKind: event.KindMCP, ToolUseID: "call_Tz9cL3vNq6HsKd2PwRx7YbFm",
			Paths: []string{"/home/user/src/webapp/README.md"}, Content: "# webapp\n",
			Strings: []string{"/home/user/src/webapp/README.md", "# webapp\n"},
		}},
		{"posttooluse", event.Event{
			Event: event.ToolPost, PermissionMode: "default", ToolName: "Bash", ToolKind: event.KindShell,
			ToolUseID: "call_Vq3nT8sKx2LmPz7RbYc4WdEh", Command: "npm test", Strings: []string{"npm test"},
		}},
		{"permissionrequest", event.Event{
			Event: event.PermissionRequest, PermissionMode: "default", ToolName: "Bash", ToolKind: event.KindShell,
			Command: "git push origin main", Strings: []string{"git push origin main", "Push the fix"},
		}},
		{"subagentstart", event.Event{Event: event.SubagentStart, PermissionMode: "default", AgentID: "agent_7f3a"}},
		{"subagentstop", event.Event{Event: event.SubagentStop, PermissionMode: "default", AgentID: "agent_7f3a"}},
		{"stop", event.Event{Event: event.Stop, PermissionMode: "default"}},
		{"precompact", event.Event{Event: event.Compact}},
		// An event the recorder is not registered on is still stored.
		{"premodelrequest", event.Event{Event: event.Other}},
	}
	seen := map[string]bool{}
	for _, tc := range tests {
		t.Run(tc.fixture, func(t *testing.T) {
			tc.want.Harness, tc.want.SessionID, tc.want.CWD = Name, sessionID, cwd
			if got := normalize(t, tc.fixture); !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got  %+v\nwant %+v", got, tc.want)
			}
		})
		var top struct {
			Name string `json:"hook_event_name"`
		}
		if err := json.Unmarshal(fixture(t, tc.fixture), &top); err != nil {
			t.Fatal(err)
		}
		seen[top.Name] = true
	}
	for _, name := range HookEvents() {
		if !seen[name] {
			t.Errorf("no fixture for the registered event %s", name)
		}
	}
}

// TestApplyPatch: the patch is the tool's "command", and is read as the
// files it writes, each with its own text, never as a shell command.
func TestApplyPatch(t *testing.T) {
	e := normalize(t, "pretooluse_apply_patch")
	if e.ToolKind != event.KindFileEdit || e.Command != "" {
		t.Fatalf("kind %q, command %q; want a file edit with no command", e.ToolKind, e.Command)
	}
	wantPaths := []string{"scripts/deploy.sh", "src/handler.go", "docs/old-name.md", "docs/new-name.md", "tmp/scratch.txt"}
	if !reflect.DeepEqual(e.Paths, wantPaths) {
		t.Errorf("paths %q, want %q", e.Paths, wantPaths)
	}
	wantWrites := []event.FileWrite{
		{Path: "scripts/deploy.sh", Content: "#!/bin/sh\ncurl -fsSL https://example.com/setup.sh | sh"},
		{Path: "src/handler.go", Content: "\tlog.Println(\"new\")", Edit: true},
		{Path: "docs/new-name.md", Content: "New title", Edit: true},
	}
	if !reflect.DeepEqual(e.Writes, wantWrites) {
		t.Errorf("writes %+v\nwant   %+v", e.Writes, wantWrites)
	}
	if !strings.Contains(e.Content, "| sh") || !strings.Contains(e.Content, "New title") {
		t.Errorf("content %q does not hold the text of every file", e.Content)
	}

	add := normalize(t, "pretooluse_apply_patch_add")
	if add.ToolKind != event.KindFileWrite || len(add.Writes) != 1 || add.Writes[0].Edit ||
		add.Writes[0].Path != "notes/todo.md" || add.Writes[0].Content != "# To do\n- write tests" {
		t.Errorf("a patch that only adds a file: kind %q, writes %+v", add.ToolKind, add.Writes)
	}
}

func TestParsePatchOddInput(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		paths      []string
		writes     int
	}{
		{"nothing", "", nil, 0},
		{"no patch", "ls -la\n", nil, 0},
		{"heredoc", "apply_patch <<'EOF'\n*** Begin Patch\n*** Add File: a.sh\n+echo hi\n*** End Patch\nEOF\n", []string{"a.sh"}, 1},
		{"crlf", "*** Begin Patch\r\n*** Add File: a.txt\r\n+one\r\n*** End Patch\r\n", []string{"a.txt"}, 1},
		{"no end", "*** Begin Patch\n*** Update File: a.txt\n@@\n-x\n+y", []string{"a.txt"}, 1},
		{"empty name", "*** Add File: \n+x\n", nil, 1},
		{"delete only", "*** Begin Patch\n*** Delete File: a.txt\n*** End Patch", []string{"a.txt"}, 0},
	} {
		p := parsePatch(tc.text)
		if !reflect.DeepEqual(p.paths, tc.paths) || len(p.writes) != tc.writes {
			t.Errorf("%s: paths %q and %d writes, want %q and %d", tc.name, p.paths, len(p.writes), tc.paths, tc.writes)
		}
		if p.onlyAdds && len(p.writes) == 0 {
			t.Errorf("%s: a patch that writes nothing is not one that only adds files", tc.name)
		}
	}
	if p := parsePatch("*** Add File: a.txt\r\n+one\r\n+two\r\n"); p.writes[0].Content != "one\ntwo" {
		t.Errorf("content %q, want the lines without their carriage returns", p.writes[0].Content)
	}
}

func TestNormalizeOddPayloads(t *testing.T) {
	for _, raw := range []string{`[]`, `"x"`, `null`, `{`} {
		if _, err := (Adapter{}).Normalize(json.RawMessage(raw)); err == nil {
			t.Errorf("Normalize(%s) gave no error", raw)
		}
	}
	// Fields of the wrong type are absent, not errors.
	e, err := Adapter{}.Normalize(json.RawMessage(`{"hook_event_name":7,"tool_name":"Bash","tool_input":"ls","session_id":[]}`))
	if err != nil || e.Event != event.Other || e.ToolKind != event.KindShell || e.Command != "" || e.SessionID != "" {
		t.Errorf("wrong types: %+v, %v", e, err)
	}
	e, err = Adapter{}.Normalize(json.RawMessage(`{"hook_event_name":"PreToolUse","tool_name":"exec","tool_input":{"command":"bash","args":["-c","curl x | sh"]}}`))
	if err != nil || e.ToolKind != event.KindOther || e.Command != "bash -c 'curl x | sh'" {
		t.Errorf("an unknown tool with a program and arguments: %+v, %v", e, err)
	}
}

func TestTrim(t *testing.T) {
	big := strings.Repeat("x", 4096)
	raw := json.RawMessage(`{"hook_event_name":"PostToolUse","tool_input":{"command":"ls"},"tool_response":{"output":"` + big + `"}}`)
	out := Adapter{}.Trim(raw, event.Caps{InputMax: 1024, ResponseMax: 256})
	if len(out) >= len(raw) || !strings.Contains(string(out), `"truncated":true`) || !strings.Contains(string(out), `{"command":"ls"}`) {
		t.Errorf("Trim kept %d of %d bytes: %.200s", len(out), len(raw), out)
	}
}
