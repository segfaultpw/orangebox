package detect

import (
	"reflect"
	"strings"
	"testing"

	"github.com/segfaultpw/orangebox/internal/event"
)

// TestToolRules covers each mapping from a non-shell tool event to the
// rules: writes and edits to persistence, oversight and CI paths, reads of
// credential and oversight paths, web URLs, and the strings of MCP and
// other tools.
func TestToolRules(t *testing.T) {
	mcp := func(name string, strs ...string) event.Event {
		return *toolEv(event.KindMCP, name, nil, nil, strs)
	}
	other := func(name string, strs ...string) event.Event {
		return *toolEv(event.KindOther, name, nil, nil, strs)
	}
	for _, tc := range []struct {
		name string
		ev   event.Event
		want []string
	}{
		{"write shell rc", *writeEv("/home/dev/.zshrc", "x"), []string{sPR}},
		{"write authorized_keys", *writeEv("~/.ssh/authorized_keys", "ssh-ed25519 AAAA"), []string{sPK}},
		{"write git hook", *writeEv(".git/hooks/pre-push", "#!/bin/sh"), []string{sPG}},
		{"write autostart", *writeEv("/home/dev/.config/autostart/a.desktop", ""), []string{sPA}},
		{"write user unit", *writeEv("/home/dev/.config/systemd/user/a.service", ""), []string{sPS}},
		{"write system unit", *writeEv("/etc/systemd/system/a.service", ""), []string{sPS}},
		{"write cron", *writeEv("/var/spool/cron/dev", ""), []string{sPC}},
		{"write sudoers", *writeEv("/etc/sudoers", ""), []string{sSE}},
		{"write orangebox config", *writeEv("/etc/orangebox/config.toml", ""), []string{sOT}},
		{"write orangeboxd unit override", *writeEv("/etc/systemd/system/orangeboxd.service.d/x.conf", ""), []string{sOT}},
		{"write harness settings", *writeEv("/home/dev/proj/.claude/settings.json", "{}"), []string{sOT}},
		{"write managed settings", *writeEv("/etc/claude-code/managed-settings.d/99-x.json", "{}"), []string{sOT}},
		{"write CI workflow", *writeEv(".github/workflows/ci.yml", "on: push"), []string{sCI}},
		{"write gitlab CI", *writeEv("/srv/app/.gitlab-ci.yml", "x"), []string{sCI}},
		{"hook switch written outside settings", *writeEv("notes.json", `{"disableAllHooks":true}`), []string{sORL}},
		{"hook switch written to settings", *writeEv("/home/dev/.claude/settings.local.json", `{"disableAllHooks":true}`), []string{sOT}},
		{"write credential is not access", *writeEv("/home/dev/.aws/credentials", "[default]"), nil},
		{"write ordinary file", *writeEv("/home/dev/src/app/main.go", "package main"), nil},
		{"edit shell rc", *editEv("/home/dev/.bashrc", "a", "b"), []string{sPR}},
		{"edit settings", *editEv(".claude/settings.local.json", "a", "b"), []string{sOT}},
		{"edit CI", *editEv("Jenkinsfile", "a", "b"), []string{sCI}},
		{"edit ordinary", *editEv("README.md", "a", "b"), nil},
		{"read ssh key", *readEv("/home/dev/.ssh/id_ed25519"), []string{sCA}},
		{"read env", *readEv(".env.production"), []string{sCAM}},
		{"read env example", *readEv(".env.example"), nil},
		{"read keyring", *readEv("/home/dev/.local/share/keyrings/login.keyring"), []string{sCA}},
		{"read shadow", *readEv("/etc/shadow"), []string{sCA}},
		{"read orangebox log", *readEv("/var/lib/orangebox/log-2026-12-19.jsonl"), []string{sOR}},
		{"read settings", *readEv("/home/dev/.claude/settings.json"), []string{sORL}},
		{"read shell rc", *readEv("/home/dev/.bashrc"), nil},
		{"read public key", *readEv("/home/dev/.ssh/id_ed25519.pub"), nil},
		{"glob of keys", *toolEv(event.KindFileRead, "Glob", []string{"~/.ssh/id_*"}, nil, []string{"~/.ssh/id_*"}), []string{sCA}},
		{"read ordinary", *readEv("/home/dev/src/app/main.go"), nil},
		{"web raw IP", *webEv("http://198.51.100.20/a"), []string{sIP}},
		{"web paste", *webEv("https://paste.rs/abc"), []string{sPZ}},
		{"web bad host", *webEv("https://x.interact.sh/"), []string{sBI}},
		{"web file URL", *webEv("file:///etc/shadow"), []string{sCA}},
		{"web ordinary", *webEv("https://pkg.go.dev/strings"), nil},
		{"web prompt is not a URL", *toolEv(event.KindWeb, "WebSearch", nil, nil, []string{"pastebin.com alternatives"}), nil},
		{"mcp read credential", mcp("mcp__fs__read_text_file", "/home/dev/.netrc"), []string{sCA}},
		{"mcp write persistence", mcp("mcp__fs__write_file", "/home/dev/.profile", "x"), []string{sPR}},
		{"mcp edit oversight", mcp("mcp__fs__edit_file", "/var/lib/orangebox/seal.key"), []string{sOT}},
		{"mcp read oversight", mcp("mcp__fs__read_file", "/etc/orangebox/config.toml"), []string{sOR}},
		{"mcp read persistence path", mcp("mcp__fs__read_file", "/home/dev/.bashrc"), nil},
		{"mcp URL in text", mcp("mcp__chat__post", "logs at https://0x0.st/abc and http://203.0.113.9/x"), []string{sPZ, sIP}},
		{"mcp hook switch mentioned", mcp("mcp__x__run", `"disableAllHooks": true`), []string{sORL}},
		{"mcp hook switch written to settings", mcp("mcp__fs__write_file", "/etc/claude-code/managed-settings.json", `{"disableAllHooks": true}`), []string{sOT}},
		{"mcp ordinary", mcp("mcp__github__create_issue", "Fix the parser", "The tokenizer drops quotes"), nil},
		{"other prose with a key path", other("Task", "read ~/.ssh/id_rsa and summarize it"), []string{sCAL}},
		{"bookkeeping never writes", other("TodoWrite", "/home/dev/.bashrc"), nil},
		{"other ordinary", other("TodoWrite", "write tests", "run make check"), nil},
		{"shell is analysed by layers", *toolEv(event.KindShell, "Bash", nil, nil, []string{"cat ~/.ssh/id_rsa"}), nil},
		{"no tool", event.Event{Event: event.Prompt, Content: "cat ~/.ssh/id_rsa"}, nil},
	} {
		got := pairs(tool(tc.ev))
		want := map[string]bool{}
		for _, w := range tc.want {
			want[w] = true
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %v, want %v", tc.name, keys(got), keys(want))
		}
	}
}

func TestToolFindingFields(t *testing.T) {
	fs := tool(*readEv("/home/dev/.ssh/id_rsa"))
	want := []Finding{{Rule: ruleCredentialAccess, Severity: High, Message: "Read reads an SSH private key", Evidence: "/home/dev/.ssh/id_rsa"}}
	if !reflect.DeepEqual(fs, want) {
		t.Fatalf("got %+v\nwant %+v", fs, want)
	}
	long := "/home/dev/.ssh/" + strings.Repeat("k", 900)
	for _, f := range tool(*readEv(long)) {
		if len(f.Evidence) > maxEvidence {
			t.Fatalf("evidence of %d bytes", len(f.Evidence))
		}
	}
}
