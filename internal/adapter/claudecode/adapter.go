// Package claudecode adapts Claude Code hook payloads. Field names follow
// https://code.claude.com/docs/en/hooks.md.
package claudecode

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/segfaultpw/orangebox/internal/event"
)

// Name is the harness name carried in the envelope and in every Event.
const Name = "claude-code"

func init() {
	event.Register(Adapter{})
}

// A command that a skill or a slash command injects while it loads runs
// without a tool call: PreToolUse does not fire for it, and
// PreSkillShellCommand, which carries the same tool_name and tool_input,
// is the only event that shows it.
var eventNames = map[string]string{
	"SessionStart":         event.SessionStart,
	"SessionEnd":           event.SessionEnd,
	"UserPromptSubmit":     event.Prompt,
	"PreToolUse":           event.ToolPre,
	"PreSkillShellCommand": event.ToolPre,
	"PostToolUse":          event.ToolPost,
	"PostToolUseFailure":   event.ToolError,
	"PermissionRequest":    event.PermissionRequest,
	"PermissionDenied":     event.PermissionDenied,
	"SubagentStart":        event.SubagentStart,
	"SubagentStop":         event.SubagentStop,
	"ConfigChange":         event.ConfigChange,
	"Stop":                 event.Stop,
	"PreCompact":           event.Compact,
}

// HookEvents returns the names of the Claude Code hook events the recorder
// is registered on, sorted.
func HookEvents() []string {
	names := make([]string, 0, len(eventNames))
	for name := range eventNames {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// Adapter implements event.Adapter for Claude Code.
type Adapter struct{}

// Name implements event.Adapter.
func (Adapter) Name() string { return Name }

// Normalize implements event.Adapter. A payload with a missing or unknown
// hook_event_name still yields an event, with Event set to "other". A field of
// an unexpected type is treated as absent rather than failing the payload.
func (Adapter) Normalize(raw json.RawMessage) (event.Event, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return event.Event{}, fmt.Errorf("claudecode: %w", err)
	}
	if top == nil {
		return event.Event{}, errors.New("claudecode: payload is not a JSON object")
	}

	e := event.Event{
		Harness:        Name,
		Event:          event.Other,
		SessionID:      str(top, "session_id"),
		AgentID:        str(top, "agent_id"),
		ToolName:       str(top, "tool_name"),
		ToolUseID:      str(top, "tool_use_id"),
		CWD:            str(top, "cwd"),
		PermissionMode: str(top, "permission_mode"),
	}
	if name, ok := eventNames[str(top, "hook_event_name")]; ok {
		e.Event = name
	}
	_, e.Reduced = event.ReductionOf(top)

	switch e.Event {
	case event.Prompt:
		e.Content = str(top, "prompt")
	case event.ConfigChange:
		e.Paths = appendNonEmpty(e.Paths, str(top, "file_path"))
	}

	input := top["tool_input"]
	e.Strings, _ = event.StringLeaves(input)
	if e.ToolName == "" {
		return e, nil
	}
	e.ToolKind = toolKind(e.ToolName)

	in := object(input)
	// cmdKey is the member of tool_input the command came from.
	var cmdKey string
	switch e.ToolName {
	case "Bash", "PowerShell":
		e.Command, cmdKey = str(in, "command"), "command"
	case "Write":
		e.Paths = appendNonEmpty(e.Paths, str(in, "file_path"))
		e.Content = str(in, "content")
	case "Edit":
		e.Paths = appendNonEmpty(e.Paths, str(in, "file_path"))
		e.Content = str(in, "new_string")
	case "MultiEdit":
		e.Paths = appendNonEmpty(e.Paths, str(in, "file_path"))
		e.Content = strings.Join(newStrings(in["edits"]), "\n")
	case "Read":
		e.Paths = appendNonEmpty(e.Paths, str(in, "file_path"))
	case "NotebookEdit":
		e.Paths = appendNonEmpty(e.Paths, str(in, "notebook_path"))
		e.Content = str(in, "new_source")
	case "Glob":
		e.Paths = appendNonEmpty(appendNonEmpty(e.Paths, str(in, "path")), str(in, "pattern"))
	case "Grep":
		e.Paths = appendNonEmpty(e.Paths, str(in, "path"))
	case "WebFetch":
		e.URLs = appendNonEmpty(e.URLs, str(in, "url"))
	}
	if e.ToolKind == event.KindMCP || e.ToolKind == event.KindOther {
		e.Command, cmdKey = shellField(in)
		// A tool that is given a file and its content names them in fields
		// of its own; both must be there for either to count.
		if p, c := firstField(in, pathFields), firstField(in, contentFields); p != "" && c != "" {
			e.Paths, e.Content = appendNonEmpty(e.Paths, p), c
		}
	}
	if r, ok := event.ReductionOf(top); ok && e.Command != "" {
		if c, ok := r.CutAt("/tool_input/" + event.PointerToken(cmdKey)); ok {
			e.CommandTruncated, e.CommandBytes = true, c.Bytes
		}
	}
	return e, nil
}

// pathFields and contentFields are the names MCP and unknown tools give
// the file they write and the text they write to it.
var (
	pathFields    = []string{"file_path", "path", "filepath", "filename", "file", "target_file"}
	contentFields = []string{"content", "contents", "text", "new_string", "new_text", "data", "file_text"}
)

func firstField(in map[string]json.RawMessage, keys []string) string {
	for _, k := range keys {
		if v := str(in, k); v != "" {
			return v
		}
	}
	return ""
}

// newStrings is the new_string of every edit of a MultiEdit, in order.
func newStrings(raw json.RawMessage) []string {
	var edits []map[string]json.RawMessage
	if json.Unmarshal(raw, &edits) != nil {
		return nil
	}
	out := make([]string, 0, len(edits))
	for _, e := range edits {
		out = append(out, str(e, "new_string"))
	}
	return out
}

// shellField finds a shell command among the inputs of an MCP or unknown
// tool: a command, cmd, script or shell field, or code whose language is a
// shell. Such a tool runs commands outside the Bash tool, and they must
// not escape the shell analysis.
//
// The usual shape of a tool that starts a process is a program and a list
// of arguments, {"command":"bash","args":["-c","curl ... | sh"]}, or the
// whole list in the command field. The list is joined into one command
// line, each word quoted for a shell, so that the analysis reads what the
// program is given and not its name alone.
func shellField(in map[string]json.RawMessage) (command, key string) {
	for _, k := range []string{"command", "cmd", "script", "shell", "commandLine", "command_line", "shell_command"} {
		v := str(in, k)
		if v == "" {
			if words := strs(in, k); len(words) > 0 {
				return joinWords("", words), k
			}
			continue
		}
		for _, a := range []string{"args", "argv", "arguments"} {
			if words := strs(in, a); len(words) > 0 {
				return joinWords(v, words), k
			}
		}
		return v, k
	}
	switch strings.ToLower(str(in, "language")) {
	case "sh", "bash", "shell", "zsh":
		return str(in, "code"), "code"
	}
	return "", ""
}

func toolKind(name string) string {
	switch name {
	case "Bash", "PowerShell":
		return event.KindShell
	case "Write", "NotebookEdit":
		return event.KindFileWrite
	case "Edit", "MultiEdit":
		return event.KindFileEdit
	case "Read", "Glob", "Grep":
		return event.KindFileRead
	case "WebFetch", "WebSearch":
		return event.KindWeb
	}
	if strings.HasPrefix(name, "mcp__") {
		return event.KindMCP
	}
	return event.KindOther
}

// object returns the members of a JSON object, or nil for anything else.
func object(raw json.RawMessage) map[string]json.RawMessage {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return m
}

func str(m map[string]json.RawMessage, key string) string {
	var s string
	if err := json.Unmarshal(m[key], &s); err != nil {
		return ""
	}
	return s
}

// strs returns the member key when it is a list of strings, and nil for
// anything else.
func strs(m map[string]json.RawMessage, key string) []string {
	var list []string
	if err := json.Unmarshal(m[key], &list); err != nil {
		return nil
	}
	return list
}

// joinWords writes a command line of lead, which is given as it is, and
// words, each quoted so that a shell reads it as one word.
func joinWords(lead string, words []string) string {
	var sb strings.Builder
	sb.WriteString(lead)
	for _, w := range words {
		if sb.Len() > 0 {
			sb.WriteByte(' ')
		}
		if w != "" && strings.IndexFunc(w, needsQuote) < 0 {
			sb.WriteString(w)
			continue
		}
		sb.WriteByte('\'')
		sb.WriteString(strings.ReplaceAll(w, "'", `'\''`))
		sb.WriteByte('\'')
	}
	return sb.String()
}

func needsQuote(r rune) bool {
	switch {
	case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		return false
	}
	return !strings.ContainsRune("_@%+=:,./-", r)
}

func appendNonEmpty(list []string, s string) []string {
	if s == "" {
		return list
	}
	return append(list, s)
}
