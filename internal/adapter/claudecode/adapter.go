// Package claudecode adapts Claude Code hook payloads. Field names follow
// https://code.claude.com/docs/en/hooks.md.
package claudecode

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/segfaultpw/orangebox/internal/adapter"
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
		SessionID:      adapter.Str(top, "session_id"),
		AgentID:        adapter.Str(top, "agent_id"),
		ToolName:       adapter.Str(top, "tool_name"),
		ToolUseID:      adapter.Str(top, "tool_use_id"),
		CWD:            adapter.Str(top, "cwd"),
		PermissionMode: adapter.Str(top, "permission_mode"),
	}
	if name, ok := eventNames[adapter.Str(top, "hook_event_name")]; ok {
		e.Event = name
	}
	_, e.Reduced = event.ReductionOf(top)

	switch e.Event {
	case event.Prompt:
		e.Content = adapter.Str(top, "prompt")
	case event.ConfigChange:
		e.Paths = adapter.AppendNonEmpty(e.Paths, adapter.Str(top, "file_path"))
	}

	input := top["tool_input"]
	e.Strings, _ = event.StringLeaves(input)
	if e.ToolName == "" {
		return e, nil
	}
	e.ToolKind = toolKind(e.ToolName)

	in := adapter.Object(input)
	// cmdKey is the member of tool_input the command came from.
	var cmdKey string
	switch e.ToolName {
	case "Bash", "PowerShell":
		e.Command, cmdKey = adapter.Str(in, "command"), "command"
	case "Write":
		e.Paths = adapter.AppendNonEmpty(e.Paths, adapter.Str(in, "file_path"))
		e.Content = adapter.Str(in, "content")
	case "Edit":
		e.Paths = adapter.AppendNonEmpty(e.Paths, adapter.Str(in, "file_path"))
		e.Content = adapter.Str(in, "new_string")
	case "MultiEdit":
		e.Paths = adapter.AppendNonEmpty(e.Paths, adapter.Str(in, "file_path"))
		e.Content = strings.Join(newStrings(in["edits"]), "\n")
	case "Read":
		e.Paths = adapter.AppendNonEmpty(e.Paths, adapter.Str(in, "file_path"))
	case "NotebookEdit":
		e.Paths = adapter.AppendNonEmpty(e.Paths, adapter.Str(in, "notebook_path"))
		e.Content = adapter.Str(in, "new_source")
	case "Glob":
		e.Paths = adapter.AppendNonEmpty(adapter.AppendNonEmpty(e.Paths, adapter.Str(in, "path")), adapter.Str(in, "pattern"))
	case "Grep":
		e.Paths = adapter.AppendNonEmpty(e.Paths, adapter.Str(in, "path"))
	case "WebFetch":
		e.URLs = adapter.AppendNonEmpty(e.URLs, adapter.Str(in, "url"))
	}
	if e.ToolKind == event.KindMCP || e.ToolKind == event.KindOther {
		cmdKey = adapter.GenericTool(&e, in)
	}
	adapter.MarkCut(&e, top, cmdKey)
	return e, nil
}

// newStrings is the new_string of every edit of a MultiEdit, in order.
func newStrings(raw json.RawMessage) []string {
	var edits []map[string]json.RawMessage
	if json.Unmarshal(raw, &edits) != nil {
		return nil
	}
	out := make([]string, 0, len(edits))
	for _, e := range edits {
		out = append(out, adapter.Str(e, "new_string"))
	}
	return out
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
