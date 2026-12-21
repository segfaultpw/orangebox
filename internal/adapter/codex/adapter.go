// Package codex adapts the hook payloads of the OpenAI Codex CLI. Field
// names follow the input schemas in codex-rs/hooks/schema/generated of
// https://github.com/openai/codex, read at rust-v0.178.0.
package codex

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
const Name = "codex"

func init() {
	event.Register(Adapter{})
}

// PreModelRequest and PostModelRequest fire for every request to the
// model and carry no tool call, and PostCompact and Interrupt add nothing
// a recorder needs, so none of them is registered.
var eventNames = map[string]string{
	"SessionStart":      event.SessionStart,
	"SessionEnd":        event.SessionEnd,
	"UserPromptSubmit":  event.Prompt,
	"PreToolUse":        event.ToolPre,
	"PostToolUse":       event.ToolPost,
	"PermissionRequest": event.PermissionRequest,
	"SubagentStart":     event.SubagentStart,
	"SubagentStop":      event.SubagentStop,
	"Stop":              event.Stop,
	"PreCompact":        event.Compact,
}

// HookEvents returns the names of the Codex hook events the recorder is
// registered on, sorted.
func HookEvents() []string {
	names := make([]string, 0, len(eventNames))
	for name := range eventNames {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// Adapter implements event.Adapter for the Codex CLI.
type Adapter struct{}

// Name implements event.Adapter.
func (Adapter) Name() string { return Name }

// Trim implements event.Adapter.
func (Adapter) Trim(raw json.RawMessage, c event.Caps) json.RawMessage {
	return adapter.Trim(raw, c)
}

// Normalize implements event.Adapter. A payload with a missing or unknown
// hook_event_name still yields an event, with Event set to "other". A field
// of an unexpected type is treated as absent rather than failing the
// payload.
func (Adapter) Normalize(raw json.RawMessage) (event.Event, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return event.Event{}, fmt.Errorf("codex: %w", err)
	}
	if top == nil {
		return event.Event{}, errors.New("codex: payload is not a JSON object")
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
	if e.Event == event.Prompt {
		e.Content = adapter.Str(top, "prompt")
	}

	input := top["tool_input"]
	e.Strings, _ = event.StringLeaves(input)
	if e.ToolName == "" {
		return e, nil
	}
	in := adapter.Object(input)
	var cmdKey string
	switch {
	case e.ToolName == "Bash":
		e.ToolKind = event.KindShell
		e.Command, cmdKey = adapter.Str(in, "command"), "command"
	case e.ToolName == "apply_patch":
		// The patch arrives as the tool's command. It is no shell command,
		// so it is read as the files it writes and never as Command.
		p := adapter.ParsePatch(adapter.Str(in, "command"))
		e.ToolKind = event.KindFileEdit
		if p.OnlyAdds {
			e.ToolKind = event.KindFileWrite
		}
		e.Paths, e.Writes, e.Content = p.Paths, p.Writes, p.Content()
	case strings.HasPrefix(e.ToolName, "mcp__"):
		e.ToolKind = event.KindMCP
		cmdKey = adapter.GenericTool(&e, in)
	default:
		e.ToolKind = event.KindOther
		cmdKey = adapter.GenericTool(&e, in)
	}
	adapter.MarkCut(&e, top, cmdKey)
	return e, nil
}
