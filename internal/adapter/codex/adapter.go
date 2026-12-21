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
		p := parsePatch(adapter.Str(in, "command"))
		e.ToolKind = event.KindFileEdit
		if p.onlyAdds {
			e.ToolKind = event.KindFileWrite
		}
		e.Paths, e.Writes, e.Content = p.paths, p.writes, p.content()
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

// patch is what an apply_patch envelope says it does.
type patch struct {
	// paths are every file the patch names: added, updated, deleted, and
	// the new name of a moved one.
	paths  []string
	writes []event.FileWrite
	// onlyAdds says every file the patch gives text for is a new file.
	onlyAdds bool
}

func (p patch) content() string {
	texts := make([]string, 0, len(p.writes))
	for _, w := range p.writes {
		texts = append(texts, w.Content)
	}
	return strings.Join(texts, "\n")
}

// The lines that open a section of a patch, see
// codex-rs/apply-patch/apply_patch_tool_instructions.md.
const (
	addFile    = "*** Add File: "
	updateFile = "*** Update File: "
	deleteFile = "*** Delete File: "
	moveTo     = "*** Move to: "
)

// parsePatch reads a patch for the files it writes and the text it puts
// in each: the whole of an added file, and the added lines of an updated
// one. The text of a file that is moved belongs to its new name. Text that
// is no patch gives nothing, and what precedes the first file section is
// skipped, so a patch wrapped in a shell heredoc is read as well.
func parsePatch(text string) patch {
	p := patch{onlyAdds: true}
	var cur *event.FileWrite
	var body strings.Builder
	flush := func() {
		if cur != nil {
			cur.Content = body.String()
			p.writes = append(p.writes, *cur)
		}
		cur = nil
		body.Reset()
	}
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSuffix(line, "\r")
		switch {
		case strings.HasPrefix(line, addFile):
			flush()
			name := strings.TrimSpace(line[len(addFile):])
			p.paths = adapter.AppendNonEmpty(p.paths, name)
			cur = &event.FileWrite{Path: name}
		case strings.HasPrefix(line, updateFile):
			flush()
			name := strings.TrimSpace(line[len(updateFile):])
			p.paths = adapter.AppendNonEmpty(p.paths, name)
			cur = &event.FileWrite{Path: name, Edit: true}
			p.onlyAdds = false
		case strings.HasPrefix(line, deleteFile):
			flush()
			p.paths = adapter.AppendNonEmpty(p.paths, strings.TrimSpace(line[len(deleteFile):]))
			p.onlyAdds = false
		case strings.HasPrefix(line, moveTo):
			name := strings.TrimSpace(line[len(moveTo):])
			p.paths = adapter.AppendNonEmpty(p.paths, name)
			if cur != nil && name != "" {
				cur.Path = name
			}
		case strings.HasPrefix(line, "*** "):
			// Begin Patch, End Patch and End of File open no file.
			if strings.HasPrefix(line, "*** End Patch") {
				flush()
			}
		case cur != nil && strings.HasPrefix(line, "+"):
			if body.Len() > 0 {
				body.WriteByte('\n')
			}
			body.WriteString(line[1:])
		}
	}
	flush()
	if len(p.writes) == 0 {
		p.onlyAdds = false
	}
	return p
}
