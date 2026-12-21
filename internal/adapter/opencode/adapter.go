// Package opencode adapts the events of OpenCode. OpenCode runs no hook
// commands: it loads plugins, and the recorder's plugin
// (internal/harness/opencode_plugin.js) builds the payloads this package
// reads, from the plugin hooks and events of OpenCode 2.5.1. The names of
// the tools and of their inputs are those of packages/core/src/tool/plugin
// of https://github.com/anomalyco/opencode at v2.5.1.
package opencode

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"slices"

	"github.com/segfaultpw/orangebox/internal/adapter"
	"github.com/segfaultpw/orangebox/internal/event"
)

// Name is the harness name carried in the envelope and in every Event.
const Name = "opencode"

func init() {
	event.Register(Adapter{})
}

// The names the plugin gives its events: those of the plugin hook or of
// the server event each comes from.
const (
	sessionCreated = "session.created"
	toolAfter      = "tool.execute.after"
	permission     = "permission.evaluate"
)

var eventNames = map[string]string{
	sessionCreated:                  event.SessionStart,
	"session.prompt":                event.Prompt,
	"tool.execute.before":           event.ToolPre,
	toolAfter:                       event.ToolPost,
	permission:                      event.PermissionRequest,
	"session.execution.succeeded":   event.Stop,
	"session.execution.failed":      event.Stop,
	"session.execution.interrupted": event.Stop,
	"session.compaction.started":    event.Compact,
}

// HookEvents returns the names of the events the recorder's plugin sends,
// sorted.
func HookEvents() []string {
	names := make([]string, 0, len(eventNames))
	for name := range eventNames {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// Adapter implements event.Adapter for OpenCode.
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
		return event.Event{}, fmt.Errorf("opencode: %w", err)
	}
	if top == nil {
		return event.Event{}, errors.New("opencode: payload is not a JSON object")
	}

	hook := adapter.Str(top, "hook_event_name")
	e := event.Event{
		Harness:   Name,
		Event:     event.Other,
		SessionID: adapter.Str(top, "session_id"),
		AgentID:   adapter.Str(top, "agent_id"),
		ToolName:  adapter.Str(top, "tool_name"),
		ToolUseID: adapter.Str(top, "tool_use_id"),
		CWD:       adapter.Str(top, "cwd"),
	}
	if name, ok := eventNames[hook]; ok {
		e.Event = name
	}
	_, e.Reduced = event.ReductionOf(top)
	switch {
	case hook == sessionCreated && adapter.Str(top, "parent_session_id") != "":
		// The session a subagent tool starts is a session of its own, with
		// the one that started it as its parent.
		e.Event = event.SubagentStart
	case hook == toolAfter && adapter.Str(top, "status") == "error":
		e.Event = event.ToolError
	case hook == permission:
		if adapter.Str(top, "effect") == "deny" {
			e.Event = event.PermissionDenied
		}
		// The action asked about is on record, and analysed, as the tool
		// call it belongs to; this entry says what was decided.
		return e, nil
	case e.Event == event.Prompt:
		e.Content = adapter.Str(top, "prompt")
	}

	input := top["tool_input"]
	e.Strings, _ = event.StringLeaves(input)
	if e.ToolName == "" {
		return e, nil
	}
	e.ToolKind = toolKind(e.ToolName)

	in := adapter.Object(input)
	var cmdKey string
	switch e.ToolName {
	case "shell":
		e.Command, cmdKey = adapter.Str(in, "command"), "command"
		// The command runs in workdir, which is given from the session's
		// directory, and its relative paths are read from there.
		if dir := adapter.Str(in, "workdir"); dir != "" {
			if !path.IsAbs(dir) && e.CWD != "" {
				dir = path.Join(e.CWD, dir)
			}
			if path.IsAbs(dir) {
				e.CWD = path.Clean(dir)
			}
		}
	case "write":
		e.Paths = adapter.AppendNonEmpty(e.Paths, adapter.Str(in, "path"))
		e.Content = adapter.Str(in, "content")
	case "edit":
		e.Paths = adapter.AppendNonEmpty(e.Paths, adapter.Str(in, "path"))
		e.Content = adapter.Str(in, "newString")
	case "patch":
		p := adapter.ParsePatch(adapter.Str(in, "patchText"))
		if p.OnlyAdds {
			e.ToolKind = event.KindFileWrite
		}
		e.Paths, e.Writes, e.Content = p.Paths, p.Writes, p.Content()
	case "read":
		e.Paths = adapter.AppendNonEmpty(e.Paths, adapter.Str(in, "path"))
	case "glob":
		e.Paths = adapter.AppendNonEmpty(adapter.AppendNonEmpty(e.Paths, adapter.Str(in, "path")), adapter.Str(in, "pattern"))
	case "grep":
		e.Paths = adapter.AppendNonEmpty(e.Paths, adapter.Str(in, "path"))
	case "webfetch":
		e.URLs = adapter.AppendNonEmpty(e.URLs, adapter.Str(in, "url"))
	}
	if e.ToolKind == event.KindOther {
		cmdKey = adapter.GenericTool(&e, in)
	}
	adapter.MarkCut(&e, top, cmdKey)
	return e, nil
}

// toolKind sorts the built-in tools. Every other tool, those of an MCP
// server and of a plugin included, is read as a tool of unknown shape: for
// a shell command and a file among its inputs.
func toolKind(name string) string {
	switch name {
	case "shell":
		return event.KindShell
	case "write":
		return event.KindFileWrite
	case "edit", "patch":
		return event.KindFileEdit
	case "read", "glob", "grep":
		return event.KindFileRead
	case "webfetch", "websearch":
		return event.KindWeb
	}
	return event.KindOther
}
