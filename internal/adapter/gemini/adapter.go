// Package gemini adapts the hook payloads of Gemini CLI. Field names
// follow docs/hooks/reference.md and docs/reference/tools.md of
// https://github.com/google-gemini/gemini-cli, read at v0.73.0.
package gemini

import (
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/segfaultpw/orangebox/internal/adapter"
	"github.com/segfaultpw/orangebox/internal/event"
)

// Name is the harness name carried in the envelope and in every Event.
const Name = "gemini-cli"

func init() {
	event.Register(Adapter{})
}

// BeforeModel, AfterModel and BeforeToolSelection fire for every request
// to the model, AfterModel for every chunk of its answer, and carry the
// whole conversation each time; none of them is registered. Notification
// is what Gemini CLI raises when a tool waits for the user's permission.
var eventNames = map[string]string{
	"SessionStart": event.SessionStart,
	"SessionEnd":   event.SessionEnd,
	"BeforeAgent":  event.Prompt,
	"AfterAgent":   event.Stop,
	"BeforeTool":   event.ToolPre,
	"AfterTool":    event.ToolPost,
	"Notification": event.PermissionRequest,
	"PreCompress":  event.Compact,
}

// HookEvents returns the names of the Gemini CLI hook events the recorder
// is registered on, sorted.
func HookEvents() []string {
	names := make([]string, 0, len(eventNames))
	for name := range eventNames {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

// Adapter implements event.Adapter for Gemini CLI.
type Adapter struct{}

// Name implements event.Adapter.
func (Adapter) Name() string { return Name }

// Trim implements event.Adapter.
func (Adapter) Trim(raw json.RawMessage, c event.Caps) json.RawMessage {
	return adapter.Trim(raw, c)
}

// urlIn finds the URLs in the prompt web_fetch is given, which is prose.
var urlIn = regexp.MustCompile(`(?i)\b(?:https?|file|ftp)://[^\s"'<>` + "`" + `]+`)

// maxURLs bounds the URLs read out of one prompt; web_fetch itself takes
// twenty.
const maxURLs = 64

// Normalize implements event.Adapter. A payload with a missing or unknown
// hook_event_name still yields an event, with Event set to "other". A field
// of an unexpected type is treated as absent rather than failing the
// payload.
func (Adapter) Normalize(raw json.RawMessage) (event.Event, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return event.Event{}, fmt.Errorf("gemini: %w", err)
	}
	if top == nil {
		return event.Event{}, errors.New("gemini: payload is not a JSON object")
	}

	e := event.Event{
		Harness:   Name,
		Event:     event.Other,
		SessionID: adapter.Str(top, "session_id"),
		ToolName:  adapter.Str(top, "tool_name"),
		CWD:       adapter.Str(top, "cwd"),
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
	e.ToolKind = toolKind(e.ToolName)

	in := adapter.Object(input)
	var cmdKey string
	switch e.ToolName {
	case "run_shell_command":
		e.Command, cmdKey = adapter.Str(in, "command"), "command"
		// The command runs in dir_path, which is given from the session's
		// directory, and its relative paths are read from there.
		if dir := adapter.Str(in, "dir_path"); dir != "" {
			if !path.IsAbs(dir) && e.CWD != "" {
				dir = path.Join(e.CWD, dir)
			}
			if path.IsAbs(dir) {
				e.CWD = path.Clean(dir)
			}
		}
	case "write_file":
		e.Paths = adapter.AppendNonEmpty(e.Paths, adapter.Str(in, "file_path"))
		e.Content = adapter.Str(in, "content")
	case "replace":
		e.Paths = adapter.AppendNonEmpty(e.Paths, adapter.Str(in, "file_path"))
		e.Content = adapter.Str(in, "new_string")
		// The instruction is prose about the change and no part of the
		// file; what stays is the text replaced and its replacement.
		e.Strings = nonEmpty(adapter.Str(in, "old_string"), adapter.Str(in, "new_string"))
	case "read_file":
		e.Paths = adapter.AppendNonEmpty(e.Paths, adapter.Str(in, "file_path"))
	case "read_many_files":
		e.Paths = append(e.Paths, adapter.Strs(in, "include")...)
	case "list_directory":
		e.Paths = adapter.AppendNonEmpty(e.Paths, adapter.Str(in, "dir_path"))
	case "glob":
		e.Paths = adapter.AppendNonEmpty(adapter.AppendNonEmpty(e.Paths, dirOf(in)), adapter.Str(in, "pattern"))
	case "grep_search":
		e.Paths = adapter.AppendNonEmpty(e.Paths, dirOf(in))
	case "web_fetch":
		urls := urlIn.FindAllString(adapter.Str(in, "prompt"), maxURLs)
		for _, u := range urls {
			e.URLs = append(e.URLs, strings.TrimRight(u, ".,;:!?)]}"))
		}
		e.URLs = adapter.AppendNonEmpty(e.URLs, adapter.Str(in, "url"))
	}
	if e.ToolKind == event.KindMCP || e.ToolKind == event.KindOther {
		cmdKey = adapter.GenericTool(&e, in)
	}
	adapter.MarkCut(&e, top, cmdKey)
	return e, nil
}

// dirOf is the directory a search tool is given. The tools reference names
// it dir_path and the file system tools page path; both are read.
func dirOf(in map[string]json.RawMessage) string {
	if d := adapter.Str(in, "dir_path"); d != "" {
		return d
	}
	return adapter.Str(in, "path")
}

func nonEmpty(list ...string) []string {
	var out []string
	for _, s := range list {
		out = adapter.AppendNonEmpty(out, s)
	}
	return out
}

// toolKind sorts the built-in tools; a tool of an MCP server is named
// mcp_<server>_<tool>.
func toolKind(name string) string {
	switch name {
	case "run_shell_command":
		return event.KindShell
	case "write_file":
		return event.KindFileWrite
	case "replace":
		return event.KindFileEdit
	case "read_file", "read_many_files", "list_directory", "glob", "grep_search":
		return event.KindFileRead
	case "web_fetch", "google_web_search":
		return event.KindWeb
	}
	if strings.HasPrefix(name, "mcp_") {
		return event.KindMCP
	}
	return event.KindOther
}
