// Package event defines the harness-neutral event the daemon works with and
// the adapter interface that produces it from a harness's own JSON.
package event

import (
	"encoding/json"
	"strings"
	"unicode/utf8"
)

// Values of Event.Event.
const (
	SessionStart      = "session_start"
	SessionEnd        = "session_end"
	Prompt            = "prompt"
	ToolPre           = "tool_pre"
	ToolPost          = "tool_post"
	ToolError         = "tool_error"
	PermissionRequest = "permission_request"
	PermissionDenied  = "permission_denied"
	SubagentStart     = "subagent_start"
	SubagentStop      = "subagent_stop"
	ConfigChange      = "config_change"
	Stop              = "stop"
	Compact           = "compact"
	Other             = "other"
)

// Values of Event.ToolKind.
const (
	KindShell     = "shell"
	KindFileWrite = "file_write"
	KindFileEdit  = "file_edit"
	KindFileRead  = "file_read"
	KindWeb       = "web"
	KindMCP       = "mcp"
	KindOther     = "other"
)

// Default size caps for Adapter.Trim, used for a Caps field that is not
// positive.
const (
	DefaultInputMax    = 1 << 20
	DefaultResponseMax = 8 << 10
)

// Event is what the daemon stores in an entry's norm field and what the
// detection engine reads.
type Event struct {
	Harness   string `json:"harness"`
	SessionID string `json:"session_id,omitempty"`
	AgentID   string `json:"agent_id,omitempty"`
	Event     string `json:"event"`
	ToolName  string `json:"tool_name,omitempty"`
	ToolKind  string `json:"tool_kind,omitempty"`
	ToolUseID string `json:"tool_use_id,omitempty"`
	// Command is the command of a shell tool, or the shell command an MCP
	// or unknown tool was given in a field such as command or script. In
	// an entry's norm a long one is cut, see Norm.
	Command string `json:"command,omitempty"`
	// CommandTruncated says Command is the head of the command, and
	// CommandBytes is then the length of the whole of it. The norm cuts a
	// long command, see Norm, and an adapter sets both when the command
	// came in a reduced copy that has only its head, see Reduction.
	CommandTruncated bool `json:"command_truncated,omitempty"`
	CommandBytes     int  `json:"command_bytes,omitempty"`
	// Reduced says the event is a reduced copy orangebox hook sent when the
	// daemon did not take the whole event in time, see Reduction.
	Reduced bool `json:"reduced,omitempty"`
	// Redacted is how many secrets the daemon replaced in the entry's raw,
	// or in its norm when that held more, before it was stored.
	Redacted int `json:"redacted,omitempty"`
	// Paths are the file paths a tool names. They are not always literal
	// files: Glob contributes its pattern, and config_change the settings
	// file that changed.
	Paths          []string `json:"paths,omitempty"`
	URLs           []string `json:"urls,omitempty"`
	CWD            string   `json:"cwd,omitempty"`
	PermissionMode string   `json:"permission_mode,omitempty"`

	// Content is written file content or prompt text. It stays out of norm
	// because raw already holds it.
	Content string `json:"-"`
	// Strings holds every string leaf of the tool input, in document order,
	// for generic scanning.
	Strings []string `json:"-"`
	// Writes are the files of a tool that writes several in one call, such
	// as a patch, each with its own text. Paths then names all of them and
	// Content holds their texts together, for the rules that read one
	// event; the correlation across events reads Writes.
	Writes []FileWrite `json:"-"`
}

// FileWrite is one file a tool writes and the text it is given for it.
// Edit says the text is added to or changed in the file, and is not the
// whole of it.
type FileWrite struct {
	Path, Content string
	Edit          bool
}

// Norm returns e as an entry's norm holds it: a command longer than max
// bytes is cut there, at a rune boundary, and marked as cut, with its
// whole length; a command that was already the head of a longer one keeps
// that one's length. The daemon gives the cap of a tool input, so that a
// command the raw keeps whole the norm keeps whole too; the detection
// engine reads the whole command, from the event. A max that is not
// positive is DefaultInputMax.
func (e Event) Norm(max int) Event {
	if max <= 0 {
		max = DefaultInputMax
	}
	if len(e.Command) <= max {
		return e
	}
	cut := max
	for i := 0; i < utf8.UTFMax-1 && cut > 0 && !utf8.RuneStart(e.Command[cut]); i++ {
		cut--
	}
	if !e.CommandTruncated {
		e.CommandBytes = len(e.Command)
	}
	e.CommandTruncated = true
	// A copy, so that the norm does not keep the whole command alive.
	e.Command = strings.Clone(e.Command[:cut])
	return e
}

// Caps are the size limits Adapter.Trim applies, in bytes of JSON text. A
// value over its cap is replaced by a summary whose head is the first cap
// bytes of the value's JSON text, re-encoded as a JSON string; escaping can
// make the encoded head, and so the stored value, larger than the cap.
type Caps struct {
	InputMax, ResponseMax int
}

// Adapter turns one harness's hook payloads into Events.
type Adapter interface {
	Name() string
	// Normalize returns an error when raw is not a JSON object; the caller
	// then stores the payload with Fallback.
	Normalize(raw json.RawMessage) (Event, error)
	// Trim shrinks oversized tool_input and tool_response values before the
	// payload is stored. It returns raw itself when nothing exceeds a cap.
	Trim(raw json.RawMessage, c Caps) json.RawMessage
}
