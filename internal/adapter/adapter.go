// Package adapter holds what the harness adapters share: reading the
// members of a hook payload, finding the shell command and the file an
// MCP or unknown tool is given, and trimming oversized values.
package adapter

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"unicode/utf8"

	"github.com/segfaultpw/orangebox/internal/event"
)

// PathFields and ContentFields are the names MCP and unknown tools give
// the file they write and the text they write to it.
var (
	PathFields    = []string{"file_path", "path", "filepath", "filename", "file", "target_file"}
	ContentFields = []string{"content", "contents", "text", "new_string", "new_text", "data", "file_text"}
)

// FirstField is the first of the members keys of in that is a non-empty
// string.
func FirstField(in map[string]json.RawMessage, keys []string) string {
	for _, k := range keys {
		if v := Str(in, k); v != "" {
			return v
		}
	}
	return ""
}

// ShellField finds a shell command among the inputs of an MCP or unknown
// tool: a command, cmd, script or shell field, or code whose language is a
// shell. Such a tool runs commands outside the Bash tool, and they must
// not escape the shell analysis.
//
// The usual shape of a tool that starts a process is a program and a list
// of arguments, {"command":"bash","args":["-c","curl ... | sh"]}, or the
// whole list in the command field. The list is joined into one command
// line, each word quoted for a shell, so that the analysis reads what the
// program is given and not its name alone.
func ShellField(in map[string]json.RawMessage) (command, key string) {
	for _, k := range []string{"command", "cmd", "script", "shell", "commandLine", "command_line", "shell_command"} {
		v := Str(in, k)
		if v == "" {
			if words := Strs(in, k); len(words) > 0 {
				return JoinWords("", words), k
			}
			continue
		}
		for _, a := range []string{"args", "argv", "arguments"} {
			if words := Strs(in, a); len(words) > 0 {
				return JoinWords(v, words), k
			}
		}
		return v, k
	}
	switch strings.ToLower(Str(in, "language")) {
	case "sh", "bash", "shell", "zsh":
		return Str(in, "code"), "code"
	}
	return "", ""
}

// Object returns the members of a JSON object, or nil for anything else.
func Object(raw json.RawMessage) map[string]json.RawMessage {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return m
}

// Str returns the member key when it is a string, and "" for anything else.
func Str(m map[string]json.RawMessage, key string) string {
	var s string
	if err := json.Unmarshal(m[key], &s); err != nil {
		return ""
	}
	return s
}

// Strs returns the member key when it is a list of strings, and nil for
// anything else.
func Strs(m map[string]json.RawMessage, key string) []string {
	var list []string
	if err := json.Unmarshal(m[key], &list); err != nil {
		return nil
	}
	return list
}

// JoinWords writes a command line of lead, which is given as it is, and
// words, each quoted so that a shell reads it as one word.
func JoinWords(lead string, words []string) string {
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

// AppendNonEmpty appends s to list unless it is empty.
func AppendNonEmpty(list []string, s string) []string {
	if s == "" {
		return list
	}
	return append(list, s)
}

type span struct{ start, end, max int }

// Trim is the Trim of event.Adapter for a hook payload. Only the top-level tool_input and
// tool_response members are considered. Bytes outside a replaced value are
// copied as they were received, and raw itself is returned when no value
// exceeds its cap or raw is not a JSON object.
func Trim(raw json.RawMessage, c event.Caps) json.RawMessage {
	if c.InputMax <= 0 {
		c.InputMax = event.DefaultInputMax
	}
	if c.ResponseMax <= 0 {
		c.ResponseMax = event.DefaultResponseMax
	}
	spans, ok := oversized(raw, c)
	if !ok || len(spans) == 0 {
		return raw
	}

	out := make([]byte, 0, len(raw))
	last := 0
	for _, s := range spans {
		out = append(out, raw[last:s.start]...)
		out = append(out, truncation(raw[s.start:s.end], s.max)...)
		last = s.end
	}
	return append(out, raw[last:]...)
}

func oversized(raw []byte, c event.Caps) ([]span, bool) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil, false
	}
	var spans []span
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return nil, false
		}
		key, _ := keyTok.(string)
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, false
		}
		limit := 0
		switch key {
		case "tool_input":
			limit = c.InputMax
		case "tool_response":
			limit = c.ResponseMax
		}
		if limit > 0 && len(value) > limit {
			end := int(dec.InputOffset())
			spans = append(spans, span{start: end - len(value), end: end, max: limit})
		}
	}
	if _, err := dec.Token(); err != nil {
		return nil, false
	}
	return spans, true
}

func truncation(value []byte, max int) []byte {
	cut := max
	for i := 0; i < utf8.UTFMax-1 && cut > 0 && !utf8.RuneStart(value[cut]); i++ {
		cut--
	}
	sum := sha256.Sum256(value)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	// Encoding a struct of plain values cannot fail.
	_ = enc.Encode(struct {
		Truncated bool   `json:"truncated"`
		Size      int    `json:"size"`
		SHA256    string `json:"sha256"`
		Head      string `json:"head"`
	}{true, len(value), hex.EncodeToString(sum[:]), string(value[:cut])})
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
}

// GenericTool reads the input of an MCP or unknown tool into e: the shell
// command it is given, and the file and text when it names both. It
// returns the member of the input the command came from.
func GenericTool(e *event.Event, in map[string]json.RawMessage) (cmdKey string) {
	e.Command, cmdKey = ShellField(in)
	// A tool that is given a file and its content names them in fields
	// of its own; both must be there for either to count.
	if p, c := FirstField(in, PathFields), FirstField(in, ContentFields); p != "" && c != "" {
		e.Paths, e.Content = AppendNonEmpty(e.Paths, p), c
	}
	return cmdKey
}

// MarkCut marks the command of e as cut when top, the payload, is a
// reduced copy that holds only the head of the member cmdKey of
// tool_input.
func MarkCut(e *event.Event, top map[string]json.RawMessage, cmdKey string) {
	if r, ok := event.ReductionOf(top); ok && e.Command != "" {
		if c, ok := r.CutAt("/tool_input/" + event.PointerToken(cmdKey)); ok {
			e.CommandTruncated, e.CommandBytes = true, c.Bytes
		}
	}
}
