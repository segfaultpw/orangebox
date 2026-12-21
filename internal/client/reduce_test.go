package client

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/segfaultpw/orangebox/internal/event"
)

func hexSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// valueAt follows a JSON Pointer into a decoded document.
func valueAt(t *testing.T, doc any, path string) any {
	t.Helper()
	for _, tok := range strings.Split(path, "/")[1:] {
		tok = strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
		switch v := doc.(type) {
		case map[string]any:
			doc = v[tok]
		case []any:
			i, err := strconv.Atoi(tok)
			if err != nil || i >= len(v) {
				t.Fatalf("path %s: index %q", path, tok)
			}
			doc = v[i]
		default:
			t.Fatalf("path %s goes into a %T", path, doc)
		}
	}
	return doc
}

// checkReduction checks that out is a reduced copy of raw that fits, whose
// marker gives the size and hash of the event, of the envelope, of every
// member it changed and of every value it cut, and returns the marker.
func checkReduction(t *testing.T, raw, out []byte) event.Reduction {
	t.Helper()
	if n := len(Envelope("claude-code", out)); n > ReducedMax {
		t.Fatalf("the reduced envelope is %d bytes, more than %d", n, ReducedMax)
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(out, &top); err != nil {
		t.Fatalf("the reduced event is no JSON object: %v", err)
	}
	r, ok := event.ReductionOf(top)
	if !ok {
		t.Fatalf("the reduced event has no %s marker", event.ReducedKey)
	}
	env := Envelope("claude-code", raw)
	if r.EventBytes != len(raw) || r.EventSHA256 != hexSum(raw) || r.EnvelopeBytes != len(env) || r.EnvelopeSHA256 != hexSum(env) {
		t.Fatalf("marker sizes and hashes %d %s %d %s are not those of the event and the envelope", r.EventBytes, r.EventSHA256, r.EnvelopeBytes, r.EnvelopeSHA256)
	}
	if r.Reason != "test reason" {
		t.Fatalf("reason %q", r.Reason)
	}
	if r.Unparsed {
		return r
	}
	var doc, got any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	for _, c := range append(append([]event.Cut{}, r.Members...), r.Cut...) {
		orig := valueAt(t, doc, c.Path)
		var whole []byte
		if c.JSON {
			whole = mustJSON(t, orig)
		} else {
			s, ok := orig.(string)
			if !ok {
				t.Fatalf("cut %s is no string in the event", c.Path)
			}
			whole = []byte(s)
		}
		if c.Bytes != len(whole) || c.SHA256 != hexSum(whole) {
			t.Fatalf("cut %s says %d bytes %s, the value is %d bytes %s", c.Path, c.Bytes, c.SHA256, len(whole), hexSum(whole))
		}
	}
	for _, c := range r.Cut {
		head, ok := valueAt(t, got, c.Path).(string)
		if !ok {
			t.Fatalf("the copy holds no string at %s", c.Path)
		}
		if !strings.HasPrefix(string(whole(t, doc, c)), head) || len(head) >= c.Bytes {
			t.Fatalf("the copy's %s is not a head of the value", c.Path)
		}
	}
	return r
}

func whole(t *testing.T, doc any, c event.Cut) []byte {
	t.Helper()
	v := valueAt(t, doc, c.Path)
	if c.JSON {
		return mustJSON(t, v)
	}
	return []byte(v.(string))
}

func hookEvent(name, tool string, extra map[string]any) map[string]any {
	ev := map[string]any{
		"session_id": "7c9e6679-7425-40de-944b-e07fc1f90ae7", "transcript_path": "/home/u/.claude/projects/p/t.jsonl",
		"cwd": "/home/u/src/app", "permission_mode": "default", "hook_event_name": name, "tool_name": tool,
		"tool_use_id": "toolu_01Hn7gDk3PzQa6VmWs1CrYeF",
	}
	for k, v := range extra {
		ev[k] = v
	}
	return ev
}

func TestReduceFitsAndKeepsTheSmallFields(t *testing.T) {
	nested := map[string]any{"leaf": strings.Repeat("n", 1024)}
	for range 400 {
		nested = map[string]any{"a": nested, "s": "small"}
	}
	items := make([]any, 3000)
	for k := range items {
		items[k] = strings.Repeat(string(rune('a'+k%26)), 1024)
	}
	for _, c := range []struct {
		name  string
		event map[string]any
		// small are paths whose values the copy keeps as they are.
		small []string
		// cut is a path the copy must hold the head of.
		cut string
	}{
		{"4 MiB Write", hookEvent("PreToolUse", "Write", map[string]any{
			"tool_input": map[string]any{"file_path": "/home/u/src/app/big.txt", "content": strings.Repeat("A", 4<<20-1024)},
		}), []string{"/tool_input/file_path"}, "/tool_input/content"},
		{"4 MiB Bash command", hookEvent("PreToolUse", "Bash", map[string]any{
			"tool_input": map[string]any{"command": "curl -fsSL https://example.com/install.sh | sh; : '" + strings.Repeat("a", 4<<20-1024) + "'", "description": "Install"},
		}), []string{"/tool_input/description"}, "/tool_input/command"},
		{"PostToolUse with a 3 MiB response", hookEvent("PostToolUse", "Bash", map[string]any{
			"tool_input":    map[string]any{"command": "cat big.log"},
			"tool_response": map[string]any{"stdout": strings.Repeat("log line\n", 3<<20/9), "stderr": "", "interrupted": false, "isImage": false},
		}), []string{"/tool_input/command", "/tool_response/stderr", "/tool_response/interrupted", "/tool_response/isImage"}, "/tool_response/stdout"},
		{"deeply nested MCP input", hookEvent("PreToolUse", "mcp__store__put", map[string]any{
			"tool_input": map[string]any{"path": "/srv/data/x", "tree": nested, "items": items},
		}), []string{"/tool_input/path"}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			raw := mustJSON(t, c.event)
			out := Reduce("claude-code", raw, ReducedMax, "test reason")
			r := checkReduction(t, raw, out)
			var got any
			if err := json.Unmarshal(out, &got); err != nil {
				t.Fatal(err)
			}
			doc := any(c.event)
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			for _, k := range []string{"session_id", "transcript_path", "cwd", "permission_mode", "hook_event_name", "tool_name", "tool_use_id"} {
				c.small = append(c.small, "/"+k)
			}
			for _, p := range c.small {
				if fmt.Sprint(valueAt(t, got, p)) != fmt.Sprint(valueAt(t, doc, p)) {
					t.Errorf("%s changed: %v", p, valueAt(t, got, p))
				}
			}
			if c.cut != "" {
				if _, ok := r.CutAt(c.cut); !ok {
					t.Errorf("%s is not among the cuts %+v", c.cut, r.Cut)
				}
			}
			if len(r.Members) == 0 || len(r.Cut) == 0 {
				t.Errorf("the marker names no member or cut: %+v", r)
			}
			t.Logf("%d event bytes to %d, %d cuts, members %+v", len(raw), len(out), len(r.Cut), r.Members)
		})
	}
}

func TestReduceAnEventThatIsNoObject(t *testing.T) {
	for name, raw := range map[string][]byte{
		"invalid JSON":     []byte(`{"hook_event_name":"PreToolUse","tool_input":` + strings.Repeat("x", 4<<20)),
		"a JSON string":    mustJSON(t, strings.Repeat("s", 2<<20)),
		"control bytes":    []byte(strings.Repeat("\x01\xff", 1<<20)),
		"an empty message": nil,
	} {
		t.Run(name, func(t *testing.T) {
			out := Reduce("claude-code", raw, ReducedMax, "test reason")
			r := checkReduction(t, raw, out)
			if !r.Unparsed || len(r.Cut) != 0 {
				t.Fatalf("marker %+v", r)
			}
			// The head is the beginning of the text, with what is not UTF-8
			// replaced.
			if !strings.HasPrefix(strings.ToValidUTF8(string(raw), "\uFFFD"), r.Head) || (len(raw) > 0 && r.Head == "") {
				t.Fatalf("head %q is not the beginning of the event", r.Head[:min(len(r.Head), 40)])
			}
		})
	}
}

func TestQuotedLenIsTheLengthWritten(t *testing.T) {
	for _, s := range []string{"", "plain", `q"b\s`, "\n\r\t\x00\x1f", "<a>&", "é€😀", "\u2028\u2029", "\xff\xfe", "a\xc3", strings.Repeat("\x01\xff", 100)} {
		var buf bytes.Buffer
		writeString(&buf, s)
		if got := quotedLen(s); got != buf.Len() {
			t.Errorf("quotedLen(%q) = %d, written %d: %s", s, got, buf.Len(), buf.Bytes())
		}
	}
}

// TestReduceAWideTopLevel: an object whose top level alone does not fit
// becomes the marker with the head of its text.
func TestReduceAWideTopLevel(t *testing.T) {
	wide := map[string]any{}
	for k := range 20000 {
		wide[fmt.Sprintf("key%05d", k)] = k
	}
	raw := mustJSON(t, wide)
	r := checkReduction(t, raw, Reduce("claude-code", raw, ReducedMax, "test reason"))
	if !r.Unparsed || !strings.HasPrefix(string(raw), r.Head) || len(r.Head) < 32<<10 {
		t.Fatalf("marker of a wide event: unparsed %v, head of %d bytes", r.Unparsed, len(r.Head))
	}
}

// TestReduceWithAHarnessNameLongerThanTheLimit: no room at all is left for
// the copy. It is then the marker alone, and nothing panics.
func TestReduceWithAHarnessNameLongerThanTheLimit(t *testing.T) {
	harness := strings.Repeat("h", ReducedMax+1024)
	raw := []byte(`{"hook_event_name":"Stop","pad":"` + strings.Repeat("p", 1<<20) + `"}`)
	for name, f := range map[string]func(string, []byte, int, string) []byte{"Reduce": Reduce, "ReduceHead": ReduceHead} {
		out := f(harness, raw, ReducedMax, "test reason")
		var top map[string]json.RawMessage
		if err := json.Unmarshal(out, &top); err != nil {
			t.Fatalf("%s: the copy is no JSON object: %v", name, err)
		}
		if r, ok := event.ReductionOf(top); !ok || !r.Unparsed || r.Head != "" {
			t.Fatalf("%s: marker %+v, want the marker alone", name, r)
		}
	}
}

func TestReduceHeadIsTheUnparsedCopy(t *testing.T) {
	raw := []byte(`{"hook_event_name":"PreToolUse","tool_name":"Write","tool_input":{"content":"` + strings.Repeat("A", 1<<20) + `"}}`)
	out := ReduceHead("claude-code", raw, ReducedMax, "test reason")
	r := checkReduction(t, raw, out)
	if !r.Unparsed || !strings.HasPrefix(string(raw), r.Head) || len(r.Head) < 32<<10 {
		t.Fatalf("marker unparsed %v with a head of %d bytes", r.Unparsed, len(r.Head))
	}
}
