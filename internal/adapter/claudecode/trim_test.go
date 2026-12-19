package claudecode

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/segfaultpw/orangebox/internal/event"
)

type truncated struct {
	Truncated bool   `json:"truncated"`
	Size      int    `json:"size"`
	SHA256    string `json:"sha256"`
	Head      string `json:"head"`
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func payload(input, response string) []byte {
	return []byte(`{"session_id":"s1", "hook_event_name" : "PostToolUse",` + "\n" +
		`  "tool_name":"Bash","tool_input":` + input + `,"tool_response":` + response + `,"tool_use_id":"toolu_1"}`)
}

func field(t *testing.T, raw []byte, name string) json.RawMessage {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("result is not valid JSON: %v\n%s", err, raw)
	}
	return m[name]
}

func TestTrimUnderCapsReturnsIdenticalBytes(t *testing.T) {
	raws := [][]byte{
		payload(`{"command":"ls"}`, `{"stdout":"a","stderr":"","interrupted":false,"isImage":false}`),
		payload(`{"command":"`+strings.Repeat("x", 1<<20-len(`{"command":""}`))+`"}`, strings.Repeat(" ", 3)+`"`+strings.Repeat("y", 8190)+`"`),
		fixture(t, "posttooluse"),
		fixture(t, "pretooluse_bash"),
		[]byte(`not json at all`),
		[]byte(`[1,2,3]`),
		[]byte(`{"tool_response":`),
		nil,
	}
	for i, raw := range raws {
		got := Adapter{}.Trim(raw, event.Caps{InputMax: 1 << 20, ResponseMax: 8 << 10})
		if !bytes.Equal(got, raw) {
			t.Errorf("case %d: bytes changed", i)
		}
		if len(raw) > 0 && &got[0] != &raw[0] {
			t.Errorf("case %d: expected the input slice itself", i)
		}
	}
}

func TestTrimLargeResponse(t *testing.T) {
	resp := `{"stdout":"` + strings.Repeat("0123456789abcdef", 2048) + `","stderr":"","interrupted":false,"isImage":false}`
	raw := payload(`{"command":"cat big"}`, resp)
	got := Adapter{}.Trim(raw, event.Caps{InputMax: 1 << 20, ResponseMax: 8 << 10})

	var tr truncated
	if err := json.Unmarshal(field(t, got, "tool_response"), &tr); err != nil {
		t.Fatal(err)
	}
	if !tr.Truncated || tr.Size != len(resp) || tr.SHA256 != sum([]byte(resp)) {
		t.Fatalf("truncation record = %+v, want size %d sha %s", tr, len(resp), sum([]byte(resp)))
	}
	if len(tr.Head) != 8192 || tr.Head != resp[:8192] {
		t.Fatalf("head is %d bytes, want the first 8192 bytes of the original value", len(tr.Head))
	}
	if string(field(t, got, "tool_input")) != `{"command":"cat big"}` {
		t.Fatalf("tool_input changed: %s", field(t, got, "tool_input"))
	}
	for _, k := range []string{"session_id", "hook_event_name", "tool_name", "tool_use_id"} {
		if string(field(t, got, k)) != string(field(t, raw, k)) {
			t.Fatalf("%s changed", k)
		}
	}
	if !bytes.HasPrefix(got, raw[:bytes.Index(raw, []byte(`"tool_response":`))]) || !bytes.HasSuffix(got, []byte(`,"tool_use_id":"toolu_1"}`)) {
		t.Fatalf("bytes around the replaced value changed:\n%s", got[:200])
	}
}

func TestTrimLargeInput(t *testing.T) {
	content := strings.Repeat("A", 3000)
	input := `{"file_path":"/w/big.txt","content":"` + content + `"}`
	raw := payload(input, `"ok"`)
	got := Adapter{}.Trim(raw, event.Caps{InputMax: 2048, ResponseMax: 8 << 10})

	var tr truncated
	if err := json.Unmarshal(field(t, got, "tool_input"), &tr); err != nil {
		t.Fatal(err)
	}
	if !tr.Truncated || tr.Size != len(input) || tr.SHA256 != sum([]byte(input)) || tr.Head != input[:2048] {
		t.Fatalf("truncation record = %+v", tr)
	}
	if string(field(t, got, "tool_response")) != `"ok"` {
		t.Fatalf("tool_response changed: %s", field(t, got, "tool_response"))
	}
}

func TestTrimBothAndDefaultCaps(t *testing.T) {
	input := `"` + strings.Repeat("i", 1<<20) + `"`
	resp := `"` + strings.Repeat("r", 9000) + `"`
	got := Adapter{}.Trim(payload(input, resp), event.Caps{})
	var in, out truncated
	if err := json.Unmarshal(field(t, got, "tool_input"), &in); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(field(t, got, "tool_response"), &out); err != nil {
		t.Fatal(err)
	}
	if !in.Truncated || in.Size != len(input) || len(in.Head) != event.DefaultInputMax {
		t.Fatalf("input record: size %d head %d truncated %v", in.Size, len(in.Head), in.Truncated)
	}
	if !out.Truncated || out.Size != len(resp) || len(out.Head) != event.DefaultResponseMax || out.SHA256 != sum([]byte(resp)) {
		t.Fatalf("response record: size %d head %d", out.Size, len(out.Head))
	}
}

func TestTrimAtExactCapIsUntouched(t *testing.T) {
	resp := `"` + strings.Repeat("r", 98) + `"`
	raw := payload(`{}`, resp)
	if got := (Adapter{}).Trim(raw, event.Caps{InputMax: 100, ResponseMax: 100}); !bytes.Equal(got, raw) {
		t.Fatal("a value of exactly the cap was trimmed")
	}
	if got := (Adapter{}).Trim(raw, event.Caps{InputMax: 100, ResponseMax: 99}); bytes.Equal(got, raw) {
		t.Fatal("a value one byte over the cap was kept")
	}
}

func TestTrimHeadDoesNotSplitUTF8(t *testing.T) {
	for _, r := range []string{"é", "€", "😀"} {
		resp := `"` + strings.Repeat(r, 4000) + `"`
		for cap := 100; cap < 104; cap++ {
			got := Adapter{}.Trim(payload(`{}`, resp), event.Caps{InputMax: 1 << 20, ResponseMax: cap})
			var tr truncated
			if err := json.Unmarshal(field(t, got, "tool_response"), &tr); err != nil {
				t.Fatal(err)
			}
			if !utf8.ValidString(tr.Head) || strings.ContainsRune(tr.Head, utf8.RuneError) {
				t.Fatalf("%q cap %d: head %q is not clean UTF-8", r, cap, tr.Head)
			}
			if len(tr.Head) > cap || len(tr.Head) <= cap-utf8.UTFMax {
				t.Fatalf("%q cap %d: head is %d bytes, want the longest whole-rune prefix within the cap", r, cap, len(tr.Head))
			}
			if !strings.HasPrefix(resp, tr.Head) {
				t.Fatalf("head is not a prefix of the original value")
			}
			if tr.Size != len(resp) || tr.SHA256 != sum([]byte(resp)) {
				t.Fatalf("size or hash is not of the whole original: %+v", tr)
			}
		}
	}
}

func TestTrimHandlesEscapesAndDuplicateKeys(t *testing.T) {
	resp := `"` + strings.Repeat(`a\n\"b\u00e9`, 500) + `"`
	raw := []byte(`{"tool_response":` + resp + `,"tool_response":` + resp + `,"nested":{"tool_response":` + resp + `}}`)
	got := Adapter{}.Trim(raw, event.Caps{ResponseMax: 200})
	if bytes.Count(got, []byte(`"truncated":true`)) != 2 {
		t.Fatalf("want both top-level occurrences trimmed and the nested one left alone:\n%s", got)
	}
	if !bytes.Contains(got, []byte(`"nested":{"tool_response":`+resp+`}`)) {
		t.Fatal("a nested tool_response was changed")
	}
	if !json.Valid(got) {
		t.Fatal("result is not valid JSON")
	}
}

func TestTrimRealFixtureShape(t *testing.T) {
	raw := fixture(t, "posttooluse")
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	m["tool_response"] = map[string]any{"stdout": strings.Repeat("log line\n", 4000), "stderr": "", "interrupted": false, "isImage": false}
	big, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	got := Adapter{}.Trim(big, event.Caps{InputMax: 1 << 20, ResponseMax: 8 << 10})
	if len(got) >= len(big) || !json.Valid(got) {
		t.Fatalf("trimmed %d -> %d bytes, valid %v", len(big), len(got), json.Valid(got))
	}
	e, err := Adapter{}.Normalize(got)
	if err != nil || e.Event != event.ToolPost || e.ToolName != "Write" {
		t.Fatalf("trimmed payload no longer normalizes: %+v, %v", e, err)
	}
}
