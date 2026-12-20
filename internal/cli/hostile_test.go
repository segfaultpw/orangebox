package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/store"
)

// hostileSegment is a segment whose every field that reaches a terminal
// carries escape sequences, C1 controls and bidirectional overrides, as a
// tampered log could. The JSON escapes decode to the raw characters.
const hostileSegment = `{"hash":"\u001b[31mH\u202e","mac":"\u009bM\u2066","body":{"seq":1,"ts":"\u001b]0;pwn\u0007","prev":"\u001b[2J\u200f","kind":"event","peer":{"uid":1,"gid":2,"pid":3},"harness":"h\u001b[0m\u2067","norm":{"harness":"h\u001b[1m","session_id":"s\u001b[1mess\u202d","event":"tool_pre","tool_name":"B\u202eash\u0085","command":"c\u001b[5m\u0000x","paths":["/p\u001b[7m"],"cwd":"/\u0085x\u202a"},"raw":{"prompt":"\u001b[8m","tool_input":{"command":"\u001b[9m"}}}}
{"hash":"\u009d","mac":"\u007f","body":{"seq":2,"ts":"2026-12-19T14:00:00Z","prev":"\u001b","kind":"\u001b[31mevil\u202e\u0007","peer":{"uid":1,"gid":2,"pid":3},"harness":"\u2068","data":{"x":"\u001b[1m\u202e"}}}
{"hash":"f","mac":"f","body":{"seq":3,"ts":"2026-12-19T14:00:01Z","prev":"\u001b","kind":"finding","data":{"rule":"r\u001b[31m","severity":"high","message":"m\u202e\u0085","layer":1,"evidence":"e\u009b\u0007","ref":1,"related":[2]}}}
{"hash":"h","mac":"m","body":{"seq":4,"ts":"\u001b","prev":"","kind":"event","peer":{"uid":"\u001b[31m","gid":"\u202e","pid":"\u009b"}}}
{"hash":"h\u001b[1m\u202e","mac":"m","body":{"seq":5,"ts":"\u001b]2;x\u0007\u2069","prev":"","kind":"notifier_connect"}}
`

// terminalUnsafe returns the first character in s that a terminal would
// act on or reorder by, other than the newline.
func terminalUnsafe(s string) (rune, bool) {
	for i := 0; i < len(s); {
		r, w := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && w == 1,
			r < 0x20 && r != '\n',
			r == 0x7f,
			r >= 0x80 && r <= 0x9f,
			r == 0x061c, r == 0x200e, r == 0x200f,
			r >= 0x202a && r <= 0x202e,
			r >= 0x2066 && r <= 0x2069,
			r == 0x2028, r == 0x2029:
			return r, true
		}
		i += w
	}
	return 0, false
}

func TestHostileLogReachesNoTerminalAsIs(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "20261219-000000000001.jsonl"), []byte(hostileSegment), 0o600); err != nil {
		t.Fatal(err)
	}
	var records int
	for rec, err := range store.Read(dir) {
		if err == nil {
			records++
			if rec.Body.Seq == 1 && !strings.Contains(rec.Line.Hash, "\x1b") {
				t.Fatal("the fixture must decode to raw escape characters")
			}
		}
	}
	if records != 4 {
		t.Fatalf("%d readable entries in the fixture, want 4 and one unreadable", records)
	}
	cfg := filepath.Join(t.TempDir(), "config.toml")
	text := "state_dir = \"" + dir + "\"\nrun_dir = \"" + t.TempDir() + "\"\nmanaged_settings_path = \"" + filepath.Join(dir, "absent.json") + "\"\n"
	if err := os.WriteFile(cfg, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"log"}, {"log", "--json"}, {"log", "--severity", "info"}, {"alerts"}, {"alerts", "--json"},
		{"show", "1"}, {"show", "2"}, {"show", "3"}, {"sessions"}, {"head"}, {"verify", "--no-key"}, {"status"},
	} {
		_, out, errs := runMain(append(args, "--config", cfg), nil)
		if out == "" {
			t.Errorf("%v printed nothing; the test must exercise the output", args)
		}
		for name, s := range map[string]string{"stdout": out, "stderr": errs} {
			if r, bad := terminalUnsafe(s); bad {
				t.Errorf("%v %s holds %U:\n%q", args, name, r, s)
			}
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var out, errs bytes.Buffer
	if code := tailLog(ctx, dir, Filter{}, 10, time.Millisecond, &out, &errs); code != 0 || out.Len() == 0 {
		t.Fatalf("tail: %d %q %q", code, out.String(), errs.String())
	}
	for name, s := range map[string]string{"stdout": out.String(), "stderr": errs.String()} {
		if r, bad := terminalUnsafe(s); bad {
			t.Errorf("tail %s holds %U:\n%q", name, r, s)
		}
	}
}

func TestJSONEscapesOnlyOnATerminal(t *testing.T) {
	body := json.RawMessage("{\"seq\":1,\"kind\":\"event\",\"raw\":{\"p\":\"a\u202eb\u0085c\"}}")
	r := Row{
		Event:    store.Record{Line: entry.Line{Hash: "h\u202e", MAC: "m", Body: body}, Body: entry.Body{Seq: 1}},
		Findings: []detect.Finding{{Rule: "r\u2066", Severity: detect.Low}},
	}
	var plain, term bytes.Buffer
	if err := writeJSONRow(&plain, r, false); err != nil {
		t.Fatal(err)
	}
	if err := writeJSONRow(&term, r, true); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(plain.Bytes(), body) {
		t.Fatalf("off a terminal the body must be written as stored: %q", plain.String())
	}
	if want := `{"hash":"h\u202e","mac":"m","body":{"seq":1,"kind":"event","raw":{"p":"a\u202eb\u0085c"}},"findings":[{"rule":"r\u2066","severity":"low","message":"","layer":0,"evidence":"","ref":0}]}` + "\n"; term.String() != want {
		t.Fatalf("on a terminal:\n%s\nwant:\n%s", term.String(), want)
	}
	for _, out := range []*bytes.Buffer{&plain, &term} {
		var back jsonRow
		if err := json.Unmarshal(out.Bytes(), &back); err != nil || back.Hash != "h\u202e" || back.Findings[0].Rule != "r\u2066" {
			t.Fatalf("%q does not decode to the same row: %+v %v", out.String(), back, err)
		}
	}
	if !bytes.Contains(plain.Bytes(), []byte(`"hash":"h\u202e"`)) {
		t.Fatalf("fields encoded here are escaped everywhere: %q", plain.String())
	}
	if got := escapeForTerminal([]byte("\"\U000E0001\"")); string(got) != `"\udb40\udc01"` {
		t.Fatalf("a format character past U+FFFF must become a surrogate pair: %s", got)
	}
}

func TestCutCountsColumns(t *testing.T) {
	for _, tc := range []struct {
		in    string
		width int
		want  string
	}{
		{"日本語のパス", 7, "日本..."},
		{"日本語のパス", 12, "日本語のパス"},
		{"日本語のパス", 11, "日本語の..."},
		{"cafe\u0301 au lait", 8, "cafe\u0301 ..."},
		{"cafe\u0301", 4, "cafe\u0301"},
		{"ab", 1, "a"},
		{"abcdef", 2, "ab"},
		{"x\U0001F600yz", 4, "x..."},
	} {
		if got := cut(tc.in, tc.width); got != tc.want {
			t.Errorf("cut(%q, %d) = %q, want %q", tc.in, tc.width, got, tc.want)
		}
		if got := cut(tc.in, tc.width); displayWidth(got) > tc.width {
			t.Errorf("cut(%q, %d) is %d columns", tc.in, tc.width, displayWidth(got))
		}
	}
	if pad("日本", 6) != "日本  " || displayWidth("日本") != 4 {
		t.Fatalf("pad counts columns: %q", pad("日本", 6))
	}
	for i := 1; i < len(wideRanges); i++ {
		if wideRanges[i][0] <= wideRanges[i-1][1] || wideRanges[i][0] > wideRanges[i][1] {
			t.Fatalf("wideRanges not sorted and disjoint at %d", i)
		}
	}
}
