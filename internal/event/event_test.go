package event

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

const normMax = 1000

func TestNormKeepsAShortCommandAsItIs(t *testing.T) {
	for _, cmd := range []string{"", "ls -la", strings.Repeat("x", normMax)} {
		e := Event{Harness: "h", Event: ToolPre, Command: cmd, Content: "c", Strings: []string{"s"}}
		got := e.Norm(normMax)
		if got.Command != cmd || got.CommandTruncated || got.CommandBytes != 0 || got.Content != "c" || len(got.Strings) != 1 {
			t.Fatalf("a command of %d bytes: %+v", len(cmd), got)
		}
		b, err := json.Marshal(got)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "command_truncated") || strings.Contains(string(b), "command_bytes") {
			t.Fatalf("the norm of a command of %d bytes is marked as cut: %s", len(cmd), b)
		}
	}
}

func TestNormCutsALongCommandAndSaysSo(t *testing.T) {
	for _, r := range []string{"x", "é", "€", "😀"} {
		for pad := range utf8.UTFMax {
			cmd := strings.Repeat("y", pad) + strings.Repeat(r, normMax) + "z"
			e := Event{Harness: "h", Event: ToolPre, Command: cmd}
			got := e.Norm(normMax)
			if e.Command != cmd {
				t.Fatal("Norm changed the event it was called on")
			}
			if !got.CommandTruncated || got.CommandBytes != len(cmd) {
				t.Fatalf("%q pad %d: marker %v, bytes %d, want true and %d", r, pad, got.CommandTruncated, got.CommandBytes, len(cmd))
			}
			if len(got.Command) > normMax || len(got.Command) <= normMax-utf8.UTFMax {
				t.Fatalf("%q pad %d: the cut command is %d bytes, want the longest whole-rune prefix within %d", r, pad, len(got.Command), normMax)
			}
			if !strings.HasPrefix(cmd, got.Command) || !utf8.ValidString(got.Command) {
				t.Fatalf("%q pad %d: the cut command is not a clean prefix of the command", r, pad)
			}
			b, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			var back Event
			if err := json.Unmarshal(b, &back); err != nil || back.Command != got.Command || !back.CommandTruncated || back.CommandBytes != len(cmd) {
				t.Fatalf("%q pad %d: the norm does not read back: %v", r, pad, err)
			}
		}
	}
}

func TestNormDefaultsToTheInputCap(t *testing.T) {
	whole := Event{Command: strings.Repeat("x", DefaultInputMax)}
	long := Event{Command: strings.Repeat("x", DefaultInputMax+1)}
	for _, max := range []int{0, -1} {
		if got := whole.Norm(max); got.CommandTruncated || len(got.Command) != DefaultInputMax {
			t.Fatalf("max %d: a command of the default cap was cut: %d bytes", max, len(got.Command))
		}
		if got := long.Norm(max); !got.CommandTruncated || len(got.Command) != DefaultInputMax || got.CommandBytes != DefaultInputMax+1 {
			t.Fatalf("max %d: a command over the default cap: %d bytes, cut %v, whole %d", max, len(got.Command), got.CommandTruncated, got.CommandBytes)
		}
	}
}

func TestNormKeepsTheLengthOfACommandCutBefore(t *testing.T) {
	e := Event{Command: strings.Repeat("x", 2*normMax), CommandTruncated: true, CommandBytes: 4 << 20}
	if got := e.Norm(normMax); !got.CommandTruncated || got.CommandBytes != 4<<20 || len(got.Command) != normMax {
		t.Fatalf("norm of a command cut before: %d bytes, cut %v, whole %d", len(got.Command), got.CommandTruncated, got.CommandBytes)
	}
}

func TestReductionOf(t *testing.T) {
	top := map[string]json.RawMessage{
		ReducedKey: json.RawMessage(`{"reason":"r","event_bytes":9,"event_sha256":"ab","envelope_bytes":50,"envelope_sha256":"cd",` +
			`"cut":[{"path":"/tool_input/a~1b","bytes":7,"sha256":"ef"},{"path":"/tool_input","bytes":8,"sha256":"01","json":true}]}`),
	}
	r, ok := ReductionOf(top)
	if !ok || r.Reason != "r" || r.EventBytes != 9 || r.EnvelopeSHA256 != "cd" || len(r.Cut) != 2 {
		t.Fatalf("reduction %+v %v", r, ok)
	}
	if c, ok := r.CutAt("/tool_input/" + PointerToken("a/b")); !ok || c.Bytes != 7 || c.JSON {
		t.Fatalf("cut of a/b: %+v %v", c, ok)
	}
	if _, ok := r.CutAt("/tool_input/a"); ok {
		t.Fatal("a cut that is not there")
	}
	if PointerToken("~/x") != "~0~1x" {
		t.Fatalf("PointerToken = %q", PointerToken("~/x"))
	}
	for _, bad := range []string{`"no object"`, `{"reason":"no hash"}`} {
		if _, ok := ReductionOf(map[string]json.RawMessage{ReducedKey: json.RawMessage(bad)}); ok {
			t.Fatalf("%s read as a reduction", bad)
		}
	}
	if _, ok := ReductionOf(map[string]json.RawMessage{"other": json.RawMessage(`{}`)}); ok {
		t.Fatal("an event without the marker read as reduced")
	}
}
