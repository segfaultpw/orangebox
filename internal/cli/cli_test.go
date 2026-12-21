package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/client"
	"github.com/segfaultpw/orangebox/internal/config"
	"github.com/segfaultpw/orangebox/internal/event"
	"github.com/segfaultpw/orangebox/internal/timingtest"
	"github.com/segfaultpw/orangebox/internal/version"
)

func runMain(args []string, stdin io.Reader) (int, string, string) {
	var out, errb bytes.Buffer
	code := Main(args, stdin, &out, &errb)
	return code, out.String(), errb.String()
}

func TestVersionPrintsVersion(t *testing.T) {
	code, out, errs := runMain([]string{"version"}, nil)
	if code != 0 || out != "orangebox "+version.String()+"\n" || errs != "" {
		t.Fatalf("version: %d %q %q", code, out, errs)
	}
}

func TestUsageAndUnknownCommands(t *testing.T) {
	for _, args := range [][]string{nil, {"frobnicate"}} {
		code, out, errs := runMain(args, nil)
		if code != 2 || out != "" || !strings.Contains(errs, "usage: orangebox") {
			t.Fatalf("%q: %d %q %q", args, code, out, errs)
		}
	}
	code, out, errs := runMain([]string{"help"}, nil)
	if code != 0 || !strings.Contains(out, "hook") || !strings.Contains(out, "version") || errs != "" {
		t.Fatalf("help: %d %q %q", code, out, errs)
	}
}

func shortSocket(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "obx-cli")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "ingest.sock")
}

func TestHookSendsStdinAndStaysSilent(t *testing.T) {
	sock := shortSocket(t)
	var lc net.ListenConfig
	l, err := lc.Listen(context.Background(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	got := make(chan []byte, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		msg, _ := io.ReadAll(c)
		_, _ = c.Write([]byte{client.Ack})
		got <- msg
	}()
	raw := `{"hook_event_name":"Stop"}`
	code, out, errs := runMain([]string{"hook", "--harness", "claude-code", "--socket", sock}, strings.NewReader(raw))
	if code != 0 || out != "" || errs != "" {
		t.Fatalf("hook: %d %q %q", code, out, errs)
	}
	if msg := <-got; string(msg) != string(client.Envelope("claude-code", []byte(raw))) {
		t.Fatalf("daemon read %q", msg)
	}
}

func TestHookFailuresAreSilent(t *testing.T) {
	sock := shortSocket(t)
	for _, args := range [][]string{
		{"hook", "--harness", "claude-code", "--socket", sock},
		{"hook", "--nope"},
		{"hook", "--socket", sock, "extra"},
	} {
		start := time.Now()
		code, out, errs := runMain(args, strings.NewReader("{}"))
		if code != 0 || out != "" || errs != "" || time.Since(start) > HookBudget {
			t.Fatalf("%q: %d %q %q after %v", args, code, out, errs, time.Since(start))
		}
	}
}

type blockingReader struct{ release chan struct{} }

func (b blockingReader) Read([]byte) (int, error) {
	<-b.release
	return 0, io.EOF
}

func TestReadInputStopsAtDeadlineAndCap(t *testing.T) {
	r := blockingReader{release: make(chan struct{})}
	defer close(r.release)
	start := time.Now()
	if got, cut := readInput(r, 10, start.Add(100*time.Millisecond)); len(got) != 0 || cut {
		t.Fatalf("read %q (cut %v) from a reader that never returned", got, cut)
	}
	if took, bound := time.Since(start), timingtest.Plus(t, 100*time.Millisecond, 200*time.Millisecond); took < 100*time.Millisecond || took > bound {
		t.Fatalf("readInput returned after %v, want at the 100ms deadline, by %v", took, bound)
	}

	got, cut := readInput(strings.NewReader(strings.Repeat("x", 200<<10)), 150<<10, time.Now().Add(time.Second))
	if len(got) != 150<<10 || !cut {
		t.Fatalf("read %d bytes (cut %v), want the 150 KiB cap and the word that more was there", len(got), cut)
	}
	// Input of exactly the cap is whole.
	got, cut = readInput(strings.NewReader(strings.Repeat("x", 150<<10)), 150<<10, time.Now().Add(time.Second))
	if len(got) != 150<<10 || cut {
		t.Fatalf("read %d bytes (cut %v) of input that is exactly the cap", len(got), cut)
	}

	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write([]byte("partial"))
	}()
	if got, cut := readInput(pr, 1<<20, time.Now().Add(100*time.Millisecond)); string(got) != "partial" || cut {
		t.Fatalf("read %q (cut %v) before the deadline, want what arrived", got, cut)
	}
	_ = pw.Close()
}

type panickingReader struct{}

func (panickingReader) Read([]byte) (int, error) { panic("stdin went away") }

// TestHookSurvivesAPanicWhileReading: the goroutine that reads stdin is not
// the one Hook recovers in, and a panic there would end the process with
// status 2, which the harness reads as a hook that blocks the tool.
func TestHookSurvivesAPanicWhileReading(t *testing.T) {
	if code := Hook([]string{"--harness", "claude-code", "--socket", shortSocket(t)}, panickingReader{}); code != 0 {
		t.Fatalf("Hook returned %d", code)
	}
}

// TestHookSendsAMarkedHeadOfAnEventOverTheCap: an event longer than the
// hook reads is cut JSON, which is no envelope; the daemon would store it
// without its harness and nothing would say why. The hook sends the head
// of what it read, marked.
func TestHookSendsAMarkedHeadOfAnEventOverTheCap(t *testing.T) {
	sock := shortSocket(t)
	var lc net.ListenConfig
	l, err := lc.Listen(context.Background(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	got := make(chan []byte, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		msg, _ := io.ReadAll(c)
		_, _ = c.Write([]byte{client.Ack})
		got <- msg
	}()
	limit := config.Default().MessageMaxBytes
	raw := `{"hook_event_name":"PreToolUse","session_id":"big","tool_name":"Write","tool_input":{"file_path":"/w/big.bin","content":"` +
		strings.Repeat("A", limit) + `"}}`
	if code := Hook([]string{"--harness", "claude-code", "--socket", sock}, strings.NewReader(raw)); code != 0 {
		t.Fatalf("Hook returned %d", code)
	}
	var env struct {
		Harness string `json:"harness"`
		Event   map[string]struct {
			Reason     string `json:"reason"`
			EventBytes int    `json:"event_bytes"`
			Unparsed   bool   `json:"unparsed"`
			Head       string `json:"head"`
		} `json:"event"`
	}
	msg := <-got
	if err := json.Unmarshal(msg, &env); err != nil {
		t.Fatalf("the daemon read no envelope: %v\n%.200s", err, msg)
	}
	m := env.Event[event.ReducedKey]
	if len(msg) >= client.SmallMessage || env.Harness != "claude-code" || !m.Unparsed || m.EventBytes != limit ||
		!strings.Contains(m.Reason, fmt.Sprintf("the event is longer than the %d bytes the hook reads", limit)) ||
		!strings.HasPrefix(m.Head, `{"hook_event_name":"PreToolUse","session_id":"big","tool_name":"Write"`) {
		t.Fatalf("message of %d bytes, harness %q, marker reason %q, bytes %d, unparsed %v, head %.80q", len(msg), env.Harness, m.Reason, m.EventBytes, m.Unparsed, m.Head)
	}
}
