package cli

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/client"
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
	if got := readInput(r, 10, start.Add(100*time.Millisecond)); len(got) != 0 {
		t.Fatalf("read %q from a reader that never returned", got)
	}
	if took, bound := time.Since(start), timingtest.Plus(t, 100*time.Millisecond, 200*time.Millisecond); took < 100*time.Millisecond || took > bound {
		t.Fatalf("readInput returned after %v, want at the 100ms deadline, by %v", took, bound)
	}

	got := readInput(strings.NewReader(strings.Repeat("x", 200<<10)), 150<<10, time.Now().Add(time.Second))
	if len(got) != 150<<10 {
		t.Fatalf("read %d bytes, want the 150 KiB cap", len(got))
	}

	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write([]byte("partial"))
	}()
	if got := readInput(pr, 1<<20, time.Now().Add(100*time.Millisecond)); string(got) != "partial" {
		t.Fatalf("read %q before the deadline, want what arrived", got)
	}
	_ = pw.Close()
}
