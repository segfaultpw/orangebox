package client

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/timingtest"
)

func socketPath(t *testing.T) string {
	t.Helper()
	// Unix socket paths are limited to 108 bytes, which a test's TempDir can
	// exceed.
	dir, err := os.MkdirTemp("", "obx-client")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "ingest.sock")
}

func listen(t *testing.T, path string) *net.UnixListener {
	t.Helper()
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

type received struct {
	msg []byte
	err error
}

// serve accepts one connection, reads it to EOF, waits delay and replies.
func serve(t *testing.T, l *net.UnixListener, delay time.Duration, reply []byte) <-chan received {
	t.Helper()
	out := make(chan received, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			out <- received{err: err}
			return
		}
		defer func() { _ = c.Close() }()
		msg, err := io.ReadAll(c)
		if err != nil {
			out <- received{err: err}
			return
		}
		time.Sleep(delay)
		if reply != nil {
			_, err = c.Write(reply)
		}
		out <- received{msg: msg, err: err}
	}()
	return out
}

func TestSendWaitsForAck(t *testing.T) {
	path := socketPath(t)
	got := serve(t, listen(t, path), 100*time.Millisecond, []byte{Ack})
	raw := []byte(`{"hook_event_name":"PreToolUse","tool_input":{"command":"ls"}}`)
	start := time.Now()
	if err := Send(path, "claude-code", raw, 500*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took < 100*time.Millisecond {
		t.Fatalf("Send returned after %v, before the ack was sent", took)
	}
	r := <-got
	if r.err != nil {
		t.Fatal(r.err)
	}
	want := `{"v":1,"harness":"claude-code","event":` + string(raw) + `}`
	if string(r.msg) != want {
		t.Fatalf("server read %q, want %q", r.msg, want)
	}
}

func TestSendSendsInvalidEventBytesUnchanged(t *testing.T) {
	path := socketPath(t)
	l := listen(t, path)
	for _, raw := range [][]byte{nil, []byte("not json"), {0xff, 0xfe, '{'}} {
		got := serve(t, l, 0, []byte{Ack})
		if err := Send(path, `odd"name`, raw, 500*time.Millisecond); err != nil {
			t.Fatal(err)
		}
		r := <-got
		want := `{"v":1,"harness":"odd\"name","event":` + string(raw) + `}`
		if r.err != nil || string(r.msg) != want {
			t.Fatalf("server read %q (%v), want %q", r.msg, r.err, want)
		}
	}
}

func TestSendRejectsWrongAck(t *testing.T) {
	path := socketPath(t)
	l := listen(t, path)
	for _, reply := range [][]byte{{0x15}, {}} {
		got := serve(t, l, 0, reply)
		err := Send(path, "claude-code", []byte(`{}`), 500*time.Millisecond)
		if err == nil {
			t.Fatalf("reply %q: Send succeeded", reply)
		}
		<-got
	}
}

func TestSendTimesOutWithinBudget(t *testing.T) {
	path := socketPath(t)
	l := listen(t, path)
	hold := make(chan net.Conn, 1)
	go func() {
		c, err := l.Accept()
		if err == nil {
			hold <- c
		}
	}()
	t.Cleanup(func() {
		select {
		case c := <-hold:
			_ = c.Close()
		default:
		}
	})
	start := time.Now()
	err := Send(path, "claude-code", []byte(`{}`), 500*time.Millisecond)
	took := time.Since(start)
	if err == nil {
		t.Fatal("Send succeeded without an ack")
	}
	if bound := timingtest.Plus(t, 500*time.Millisecond, 100*time.Millisecond); took > bound {
		t.Fatalf("Send took %v, want under %v", took, bound)
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("err = %v, want a timeout", err)
	}
}

func TestSendTimesOutWhenNothingAccepts(t *testing.T) {
	path := socketPath(t)
	listen(t, path)
	start := time.Now()
	if err := Send(path, "claude-code", []byte(strings.Repeat("x", 1<<20)), 300*time.Millisecond); err == nil {
		t.Fatal("Send succeeded with no reader")
	}
	if took, bound := time.Since(start), timingtest.Plus(t, 300*time.Millisecond, 100*time.Millisecond); took > bound {
		t.Fatalf("Send took %v with a 300ms budget, bound %v", took, bound)
	}
}

func TestSendNoSocketReturnsErrorFast(t *testing.T) {
	start := time.Now()
	err := Send(filepath.Join(t.TempDir(), "absent.sock"), "claude-code", []byte(`{}`), 500*time.Millisecond)
	if err == nil {
		t.Fatal("Send to a missing socket succeeded")
	}
	// Under the budget of 500ms, or the test cannot tell failing fast from
	// waiting the budget out.
	if took, bound := time.Since(start), timingtest.Below(t, 50*time.Millisecond, 500*time.Millisecond); took > bound {
		t.Fatalf("Send took %v to fail on a missing socket, bound %v", took, bound)
	}
}

func TestSendZeroBudgetFails(t *testing.T) {
	path := socketPath(t)
	listen(t, path)
	if err := Send(path, "claude-code", []byte(`{}`), 0); err == nil {
		t.Fatal("Send with no budget succeeded")
	}
}
