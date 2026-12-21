package client

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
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

// replies accepts len(replies) connections one after the other, reads each
// to EOF, or not at all when its reply is "drop", and answers with its
// reply; nil closes without an answer. It returns what each sent.
func replies(t *testing.T, l *net.UnixListener, each ...[]byte) <-chan [][]byte {
	t.Helper()
	out := make(chan [][]byte, 1)
	go func() {
		var got [][]byte
		for _, reply := range each {
			c, err := l.Accept()
			if err != nil {
				break
			}
			if string(reply) == "drop" {
				// Closed before anything is read, as the daemon closes a
				// connection it has no place for.
				_ = c.Close()
				got = append(got, nil)
				continue
			}
			msg, _ := io.ReadAll(c)
			got = append(got, msg)
			if reply != nil {
				_, _ = c.Write(reply)
			}
			_ = c.Close()
		}
		out <- got
	}()
	return out
}

// TestSendTriesAgainOnceWhenClosedWithoutAnAck: the daemon closes a
// connection it evicts or has no place for without an answer. The event is
// then sent once more, within the same budget.
func TestSendTriesAgainOnceWhenClosedWithoutAnAck(t *testing.T) {
	raw := []byte(`{"hook_event_name":"Stop"}`)
	want := string(Envelope("claude-code", raw))

	for name, first := range map[string][]byte{"after it was read": nil, "before it was read": []byte("drop")} {
		path := socketPath(t)
		got := replies(t, listen(t, path), first, []byte{Ack})
		if err := Send(path, "claude-code", raw, 2*time.Second); err != nil {
			t.Fatalf("closed %s, then acked: %v", name, err)
		}
		if msgs := <-got; len(msgs) != 2 || string(msgs[1]) != want {
			t.Fatalf("closed %s: the daemon got %q", name, msgs)
		}
	}

	// A second close is the end of it.
	path := socketPath(t)
	got := replies(t, listen(t, path), nil, nil, []byte{Ack})
	err := Send(path, "claude-code", raw, 2*time.Second)
	if err == nil || !strings.Contains(err.Error(), "closed the connection without an ack") {
		t.Fatalf("closed twice: %v", err)
	}
	// The third connection is never made.
	select {
	case msgs := <-got:
		t.Fatalf("a third try was made: %q", msgs)
	case <-time.After(100 * time.Millisecond):
	}

	// A wrong reply is not tried again: something else answers there.
	path = socketPath(t)
	got = replies(t, listen(t, path), []byte{0x15}, []byte{Ack})
	if err := Send(path, "claude-code", raw, 2*time.Second); err == nil || !strings.Contains(err.Error(), "unexpected reply byte") {
		t.Fatalf("wrong reply: %v", err)
	}
	select {
	case msgs := <-got:
		t.Fatalf("tried again after a wrong reply: %q", msgs)
	case <-time.After(100 * time.Millisecond):
	}

	// The second try has what is left of the budget, not a new one.
	path = socketPath(t)
	l := listen(t, path)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		_, _ = io.ReadAll(c)
		time.Sleep(150 * time.Millisecond)
		_ = c.Close()
		// The second connection is accepted and never answered.
		if c, err = l.Accept(); err == nil {
			_, _ = io.ReadAll(c)
			time.Sleep(2 * time.Second)
			_ = c.Close()
		}
	}()
	start := time.Now()
	err = Send(path, "claude-code", raw, 300*time.Millisecond)
	if took := time.Since(start); err == nil || took < 250*time.Millisecond || took > 600*time.Millisecond {
		t.Fatalf("two tries in a budget of 300ms took %v: %v", took, err)
	}
}

// arrival is one message a fake daemon read, and when it was in.
type arrival struct {
	msg []byte
	at  time.Time
}

// largeNeverAcked is a fake daemon that acks every message below
// SmallMessage and never answers a larger one, as the daemon does not
// while its sender's budget of large message bytes is held.
func largeNeverAcked(t *testing.T, l *net.UnixListener) <-chan arrival {
	t.Helper()
	out := make(chan arrival, 16)
	var (
		mu   sync.Mutex
		held []net.Conn
	)
	t.Cleanup(func() {
		_ = l.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range held {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			msg, _ := io.ReadAll(c)
			out <- arrival{msg: msg, at: time.Now()}
			if len(msg) < SmallMessage {
				_, _ = c.Write([]byte{Ack})
				_ = c.Close()
				continue
			}
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	}()
	return out
}

func largeWrite(size int) []byte {
	return []byte(`{"session_id":"s","hook_event_name":"PreToolUse","tool_name":"Write","tool_input":{"file_path":"/w/big.txt","content":"` +
		strings.Repeat("A", size) + `"}}`)
}

// TestSendEventSendsAReducedCopyInTime: the whole event is offered for its
// part of the budget, and when it is not acked, the reduced copy follows
// and is acked within the budget.
func TestSendEventSendsAReducedCopyInTime(t *testing.T) {
	path := socketPath(t)
	got := largeNeverAcked(t, listen(t, path))
	raw := largeWrite(1 << 20)
	const budget = 400 * time.Millisecond
	start := time.Now()
	reduced, err := SendEvent(path, "claude-code", raw, budget)
	took := time.Since(start)
	if err != nil || !reduced {
		t.Fatalf("SendEvent: reduced %v, %v", reduced, err)
	}
	if bound := timingtest.Scale(t, budget); took > bound {
		t.Fatalf("SendEvent took %v, bound %v", took, bound)
	}
	whole, small := <-got, <-got
	if !bytes.Equal(whole.msg, Envelope("claude-code", raw)) {
		t.Fatalf("the first message is not the whole event: %d bytes", len(whole.msg))
	}
	// The copy goes once the whole event's part of the budget is over.
	if wait := small.at.Sub(start); wait < FullTry {
		t.Fatalf("the reduced copy came %v after the start, before the %v the whole event is offered for", wait, FullTry)
	}
	if len(small.msg) > ReducedMax || !bytes.Contains(small.msg, []byte(`"orangebox_reduced":{"reason":"the daemon did not acknowledge the whole event within 250ms"`)) ||
		!bytes.Contains(small.msg, []byte(`"file_path":"/w/big.txt"`)) {
		t.Fatalf("the second message is not the reduced copy: %.300s", small.msg)
	}
	select {
	case a := <-got:
		t.Fatalf("a third message: %.100s", a.msg)
	case <-time.After(50 * time.Millisecond):
	}
}

// TestSendEventSendsNoCopyOfAnAckedEvent: a large event the daemon acks
// in time, and a small one, are sent once, whole.
func TestSendEventSendsNoCopyOfAnAckedEvent(t *testing.T) {
	for name, raw := range map[string][]byte{"large": largeWrite(1 << 20), "small": largeWrite(100)} {
		path := socketPath(t)
		got := serve(t, listen(t, path), 0, []byte{Ack})
		if reduced, err := SendEvent(path, "claude-code", raw, 400*time.Millisecond); err != nil || reduced {
			t.Fatalf("%s: reduced %v, %v", name, reduced, err)
		}
		if r := <-got; !bytes.Equal(r.msg, Envelope("claude-code", raw)) {
			t.Fatalf("%s: the daemon got %d bytes", name, len(r.msg))
		}
	}
}

// TestSendEventSplitsAShortBudget: with less than the hook's budget the
// whole event gets five eighths of it, and the copy still comes in time.
func TestSendEventSplitsAShortBudget(t *testing.T) {
	path := socketPath(t)
	got := largeNeverAcked(t, listen(t, path))
	// The budget is the machine's too: the three eighths left for the
	// copy are what reducing a megabyte and sending it take.
	budget := timingtest.Scale(t, 240*time.Millisecond)
	start := time.Now()
	reduced, err := SendEvent(path, "claude-code", largeWrite(1<<20), budget)
	if err != nil || !reduced {
		t.Fatalf("SendEvent: reduced %v, %v", reduced, err)
	}
	if took, bound := time.Since(start), timingtest.Plus(t, budget, 240*time.Millisecond); took > bound {
		t.Fatalf("SendEvent took %v, bound %v", took, bound)
	}
	<-got
	// On a slow machine the scaled budget's five eighths pass FullTry,
	// which is then what the whole event gets.
	if wait, whole := (<-got).at.Sub(start), min(FullTry, budget*5/8); wait < whole {
		t.Fatalf("the copy came after %v, before the %v the whole event gets of %v", wait, whole, budget)
	}
}

func swapReduce(t *testing.T, f func(string, []byte, int, string) []byte) {
	t.Helper()
	old := reduce
	reduce = f
	t.Cleanup(func() { reduce = old })
}

// TestSendEventSendsTheHeadWhenReducingFails: an event built to make
// reducing slow, or one that makes it panic, must still leave a record.
func TestSendEventSendsTheHeadWhenReducingFails(t *testing.T) {
	for name, f := range map[string]func(string, []byte, int, string) []byte{
		"slow": func(h string, raw []byte, limit int, reason string) []byte {
			time.Sleep(2 * time.Second)
			return Reduce(h, raw, limit, reason)
		},
		"panics": func(string, []byte, int, string) []byte { panic("reduce") },
	} {
		t.Run(name, func(t *testing.T) {
			swapReduce(t, f)
			path := socketPath(t)
			got := largeNeverAcked(t, listen(t, path))
			raw := largeWrite(1 << 20)
			const budget = 400 * time.Millisecond
			start := time.Now()
			reduced, err := SendEvent(path, "claude-code", raw, budget)
			if err != nil || !reduced {
				t.Fatalf("SendEvent: reduced %v, %v", reduced, err)
			}
			if took, bound := time.Since(start), timingtest.Scale(t, budget); took > bound {
				t.Fatalf("SendEvent took %v, bound %v", took, bound)
			}
			<-got
			small := (<-got).msg
			if len(small) > ReducedMax || !bytes.Contains(small, []byte(`reducing it took too long or failed, so this is the head of its text`)) ||
				!bytes.Contains(small, []byte(`"unparsed":true`)) || !bytes.Contains(small, []byte(`/w/big.txt`)) {
				t.Fatalf("the second message is not the head of the event: %.300s", small)
			}
		})
	}
}

func TestSendHeadIsAnEnvelopeOfTheHead(t *testing.T) {
	path := socketPath(t)
	got := serve(t, listen(t, path), 0, []byte{Ack})
	cut := []byte(`{"hook_event_name":"PreToolUse","tool_input":{"content":"` + strings.Repeat("A", 1<<20))
	if err := SendHead(path, "claude-code", cut, "cut at the cap", 400*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	msg := (<-got).msg
	var env struct {
		Harness string                     `json:"harness"`
		Event   map[string]json.RawMessage `json:"event"`
	}
	if err := json.Unmarshal(msg, &env); err != nil || env.Harness != "claude-code" || len(msg) > ReducedMax ||
		!bytes.Contains(msg, []byte(`"reason":"cut at the cap"`)) {
		t.Fatalf("message of %d bytes: %v\n%.200s", len(msg), err, msg)
	}
}
