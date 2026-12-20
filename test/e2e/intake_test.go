package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/client"
	"github.com/segfaultpw/orangebox/internal/detect"
)

// hookGaveUp is the time past which orangebox hook has stopped waiting for
// its ack: its budget of 400 ms and the start and exit of the process.
const hookGaveUp = 450 * time.Millisecond

// TestIdleConnectionsDoNotShutTheHooksOut: the hooks' own uid holds its
// whole cap of 1,024 connections to the ingest socket open and silent, and
// opens each again as soon as the daemon closes it. Three hundred hook
// events are recorded all the same, every one.
func TestIdleConnectionsDoNotShutTheHooksOut(t *testing.T) {
	if testing.Short() {
		t.Skip("holds a thousand connections; skipped under -short")
	}
	i := Start(t)
	const held = 1024
	var stop atomic.Bool
	var open, closedUnanswered atomic.Int64
	var holders sync.WaitGroup
	for range held {
		holders.Go(func() {
			for !stop.Load() {
				var dl net.Dialer
				c, err := dl.DialContext(context.Background(), "unix", i.Socket())
				if err != nil {
					time.Sleep(time.Millisecond)
					continue
				}
				open.Add(1)
				// Silent until the daemon closes it: at once when it makes
				// room for a newer connection, after two seconds otherwise.
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				if reply, _ := io.ReadAll(c); len(reply) == 0 {
					closedUnanswered.Add(1)
				}
				open.Add(-1)
				_ = c.Close()
			}
		})
	}
	i.WaitFor("the connections to be held", func() bool { return open.Load() >= held-8 })

	const hooks = 300
	took := make([]time.Duration, hooks)
	gaveUp := 0
	for k := range hooks {
		r := i.Hook("pretooluse_read")
		if r.Code != 0 || r.Stdout != "" || r.Stderr != "" {
			t.Fatalf("hook %d: exit %d, stdout %q, stderr %q", k, r.Code, r.Stdout, r.Stderr)
		}
		if took[k] = r.Took; r.Took > hookGaveUp {
			gaveUp++
		}
	}
	evicted := closedUnanswered.Load()
	stop.Store(true)
	holders.Wait()
	i.Stop()
	slices.Sort(took)
	t.Logf("hook wall time over %d runs while %d idle connections were held and %d of them closed by the daemon: p50 %v, p99 %v, max %v; %d gave up",
		hooks, held, evicted, took[hooks/2], took[hooks*99/100], took[hooks-1], gaveUp)
	recs := i.Log()
	if got := len(events(recs)); got != hooks {
		t.Fatalf("%d of %d hook events were recorded while the cap was held by idle connections", got, hooks)
	}
	if gaveUp != 0 {
		t.Fatalf("%d hooks gave up", gaveUp)
	}
	found := findingsOfRule(t, recs, "intake-conns-full")
	if len(found) == 0 || found[0].Severity != detect.High || !strings.Contains(found[0].Evidence, " limit=1024") {
		t.Fatalf("intake-conns-full findings: %+v", found)
	}
	assertVerified(t, i, len(recs))
}

// bigHook is a hook event of about size bytes in the session "big". Its
// bulk is the output of a tool, of which the daemon stores the first
// kilobytes and the hash: the message is large on the wire and in the
// daemon's memory, and small in the log.
func bigHook(t *testing.T, size int) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"session_id": "big", "hook_event_name": "PostToolUse", "tool_name": "Bash", "cwd": "/x",
		"tool_input":    map[string]any{"command": "cat big.log"},
		"tool_response": map[string]any{"stdout": strings.Repeat("a", size)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestLargeMessagesDoNotMakeTheHooksGiveUp: the hooks' own uid keeps 40,
// then 60, messages of almost 4 MiB each waiting for the daemon's one
// writer. A hook's event is written ahead of them and its ack comes in
// time, and the large messages are all recorded as well.
func TestLargeMessagesDoNotMakeTheHooksGiveUp(t *testing.T) {
	if testing.Short() {
		t.Skip("timing test; skipped under -short")
	}
	big := bigHook(t, 4<<20-4096)
	for _, senders := range []int{40, 60} {
		t.Run(fmt.Sprintf("%d senders", senders), func(t *testing.T) {
			i := Start(t)
			var stop atomic.Bool
			var sent atomic.Int64
			var wg sync.WaitGroup
			for range senders {
				wg.Go(func() {
					for !stop.Load() {
						if err := client.Send(i.Socket(), "claude-code", big, 60*time.Second); err != nil {
							t.Errorf("large message: %v", err)
							return
						}
						sent.Add(1)
					}
				})
			}
			i.WaitFor("the large messages to be flowing", func() bool { return sent.Load() >= int64(senders) })
			const hooks = 100
			took := make([]time.Duration, hooks)
			gaveUp := 0
			for k := range hooks {
				r := i.Hook("pretooluse_read")
				if r.Code != 0 || r.Stdout != "" || r.Stderr != "" {
					t.Fatalf("hook %d: exit %d, stdout %q, stderr %q", k, r.Code, r.Stdout, r.Stderr)
				}
				if took[k] = r.Took; r.Took > hookGaveUp {
					gaveUp++
				}
			}
			stop.Store(true)
			wg.Wait()
			i.Stop()
			slices.Sort(took)
			t.Logf("hook wall time over %d runs with %d parallel senders of %d KiB messages (%d of them recorded meanwhile): p50 %v, p99 %v, max %v; %d gave up",
				hooks, senders, len(big)>>10, sent.Load(), took[hooks/2], took[hooks*99/100], took[hooks-1], gaveUp)
			small, large := 0, int64(0)
			for _, r := range events(i.Log()) {
				if normOf(t, r).SessionID == "big" {
					large++
				} else {
					small++
				}
			}
			if small != hooks {
				t.Fatalf("%d of %d hook events were recorded", small, hooks)
			}
			if gaveUp != 0 {
				t.Fatalf("%d of %d hooks gave up", gaveUp, hooks)
			}
			// Every large message that was acked is on record: the small
			// ones did not starve them.
			if large != sent.Load() || large < int64(senders) {
				t.Fatalf("%d large messages recorded of %d acked", large, sent.Load())
			}
			// The log itself stays small: of a tool's output the daemon
			// stores the head and the hash.
			if n := logBytes(t, i); n > 32<<20 {
				t.Fatalf("the log grew to %d MiB", n>>20)
			}
		})
	}
}

// memoryBound is what the daemon's resident memory must stay under while
// three hundred large messages arrive at once.
const memoryBound = 400 << 20

// logBytes is the size of the segments of the instance's log.
func logBytes(t *testing.T, i *Instance) int64 {
	t.Helper()
	segs, err := filepath.Glob(filepath.Join(i.StateDir, "*.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var n int64
	for _, sg := range segs {
		fi, err := os.Stat(sg)
		if err != nil {
			t.Fatal(err)
		}
		n += fi.Size()
	}
	return n
}

// TestMemoryStaysBoundedUnderLargeSlowSenders: three hundred connections of
// the hooks' own uid each send a message of almost 4 MiB, slowly, all at
// once. The daemon holds at most its budget of those bytes: a reader with
// no room waits and is closed, and counted, when none comes. Its memory
// stays far below what the messages add up to, every hook's event is
// recorded meanwhile, and each large message is either recorded and acked
// or closed without an ack and counted, none lost in between.
func TestMemoryStaysBoundedUnderLargeSlowSenders(t *testing.T) {
	if testing.Short() {
		t.Skip("holds hundreds of megabytes on the wire; skipped under -short")
	}
	i := Start(t)
	big := client.Envelope("claude-code", bigHook(t, 4<<20-8192))
	const senders = 300
	var acked, closed atomic.Int64
	var wg sync.WaitGroup
	for range senders {
		wg.Go(func() {
			var dl net.Dialer
			c, err := dl.DialContext(context.Background(), "unix", i.Socket())
			if err != nil {
				t.Errorf("dial: %v", err)
				return
			}
			defer func() { _ = c.Close() }()
			_ = c.SetDeadline(time.Now().Add(2 * time.Minute))
			// A quarter of a megabyte at a time, with a pause: all three
			// hundred are in the middle of their message together.
			for rest := big; len(rest) > 0; {
				n := min(len(rest), 256<<10)
				if _, err := c.Write(rest[:n]); err != nil {
					break
				}
				rest = rest[n:]
				time.Sleep(10 * time.Millisecond)
			}
			_ = c.(*net.UnixConn).CloseWrite()
			if reply, _ := io.ReadAll(c); len(reply) == 1 && reply[0] == client.Ack {
				acked.Add(1)
			} else {
				closed.Add(1)
			}
		})
	}
	const hooks = 300
	gaveUp := 0
	took := make([]time.Duration, hooks)
	for k := range hooks {
		r := i.Hook("pretooluse_read")
		if r.Code != 0 || r.Stdout != "" || r.Stderr != "" {
			t.Fatalf("hook %d: exit %d, stdout %q, stderr %q", k, r.Code, r.Stdout, r.Stderr)
		}
		if took[k] = r.Took; r.Took > hookGaveUp {
			gaveUp++
		}
	}
	wg.Wait()
	peak := vmHWM(t, i.cmd.Process.Pid)
	i.Stop()
	slices.Sort(took)
	recs := i.Log()
	small, large := 0, int64(0)
	for _, r := range events(recs) {
		if normOf(t, r).SessionID == "big" {
			large++
		} else {
			small++
		}
	}
	counted := int64(0)
	for _, f := range findingsOfRule(t, recs, "intake-bytes-full") {
		var uid, n int
		var budget int64
		if _, err := fmt.Sscanf(f.Evidence, "uid=%d closed=%d budget=%d", &uid, &n, &budget); err != nil || budget != 64<<20 || f.Severity != detect.High {
			t.Fatalf("finding %+v: %v", f, err)
		}
		counted += int64(n)
	}
	t.Logf("%d senders of %d KiB each (%d MiB in all): %d recorded and acked, %d closed without an ack and %d counted in intake-bytes-full; peak resident memory of the daemon %d MiB; "+
		"hook wall time over %d runs meanwhile: p50 %v, p99 %v, max %v, %d gave up; the log grew to %d KiB",
		senders, len(big)>>10, senders*len(big)>>20, large, closed.Load(), counted, peak>>20, hooks, took[hooks/2], took[hooks*99/100], took[hooks-1], gaveUp, logBytes(t, i)>>10)
	if small != hooks || gaveUp != 0 {
		t.Fatalf("%d of %d hook events were recorded, %d hooks gave up", small, hooks, gaveUp)
	}
	if large != acked.Load() || acked.Load()+closed.Load() != senders {
		t.Fatalf("%d large messages recorded, %d acked, %d closed, of %d", large, acked.Load(), closed.Load(), senders)
	}
	if counted != closed.Load() {
		t.Fatalf("%d connections were closed without an ack and the findings count %d", closed.Load(), counted)
	}
	// Three hundred messages are 1.2 GiB. The budget is 64 MiB, and the
	// rest is the runtime, the writer's working copies and what the
	// collector has not given back yet.
	if peak > memoryBound {
		t.Fatalf("peak resident memory %d MiB, bound %d MiB", peak>>20, int64(memoryBound)>>20)
	}
	// What is stored of each is the head of the tool's output and its hash.
	if n := logBytes(t, i); n > 32<<20 {
		t.Fatalf("the log grew to %d MiB", n>>20)
	}
}

// TestStalledSendersDoNotShutTheHooksOut: 1,024 connections of the hooks'
// own uid each send ten bytes and then nothing. They hold their slots no
// more firmly than silent ones: three hundred hook events are recorded,
// every one.
func TestStalledSendersDoNotShutTheHooksOut(t *testing.T) {
	if testing.Short() {
		t.Skip("holds a thousand connections; skipped under -short")
	}
	i := Start(t)
	const held = 1024
	var stop atomic.Bool
	var open atomic.Int64
	var holders sync.WaitGroup
	for range held {
		holders.Go(func() {
			for !stop.Load() {
				var dl net.Dialer
				c, err := dl.DialContext(context.Background(), "unix", i.Socket())
				if err != nil {
					time.Sleep(time.Millisecond)
					continue
				}
				_, _ = c.Write([]byte("ten bytes!"))
				open.Add(1)
				_ = c.SetDeadline(time.Now().Add(4 * time.Second))
				_, _ = io.ReadAll(c)
				open.Add(-1)
				_ = c.Close()
			}
		})
	}
	i.WaitFor("the connections to be held", func() bool { return open.Load() >= held-8 })
	const hooks = 300
	gaveUp := 0
	took := make([]time.Duration, hooks)
	for k := range hooks {
		r := i.Hook("pretooluse_read")
		if r.Code != 0 || r.Stdout != "" || r.Stderr != "" {
			t.Fatalf("hook %d: exit %d, stdout %q, stderr %q", k, r.Code, r.Stdout, r.Stderr)
		}
		if took[k] = r.Took; r.Took > hookGaveUp {
			gaveUp++
		}
	}
	stop.Store(true)
	holders.Wait()
	i.Stop()
	slices.Sort(took)
	hooked, partial := 0, 0
	for _, r := range events(i.Log()) {
		if r.Body.Harness == "claude-code" {
			hooked++
		} else {
			partial++
		}
	}
	t.Logf("hook wall time over %d runs while %d connections had sent ten bytes and stalled: p50 %v, p99 %v, max %v; %d gave up; %d of the stalled senders' ten bytes were recorded when their time was up",
		hooks, held, took[hooks/2], took[hooks*99/100], took[hooks-1], gaveUp, partial)
	if hooked != hooks || gaveUp != 0 {
		t.Fatalf("%d of %d hook events were recorded, %d hooks gave up", hooked, hooks, gaveUp)
	}
}
