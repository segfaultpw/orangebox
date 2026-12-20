package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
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

// bigHook is a Bash hook event of about size bytes in the session "big".
func bigHook(t *testing.T, size int) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"session_id": "big", "hook_event_name": "PreToolUse", "tool_name": "Bash", "cwd": "/x",
		"tool_input": map[string]any{"command": "echo " + strings.Repeat("a", size)},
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
		})
	}
}
