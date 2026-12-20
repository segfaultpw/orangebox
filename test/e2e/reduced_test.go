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
	"github.com/segfaultpw/orangebox/internal/event"
	"github.com/segfaultpw/orangebox/internal/store"
)

// largeWrites are the hook events of n Write calls of 1 MiB each, every
// one with its own file and tool_use_id.
func largeWrites(t *testing.T, n int) [][]byte {
	t.Helper()
	out := make([][]byte, n)
	for k := range out {
		b, err := json.Marshal(map[string]any{
			"session_id": "writer", "cwd": "/w", "hook_event_name": "PreToolUse", "tool_name": "Write",
			"tool_use_id": fmt.Sprintf("toolu_write_%02d", k),
			"tool_input":  map[string]any{"file_path": fmt.Sprintf("/w/file-%02d.txt", k), "content": strings.Repeat("A", 1<<20)},
		})
		if err != nil {
			t.Fatal(err)
		}
		out[k] = b
	}
	return out
}

// holdByteBudget keeps the budget of large message bytes of this uid
// full: each of senders connections sends the first bytes of a message
// larger than the daemon reads at once, which takes room in the budget,
// and then nothing, until the daemon gives up on it; then it starts over.
// It returns a function that stops them and waits for them.
func holdByteBudget(t *testing.T, i *Instance, senders int) (stop func()) {
	t.Helper()
	start := client.Envelope("claude-code", nil)
	start = append(start[:len(start)-1], []byte(`{"session_id":"stall","tool_input":"`+strings.Repeat("s", client.SmallMessage+1024))...)
	var done atomic.Bool
	var wg sync.WaitGroup
	for range senders {
		wg.Go(func() {
			for !done.Load() {
				var dl net.Dialer
				c, err := dl.DialContext(context.Background(), "unix", i.Socket())
				if err != nil {
					time.Sleep(time.Millisecond)
					continue
				}
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				if _, err := c.Write(start); err == nil {
					_, _ = io.ReadAll(c)
				}
				_ = c.Close()
			}
		})
	}
	return func() {
		done.Store(true)
		wg.Wait()
	}
}

// TestLargeHookEventsAreRecordedUnderAFloodOfLargeMessages: the uid of
// the hooks holds its whole budget of large message bytes with stalled
// senders, the way an agent that floods the daemon with large messages
// would. Fifty hooks, each with a Write of 1 MiB, still each put their
// event on record, with the file it writes, within the hook's time and
// with exit 0: as the reduced copy, or whole when the daemon read it in
// time after all, or both when the ack of the whole came late. Without the flood the same fifty are
// recorded whole, and no copy is sent.
func TestLargeHookEventsAreRecordedUnderAFloodOfLargeMessages(t *testing.T) {
	if testing.Short() {
		t.Skip("timing test; skipped under -short")
	}
	writes := largeWrites(t, 50)
	for _, flood := range []bool{true, false} {
		t.Run(fmt.Sprintf("flood %v", flood), func(t *testing.T) {
			i := Start(t)
			if flood {
				stop := holdByteBudget(t, i, 48)
				defer stop()
				// The budget is full once the daemon has given up on the
				// first senders that had to wait for it.
				i.WaitFor("the byte budget to be held", func() bool {
					return len(findingsOfRule(t, i.Log(), "intake-bytes-full")) > 0
				})
			}
			took := make([]time.Duration, len(writes))
			limit := hookLimit(t)
			for k, w := range writes {
				r := RunHook(t, w, "--harness", "claude-code", "--socket", i.Socket())
				assertSilentZero(t, fmt.Sprintf("hook %d", k), r, limit)
				took[k] = r.Took
			}
			i.Stop()
			slices.Sort(took)

			byID := map[string][]store.Record{}
			for _, r := range events(i.Log()) {
				if ev := normOf(t, r); ev.SessionID == "writer" {
					byID[ev.ToolUseID] = append(byID[ev.ToolUseID], r)
				}
			}
			copies, whole, both := 0, 0, 0
			for k := range writes {
				id, path := fmt.Sprintf("toolu_write_%02d", k), fmt.Sprintf("/w/file-%02d.txt", k)
				recs := byID[id]
				var copied, full []store.Record
				for _, r := range recs {
					ev := normOf(t, r)
					if ev.ToolName != "Write" || !slices.Equal(ev.Paths, []string{path}) {
						t.Fatalf("hook %d: tool %q, paths %v, want Write of %s", k, ev.ToolName, ev.Paths, path)
					}
					if ev.Reduced {
						copied = append(copied, r)
					} else {
						full = append(full, r)
					}
				}
				switch {
				case len(copied)+len(full) == 0:
					t.Fatalf("the event of hook %d is not in the log", k)
				case len(copied) > 1 || len(full) > 1:
					t.Fatalf("hook %d: %d reduced copies and %d whole events", k, len(copied), len(full))
				case len(copied) == 1 && len(full) == 1:
					// The whole event was written after all, and its ack came
					// late: the copy says it is one, by the hash of what the
					// entry of the whole holds of its tool input.
					if m := copyOf(t, copied[0]); len(m.Members) == 0 || m.Members[0].SHA256 != truncatedSum(t, full[0]) {
						t.Fatalf("hook %d: the copy %+v does not name the whole event's tool input", k, m.Members)
					}
					both++
				case len(copied) == 1:
					copies++
					if copies == 1 {
						out := mustCLI(t, i.CLI("show", fmt.Sprint(copied[0].Body.Seq)), "show")
						for _, want := range []string{
							"\nreduced:  this is a reduced copy that orangebox hook sent: the daemon did not acknowledge the whole event within ",
							"          cut to its head: /tool_input/content, 1,048,576 bytes\n",
							`"file_path": "` + path + `"`,
						} {
							if !strings.Contains(out, want) {
								t.Fatalf("show of the reduced copy lacks %q:\n%s", want, out)
							}
						}
					}
				default:
					whole++
				}
			}
			t.Logf("flood %v: %d as reduced copies only, %d whole only, %d both; hook wall time p50 %v, max %v", flood, copies, whole, both, took[len(took)/2], took[len(took)-1])
			// Each stalled sender holds its room for two seconds, the
			// daemon's time to read a message, and a hook whose whole event
			// takes the room one of them leaves, within its part of the
			// budget, is recorded whole. Most cannot be.
			switch {
			case flood && copies+both < len(writes)*4/5:
				t.Fatalf("under the flood %d of %d events came as reduced copies, %d whole and %d both", copies, len(writes), whole, both)
			case !flood && whole != len(writes):
				t.Fatalf("without the flood %d of %d events came whole, %d as reduced copies and %d both", whole, len(writes), copies, both)
			}
			assertVerified(t, i, len(i.Log()))
		})
	}
}

// copyOf is the marker of a reduced copy's raw.
func copyOf(t *testing.T, r store.Record) event.Reduction {
	t.Helper()
	var top map[string]json.RawMessage
	if err := json.Unmarshal(r.Body.Raw, &top); err != nil {
		t.Fatal(err)
	}
	m, ok := event.ReductionOf(top)
	if !ok {
		t.Fatalf("entry %d is no reduced copy", r.Body.Seq)
	}
	return m
}

// truncatedSum is the hash the daemon's truncation record of a tool input
// over its cap gives.
func truncatedSum(t *testing.T, r store.Record) string {
	t.Helper()
	var raw struct {
		ToolInput struct {
			SHA256 string `json:"sha256"`
		} `json:"tool_input"`
	}
	if err := json.Unmarshal(r.Body.Raw, &raw); err != nil || raw.ToolInput.SHA256 == "" {
		t.Fatalf("entry %d has no truncation record of its tool input: %v", r.Body.Seq, err)
	}
	return raw.ToolInput.SHA256
}
