package daemon

import (
	"encoding/json"
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/client"
	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/event"
	"github.com/segfaultpw/orangebox/internal/store"
	"github.com/segfaultpw/orangebox/internal/timingtest"
)

func queued(seq uint64, size int) observed {
	return observed{b: entry.Body{Seq: seq, Raw: json.RawMessage(strings.Repeat("x", size))}}
}

func TestObserverQueueBounds(t *testing.T) {
	q := newObsQueue(3, 100)
	for seq, want := range map[uint64]bool{1: true} {
		if got := q.push(queued(seq, 40)); got != want {
			t.Fatalf("push %d: %v", seq, got)
		}
	}
	if !q.push(queued(2, 60)) || q.bytes != 100 {
		t.Fatalf("a push that fills the bytes exactly: %d bytes queued", q.bytes)
	}
	if q.push(queued(3, 1)) {
		t.Fatal("a push past the bytes was taken")
	}
	if q.push(queued(3, 0)) != true || q.push(queued(4, 0)) {
		t.Fatal("the bound on the number of events")
	}
	o, ok := q.pop()
	if !ok || o.b.Seq != 1 || q.bytes != 60 || q.busy != 1 {
		t.Fatalf("pop: %d %v, %d bytes, busy %d", o.b.Seq, ok, q.bytes, q.busy)
	}
	if !q.push(queued(5, 40)) {
		t.Fatal("no room after a pop")
	}
	// What is given up: the event being read and those queued.
	if n, first, last, handing := q.abandon(); n != 4 || first != 1 || last != 5 || handing || q.bytes != 0 || q.items != nil {
		t.Fatalf("abandon: %d events, %d to %d, handing %v", n, first, last, handing)
	}
	if _, ok := q.pop(); ok {
		t.Fatal("pop after abandon")
	}
	// Its drafts are then not to be sent: the event was counted.
	if q.hand() {
		t.Fatal("drafts of an event that was given up are still handed over")
	}

	// An event whose drafts are on their way is not given up: it was
	// analysed, and the pipeline takes the drafts.
	q = newObsQueue(3, 100)
	q.push(queued(1, 10))
	q.push(queued(2, 10))
	q.pop()
	if !q.hand() {
		t.Fatal("no hand-over from a queue that is in use")
	}
	if n, first, last, handing := q.abandon(); n != 1 || first != 2 || last != 2 || !handing {
		t.Fatalf("abandon during a hand-over: %d events, %d to %d, handing %v", n, first, last, handing)
	}

	// A closed queue gives what it holds and then ends; done clears the
	// event being read.
	q = newObsQueue(3, 100)
	q.push(queued(7, 10))
	q.close()
	if q.push(queued(8, 1)) {
		t.Fatal("push after close")
	}
	if o, ok := q.pop(); !ok || o.b.Seq != 7 {
		t.Fatal("a closed queue lost an event")
	}
	q.done()
	if _, ok := q.pop(); ok {
		t.Fatal("pop on a closed and empty queue")
	}
	if n, _, _, handing := q.abandon(); n != 0 || handing {
		t.Fatalf("abandon of an empty queue: %d", n)
	}
	// pop waits for a push.
	q = newObsQueue(3, 100)
	got := make(chan uint64)
	go func() {
		o, _ := q.pop()
		got <- o.b.Seq
	}()
	time.Sleep(10 * time.Millisecond)
	q.push(queued(9, 1))
	if seq := <-got; seq != 9 {
		t.Fatalf("pop gave %d", seq)
	}
}

// TestEventOfIsTheEventOfTheDraft: the event the observers are given,
// made from the stored entry when its turn comes, is the one the draft
// was made with.
func TestEventOfIsTheEventOfTheDraft(t *testing.T) {
	d := New(newEnv(t).cfg, "")
	msgs := map[string]*request{
		"not an envelope": {msg: []byte("plain text, no JSON")},
		"cut":             {msg: client.Envelope("claude-code", fixture(t, "pretooluse_bash"))[:200], cut: true},
		"unknown harness": {msg: client.Envelope("some-harness", []byte(`{"a":["curl http://203.0.113.7/x"],"b":{"c":"d"}}`))},
		"no object":       {msg: client.Envelope("claude-code", []byte(`"a string"`))},
	}
	for _, name := range []string{"pretooluse_bash", "pretooluse_write", "pretooluse_edit", "pretooluse_mcp", "userpromptsubmit", "configchange", "permissiondenied", "sessionend"} {
		msgs[name] = &request{msg: client.Envelope("claude-code", fixture(t, name))}
	}
	for name, r := range msgs {
		dr, want, wrapped, received := d.draft(r)
		o := observed{b: entry.Body{Seq: 1, Harness: dr.Harness, Norm: dr.Norm, Raw: dr.Raw}, unparsed: wrapped, whole: wholeFor(dr.Raw, received, wrapped, false)}
		if got := eventOf(&o); !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n got %+v\nwant %+v", name, got, want)
		}
		// An entry stored without its raw gives the same event.
		marker := degradedMarker(received, wrapped, r.cut)
		whole := wholeFor(dr.Raw, received, wrapped, true)
		low := observed{b: entry.Body{Seq: 1, Harness: dr.Harness, Raw: marker}, unparsed: wrapped, whole: whole}
		if got := eventOf(&low); !reflect.DeepEqual(got, want) {
			t.Errorf("%s, degraded:\n got %+v\nwant %+v", name, got, want)
		}
		if low.size() != len(whole)+len(marker) {
			t.Errorf("%s, degraded: size %d", name, low.size())
		}
		if o.size() != len(dr.Raw) {
			t.Errorf("%s: size %d", name, o.size())
		}
	}

	// With a cap the inputs are over, the raw holds only the head of each,
	// and the event is still read whole, from the event as it came.
	d.cfg.InputMaxBytes = 16
	trimmed := 0
	for name, r := range msgs {
		dr, want, wrapped, received := d.draft(r)
		whole := wholeFor(dr.Raw, received, wrapped, false)
		if whole != nil {
			trimmed++
		}
		o := observed{b: entry.Body{Seq: 1, Harness: dr.Harness, Norm: dr.Norm, Raw: dr.Raw}, unparsed: wrapped, whole: whole}
		if got := eventOf(&o); !reflect.DeepEqual(got, want) {
			t.Errorf("%s, trimmed:\n got %+v\nwant %+v", name, got, want)
		}
		if o.size() != len(dr.Raw)+len(whole) {
			t.Errorf("%s, trimmed: size %d", name, o.size())
		}
	}
	if trimmed < 5 {
		t.Fatalf("test setup: %d of the events were trimmed", trimmed)
	}
}

// gate is an observer that waits until it is opened, and notes the
// entries it was given.
type gate struct {
	open chan struct{}
	mu   sync.Mutex
	seen []uint64
}

func (g *gate) OnEntry(b entry.Body, ev *event.Event) []store.Draft {
	<-g.open
	g.mu.Lock()
	g.seen = append(g.seen, b.Seq)
	g.mu.Unlock()
	if ev.Command == "" {
		return nil
	}
	return []store.Draft{findingDraft(detect.Finding{Rule: "seen", Severity: detect.Info, Message: "seen", Ref: b.Seq})}
}

func bigHook(t *testing.T, session string, size int) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"session_id": session, "hook_event_name": "PreToolUse", "tool_name": "Bash",
		"tool_input": map[string]any{"command": "echo " + strings.Repeat("x", size)},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestFullQueueSkipsAnalysisAndSaysSo: with the observers busy, events
// past the bound on queued text are stored and acked at once, are not
// analysed, and a finding says so: one per session at once, and one more
// a second later that counts the rest.
func TestFullQueueSkipsAnalysisAndSaysSo(t *testing.T) {
	e := newEnv(t)
	e.queueBytes = 64 << 10
	g := &gate{open: make(chan struct{})}
	var once sync.Once
	t.Cleanup(func() { once.Do(func() { close(g.open) }) })
	r := e.start(g)
	// The observer never takes the events past the first, so the ack has
	// nothing to wait for but the machine.
	ackBudget := timingtest.Scale(t, 200*time.Millisecond)
	send := func(session string) uint64 {
		t.Helper()
		start := time.Now()
		if err := client.Send(r.cfg.IngestSocket(), "claude-code", bigHook(t, session, 20<<10), ackBudget); err != nil {
			t.Fatalf("the ack waited: %v", err)
		}
		if took := time.Since(start); took > ackBudget {
			t.Fatalf("Send took %v, bound %v", took, ackBudget)
		}
		return lastOfKind(t, r.records(), entry.KindEvent).Body.Seq
	}
	// The first is with the observer, three more fit in 64 KiB.
	first := send("a")
	r.waitFor("the observer to take the first event", func() bool {
		r.d.obsQ.mu.Lock()
		defer r.d.obsQ.mu.Unlock()
		return r.d.obsQ.busy == first
	})
	fits := []uint64{first, send("a"), send("a"), send("a")}
	var skippedA []uint64
	for range 6 {
		skippedA = append(skippedA, send("a"))
	}
	skippedB := send("b")
	limits := func() []detect.Finding {
		var out []detect.Finding
		for _, f := range findings(t, r.records()) {
			if f.Rule == detect.RuleAnalysisLimit {
				out = append(out, f)
			}
		}
		return out
	}
	// At once: one finding for the first skipped event of each session.
	// It is written after the ack of its event.
	r.waitFor("the findings of the first skipped events", func() bool { return len(limits()) >= 2 })
	got := limits()
	want := []detect.Finding{
		{Rule: "analysis-limit", Severity: detect.High, Message: queueFull, Ref: skippedA[0]},
		{Rule: "analysis-limit", Severity: detect.High, Message: queueFull, Ref: skippedB},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("findings at once:\n got %+v\nwant %+v", got, want)
	}
	// A second later: the other five of session a, in one.
	r.waitFor("the count of the skipped events", func() bool { return len(limits()) == 3 })
	last := limits()[2]
	wantMsg := fmt.Sprintf("%s; 5 events of the session were not analysed since the last such finding, the entries %d to %d", queueFull, skippedA[1], skippedA[5])
	if last.Ref != skippedA[1] || last.Message != wantMsg || last.Severity != detect.High {
		t.Fatalf("finding %+v, want %q for entry %d", last, wantMsg, skippedA[1])
	}
	// The observers then get what was queued, and nothing of what was not.
	once.Do(func() { close(g.open) })
	r.waitFor("the queued events to be read", func() bool {
		g.mu.Lock()
		defer g.mu.Unlock()
		return len(g.seen) == len(fits)
	})
	r.stop()
	g.mu.Lock()
	defer g.mu.Unlock()
	if !reflect.DeepEqual(g.seen, fits) {
		t.Fatalf("the observer read %v, want %v", g.seen, fits)
	}
	if n := len(limits()); n != 3 {
		t.Fatalf("%d findings in the end, want 3", n)
	}
	recs := e.records()
	if recs[len(recs)-1].Body.Kind != entry.KindDaemonStop {
		t.Fatalf("kinds = %v", kinds(recs))
	}
}

// TestSkippedEventsAreToldAtShutdown: a count that is still waiting for
// its second is written before the daemon stops.
func TestSkippedEventsAreToldAtShutdown(t *testing.T) {
	e := newEnv(t)
	e.queueBytes = 1
	e.drainLimit = 50 * time.Millisecond
	g := &gate{open: make(chan struct{})}
	r := e.start(g)
	defer close(g.open)
	for range 3 {
		r.send("claude-code", bigHook(t, "a", 100))
	}
	r.waitFor("the finding of the first skipped event", func() bool { return len(findings(t, e.records())) >= 1 })
	r.stop()
	var msgs []string
	for _, f := range findings(t, e.records()) {
		msgs = append(msgs, f.Message)
	}
	if len(msgs) != 2 || msgs[0] != queueFull || !strings.Contains(msgs[1], "2 events of the session were not analysed") {
		t.Fatalf("findings %q", msgs)
	}
	recs := e.records()
	if recs[len(recs)-1].Body.Kind != entry.KindDaemonStop {
		t.Fatalf("kinds = %v", kinds(recs))
	}
}

// TestShutdownDoesNotWaitForAStuckObserver: a shutdown gives the observers
// shutdownDrain, then records how many stored events were not analysed and
// stops.
func TestShutdownDoesNotWaitForAStuckObserver(t *testing.T) {
	e := newEnv(t)
	g := &gate{open: make(chan struct{})}
	r := e.start(g)
	defer close(g.open)
	var seqs []uint64
	for range 3 {
		r.send("claude-code", bigHook(t, "a", 100))
		seqs = append(seqs, lastOfKind(t, r.records(), entry.KindEvent).Body.Seq)
	}
	start := time.Now()
	r.cancel()
	select {
	case err := <-r.errc:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(timingtest.Plus(t, shutdownDrain, 3*time.Second)):
		t.Fatal("the daemon did not stop")
	}
	r.done = true
	if took, bound := time.Since(start), timingtest.Plus(t, shutdownDrain, 1500*time.Millisecond); took < shutdownDrain || took > bound {
		t.Fatalf("stopping took %v, want about %v and at most %v", took, shutdownDrain, bound)
	}
	recs := e.records()
	n := len(recs)
	if n < 2 || recs[n-1].Body.Kind != entry.KindDaemonStop || recs[n-2].Body.Kind != entry.KindFinding {
		t.Fatalf("kinds = %v", kinds(recs))
	}
	fs := findings(t, recs)
	want := detect.Finding{
		Rule: "analysis-limit", Severity: detect.High, Ref: seqs[0],
		Message: fmt.Sprintf("not analysed: the daemon stopped with 3 stored events still waiting for detection, the entries %d to %d", seqs[0], seqs[2]),
	}
	if len(fs) != 1 || !reflect.DeepEqual(fs[0], want) {
		t.Fatalf("findings %+v, want %+v", fs, want)
	}
}

// TestShutdownLetsTheObserversFinish: what the observers get through
// within the time is written, and nothing is said of what is not there.
func TestShutdownLetsTheObserversFinish(t *testing.T) {
	e := newEnv(t)
	g := &gate{open: make(chan struct{})}
	r := e.start(g)
	for range 4 {
		r.send("claude-code", bigHook(t, "a", 100))
	}
	time.AfterFunc(200*time.Millisecond, func() { close(g.open) })
	r.stop()
	fs := findings(t, e.records())
	if len(fs) != 4 {
		t.Fatalf("findings %+v", fs)
	}
	for _, f := range fs {
		if f.Rule != "seen" {
			t.Fatalf("finding %+v", f)
		}
	}
}

// TestQueuedEventHoldsOneCopyOfItsText: what an event costs while it
// waits for the observers is its raw text once, not that and the parsed
// event and the read buffer.
func TestQueuedEventHoldsOneCopyOfItsText(t *testing.T) {
	e := newEnv(t)
	e.drainLimit = 50 * time.Millisecond
	g := &gate{open: make(chan struct{})}
	r := e.start(g)
	defer close(g.open)
	heap := func() uint64 {
		runtime.GC()
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	r.send("claude-code", bigHook(t, "a", 100))
	before := heap()
	const n, size = 32, 1 << 20
	for range n {
		r.send("claude-code", bigHook(t, "a", size))
	}
	// An event is queued after its ack.
	var queuedBytes, queuedItems int
	r.waitFor("the events to be queued", func() bool {
		r.d.obsQ.mu.Lock()
		defer r.d.obsQ.mu.Unlock()
		queuedBytes, queuedItems = r.d.obsQ.bytes, len(r.d.obsQ.items)
		return queuedItems == n
	})
	held := heap() - before
	t.Logf("%d events of 1 MiB queued: %d bytes accounted, %.2f MiB of heap for each queued MiB", queuedItems, queuedBytes, float64(held)/float64(queuedBytes))
	if queuedItems != n || queuedBytes < n*size || queuedBytes > n*(size+4096) {
		t.Fatalf("%d events and %d bytes queued", queuedItems, queuedBytes)
	}
	if held > uint64(queuedBytes)*3/2 {
		t.Fatalf("%d bytes of heap for %d queued", held, queuedBytes)
	}
}

// TestShutdownTellsSkipsBeforeTheStopCount: the events the queue had no
// room for are told before the count of those it still held, which with
// daemon_stop is the end of the log.
func TestShutdownTellsSkipsBeforeTheStopCount(t *testing.T) {
	e := newEnv(t)
	e.queueBytes = 300
	e.drainLimit = 50 * time.Millisecond
	g := &gate{open: make(chan struct{})}
	r := e.start(g)
	defer close(g.open)
	// One with the observer, one queued, three that do not fit.
	first := r.sendEvent(bigHook(t, "a", 100))
	r.waitFor("the observer to take the first event", func() bool {
		r.d.obsQ.mu.Lock()
		defer r.d.obsQ.mu.Unlock()
		return r.d.obsQ.busy == first
	})
	second := r.sendEvent(bigHook(t, "a", 100))
	for range 3 {
		r.send("claude-code", bigHook(t, "a", 100))
	}
	r.waitFor("the finding of the first skipped event", func() bool { return len(findings(t, e.records())) >= 1 })
	r.stop()
	var msgs []string
	for _, f := range findings(t, e.records()) {
		msgs = append(msgs, f.Message)
	}
	want := fmt.Sprintf("not analysed: the daemon stopped with 2 stored events still waiting for detection, the entries %d to %d", first, second)
	if len(msgs) != 3 || msgs[0] != queueFull || !strings.Contains(msgs[1], "2 events of the session were not analysed") || msgs[2] != want {
		t.Fatalf("findings %q, want the last to be %q", msgs, want)
	}
	recs := e.records()
	if n := len(recs); recs[n-1].Body.Kind != entry.KindDaemonStop || recs[n-2].Body.Kind != entry.KindFinding {
		t.Fatalf("kinds = %v", kinds(recs))
	}
}

// slowThenStuck is an observer that takes a while over the first event
// and never returns from the second.
type slowThenStuck struct {
	open chan struct{}
	n    int
}

func (o *slowThenStuck) OnEntry(b entry.Body, _ *event.Event) []store.Draft {
	if o.n++; o.n > 1 {
		<-o.open
		return nil
	}
	time.Sleep(20 * time.Millisecond)
	return []store.Draft{findingDraft(detect.Finding{Rule: "seen", Severity: detect.Info, Message: "seen", Ref: b.Seq})}
}

// TestShutdownCountsOnlyWhatWasNotAnalysed: an event whose findings were
// written is not among those a shutdown reports as not analysed.
func TestShutdownCountsOnlyWhatWasNotAnalysed(t *testing.T) {
	e := newEnv(t)
	e.drainLimit = 300 * time.Millisecond
	o := &slowThenStuck{open: make(chan struct{})}
	r := e.start(o)
	defer close(o.open)
	first := r.sendEvent(bigHook(t, "a", 100))
	second := r.sendEvent(bigHook(t, "a", 100))
	third := r.sendEvent(bigHook(t, "a", 100))
	r.stop()
	fs := findings(t, e.records())
	want := fmt.Sprintf("not analysed: the daemon stopped with 2 stored events still waiting for detection, the entries %d to %d", second, third)
	if len(fs) != 2 || fs[0].Rule != "seen" || fs[0].Ref != first || fs[1].Message != want {
		t.Fatalf("findings %+v, want one for entry %d and %q", fs, first, want)
	}
}
