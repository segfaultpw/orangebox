package daemon

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"sync"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/entry"
)

// fakeClocks are a wall clock and a process clock that a test moves.
type fakeClocks struct {
	wall time.Time
	mono time.Duration
}

func (c *fakeClocks) advance(wall, mono time.Duration) {
	c.wall, c.mono = c.wall.Add(wall), c.mono+mono
}

// watching returns a clockWatch on clocks that has looked at them once.
func watching(clocks *fakeClocks) *clockWatch {
	w := &clockWatch{
		wall: func() time.Time { return clocks.wall }, mono: func() time.Duration { return clocks.mono },
		margin: 30 * time.Second, log: log.New(io.Discard, "", 0),
	}
	w.look()
	return w
}

var tenOClock = time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)

func TestClockWatchReportsASleep(t *testing.T) {
	clocks := &fakeClocks{wall: tenOClock}
	w := watching(clocks)
	clocks.advance(5*time.Second, 5*time.Second)
	if d, slept := w.look(); slept {
		t.Fatalf("slept while awake: %+v", d)
	}
	// The lid closes: ten minutes pass on the wall and five seconds for
	// the process.
	clocks.advance(600*time.Second, 5*time.Second)
	got, slept := w.look()
	want := entry.ResumeData{
		Source: entry.ResumeSourceClock,
		From:   "2026-12-21T10:00:05Z",
		To:     "2026-12-21T10:10:05Z",
		// What the wall clock ran ahead of the process: the sleep itself.
		Seconds: 595,
	}
	if !slept || got != want {
		t.Fatalf("resume data %+v %v, want %+v", got, slept, want)
	}
	clocks.advance(5*time.Second, 5*time.Second)
	if d, slept := w.look(); slept {
		t.Fatalf("the same sleep twice: %+v", d)
	}
}

// TestClockWatchIgnoresSmallSteps: a clock corrected by a few seconds, or
// set back, is not a sleep.
func TestClockWatchIgnoresSmallSteps(t *testing.T) {
	clocks := &fakeClocks{wall: tenOClock}
	w := watching(clocks)
	for name, step := range map[string][2]time.Duration{
		"30 s ahead, at the margin":      {35 * time.Second, 5 * time.Second},
		"set back an hour":               {-3600 * time.Second, 5 * time.Second},
		"in step":                        {5 * time.Second, 5 * time.Second},
		"the process ran, the wall less": {5 * time.Second, 90 * time.Second},
	} {
		clocks.advance(step[0], step[1])
		if d, slept := w.look(); slept {
			t.Errorf("%s: %+v", name, d)
		}
	}
}

func TestClockWatchReportsEachSleepOnce(t *testing.T) {
	clocks := &fakeClocks{wall: tenOClock}
	w := watching(clocks)
	for i, sleep := range []time.Duration{31 * time.Second, 8 * time.Hour} {
		clocks.advance(sleep+5*time.Second, 5*time.Second)
		if d, slept := w.look(); !slept || d.Seconds != int64(sleep/time.Second) {
			t.Fatalf("sleep %d: %+v %v, want %d seconds", i, d, slept, int64(sleep/time.Second))
		}
		clocks.advance(5*time.Second, 5*time.Second)
		if d, slept := w.look(); slept {
			t.Fatalf("sleep %d reported again: %+v", i, d)
		}
	}
}

// TestClockWatchWritesAResumeEntry: on a tick after a sleep the watcher
// hands the pipeline a resume entry with the data, and waits for nobody.
func TestClockWatchWritesAResumeEntry(t *testing.T) {
	// The wall clock runs an hour for every second of the process, so
	// every look after the first sees a sleep, whenever it happens.
	start := time.Now()
	out := make(chan sideDraft)
	ticks := make(chan time.Time)
	w := &clockWatch{
		wall: func() time.Time { return tenOClock.Add(3600 * time.Since(start)) }, mono: func() time.Duration { return time.Since(start) },
		ticks: ticks, margin: time.Nanosecond, out: out, log: log.New(io.Discard, "", 0),
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); w.run(ctx) }()
	time.Sleep(time.Millisecond)
	ticks <- time.Time{}
	sd := <-out
	var d entry.ResumeData
	if err := json.Unmarshal(sd.Data, &d); err != nil || sd.Kind != entry.KindResume || sd.synced != nil || d.Source != entry.ResumeSourceClock {
		t.Fatalf("draft %+v with data %s: %v", sd.Draft, sd.Data, err)
	}
	for _, ts := range []string{d.From, d.To} {
		if _, err := time.Parse(time.RFC3339Nano, ts); err != nil {
			t.Fatalf("time %q: %v", ts, err)
		}
	}
	// It stops with its context while an entry has nowhere to go.
	time.Sleep(time.Millisecond)
	ticks <- time.Time{}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the watcher did not stop while its entry had nowhere to go")
	}
}

func TestRealClocksAgreeWhileAwake(t *testing.T) {
	wall, mono := realClocks()
	w0, m0 := wall(), mono()
	time.Sleep(20 * time.Millisecond)
	dw, dm := wall().Sub(w0), mono()-m0
	if dm < 20*time.Millisecond || dw < 20*time.Millisecond || (dw-dm).Abs() > time.Second {
		t.Fatalf("wall advanced %v and the process clock %v", dw, dm)
	}
}

// TestDaemonRecordsAResumeAfterASleep: a daemon that reads sleep off the
// clocks appends one resume entry for a sleep, with what the clocks showed,
// among the events it records.
func TestDaemonRecordsAResumeAfterASleep(t *testing.T) {
	var mu sync.Mutex
	clocks := &fakeClocks{wall: tenOClock}
	ticks := make(chan time.Time)
	e := newEnv(t)
	e.setup = func(d *Daemon) {
		d.clockSleep = true
		d.clocks = &clockWatch{
			wall:  func() time.Time { mu.Lock(); defer mu.Unlock(); return clocks.wall },
			mono:  func() time.Duration { mu.Lock(); defer mu.Unlock(); return clocks.mono },
			ticks: ticks, margin: clockMargin,
		}
	}
	r := e.start()
	r.send("claude-code", fixture(t, "stop"))
	ticks <- time.Time{}
	mu.Lock()
	clocks.advance(600*time.Second, 5*time.Second)
	mu.Unlock()
	ticks <- time.Time{}
	ticks <- time.Time{}
	r.waitFor("the resume entry", func() bool { return countKind(r.records(), entry.KindResume) == 1 })
	r.send("claude-code", fixture(t, "stop"))
	r.stop()

	var got []entry.Kind
	for _, rec := range e.records() {
		switch rec.Body.Kind {
		case entry.KindEvent, entry.KindSuspend:
			got = append(got, rec.Body.Kind)
		case entry.KindResume:
			got = append(got, rec.Body.Kind)
			var d entry.ResumeData
			if err := json.Unmarshal(rec.Body.Data, &d); err != nil || rec.Body.Peer != nil {
				t.Fatalf("resume entry %s from %+v: %v", rec.Body.Data, rec.Body.Peer, err)
			}
			if d.Source != entry.ResumeSourceClock || d.Seconds != 595 || d.To != "2026-12-21T10:10:00Z" {
				t.Fatalf("resume data %+v", d)
			}
		}
	}
	if want := []entry.Kind{entry.KindEvent, entry.KindResume, entry.KindEvent}; len(got) != len(want) || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Fatalf("kinds = %v, want %v", got, want)
	}
}
