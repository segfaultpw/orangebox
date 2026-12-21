package daemon

import (
	"context"
	"encoding/json"
	"log"
	"time"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/store"
)

const (
	// clockEvery is how often the clocks are compared.
	clockEvery = 5 * time.Second
	// clockMargin is how far the wall clock may run ahead of the process
	// between two looks before it counts as sleep. Corrections of the
	// clock are smaller, and a pause shorter than this leaves no gap that
	// verify would ask about.
	clockMargin = 30 * time.Second
)

// clockWatch records a resume entry when the machine has slept, on a
// system that does not announce sleep to the daemon. It cannot know
// beforehand, so nothing is recorded before the sleep: it sees afterwards
// that the wall clock went on while the clock of this process, which
// stands still during sleep, did not. A clock that is set forward looks
// the same, and the entry says only what was seen.
type clockWatch struct {
	wall   func() time.Time
	mono   func() time.Duration
	ticks  <-chan time.Time
	margin time.Duration
	out    chan<- sideDraft
	log    *log.Logger

	// What the clocks showed at the last look.
	lastWall time.Time
	lastMono time.Duration
}

// realClocks are the wall clock and the clock of this process: the time
// since now, read from the monotonic clock.
func realClocks() (wall func() time.Time, mono func() time.Duration) {
	start := time.Now()
	// Round strips the monotonic reading, so the differences of wall times
	// are those of the wall clock.
	return func() time.Time { return time.Now().Round(0) }, func() time.Duration { return time.Since(start) }
}

// look compares the clocks with what they showed at the last look and
// returns the data of a resume entry when the machine slept in between.
func (w *clockWatch) look() (entry.ResumeData, bool) {
	nowWall, nowMono := w.wall(), w.mono()
	from, ahead := w.lastWall, nowWall.Sub(w.lastWall)-(nowMono-w.lastMono)
	w.lastWall, w.lastMono = nowWall, nowMono
	if ahead <= w.margin {
		return entry.ResumeData{}, false
	}
	return entry.ResumeData{
		Source:  entry.ResumeSourceClock,
		From:    from.UTC().Format(time.RFC3339Nano),
		To:      nowWall.UTC().Format(time.RFC3339Nano),
		Seconds: int64(ahead / time.Second),
	}, true
}

// run looks at the clocks on every tick until ctx is done.
func (w *clockWatch) run(ctx context.Context) {
	w.lastWall, w.lastMono = w.wall(), w.mono()
	for {
		select {
		case <-ctx.Done():
			return
		case <-w.ticks:
		}
		slept, ok := w.look()
		if !ok {
			continue
		}
		data, err := json.Marshal(slept)
		if err != nil {
			w.log.Printf("cannot record that the machine slept: %v", err)
			continue
		}
		select {
		case w.out <- sideDraft{Draft: store.Draft{Kind: entry.KindResume, Data: data}}:
		case <-ctx.Done():
			return
		}
	}
}
