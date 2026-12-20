package daemon

import (
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/client"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/store"
)

// largeEvent is an event whose message is past smallMessage.
func largeEvent(t *testing.T) []byte {
	t.Helper()
	return bashHook(t, "echo "+strings.Repeat("b", 2*smallMessage))
}

func isLarge(rec store.Record) bool {
	return rec.Body.Kind == entry.KindEvent && len(rec.Body.Raw) > smallMessage
}

// TestSmallMessagesAreServedAheadOfLargeOnes: with small and large messages
// all waiting for the one writer, the small ones go first, and a large one
// goes after every eight of them, so neither kind waits for the whole of
// the other.
func TestSmallMessagesAreServedAheadOfLargeOnes(t *testing.T) {
	e := newEnv(t)
	g := withGate(e)
	r := e.start()
	uid := uint64(os.Getuid())
	var senders sync.WaitGroup
	send := func(raw []byte) {
		senders.Go(func() {
			if err := client.Send(r.cfg.IngestSocket(), "claude-code", raw, waitLimit); err != nil {
				t.Errorf("send: %v", err)
			}
		})
	}
	// One small message is in the store's hands, which does not move.
	send(fixture(t, "stop"))
	r.waitFor("the first message to reach the store", func() bool { return g.waiting.Load() == 1 })
	// Six large and twenty small ones queue up behind it, the large first.
	const large, small = 6, 20
	for range large {
		send(largeEvent(t))
	}
	r.waitFor("the large messages to wait", func() bool { return r.d.ingest.deliveredOf(uid) == 1+large })
	for range small {
		send(fixture(t, "stop"))
	}
	r.waitFor("every message to wait", func() bool { return r.d.ingest.deliveredOf(uid) == 1+large+small })
	close(g.open)
	senders.Wait()
	r.stop()

	var order []bool
	for _, rec := range r.records() {
		if rec.Body.Kind == entry.KindEvent {
			order = append(order, isLarge(rec))
		}
	}
	if len(order) != 1+large+small {
		t.Fatalf("%d events recorded of %d", len(order), 1+large+small)
	}
	text := make([]byte, len(order))
	for i, l := range order {
		text[i] = 's'
		if l {
			text[i] = 'L'
		}
	}
	// The message in the store's hands was small. Then small ones while a
	// large one has not waited for eight of them, then that large one.
	if !strings.HasPrefix(string(text), "ss") {
		t.Fatalf("order %s: a large message was written ahead of the small ones that waited", text)
	}
	run, seenLarge := 0, 0
	for _, c := range text {
		switch {
		case c == 'L':
			run, seenLarge = 0, seenLarge+1
		case seenLarge < large:
			if run++; run > smallPerLarge {
				t.Fatalf("order %s: more than %d small messages went ahead of a large one that waited", text, smallPerLarge)
			}
		}
	}
	if first := strings.IndexByte(string(text), 'L'); first < smallPerLarge-1 || first > smallPerLarge {
		t.Fatalf("order %s: the first large message was written after %d small ones, want %d", text, first, smallPerLarge)
	}
}

// slowLarge is a store that takes its time over large events.
type slowLarge struct {
	*store.Store
	delay time.Duration
}

func (s *slowLarge) Append(d store.Draft) (entry.Body, error) {
	if len(d.Raw) > smallMessage {
		time.Sleep(s.delay)
	}
	return s.Store.Append(d)
}

// TestLargeAppendsDoNotHoldUpSmallAcks: twenty senders keep large messages
// waiting for a writer that takes 30 ms over each. A small event's ack
// waits behind one of them at most, not behind the queue, and every large
// message is recorded although small ones keep coming.
func TestLargeAppendsDoNotHoldUpSmallAcks(t *testing.T) {
	if testing.Short() {
		t.Skip("timing test; skipped under -short")
	}
	const delay = 30 * time.Millisecond
	e := newEnv(t)
	e.wrap = func(s *store.Store) appender { return &slowLarge{Store: s, delay: delay} }
	r := e.start()
	big := largeEvent(t)
	const senders, each = 20, 3
	var sent atomic.Int64
	var wg sync.WaitGroup
	for range senders {
		wg.Go(func() {
			for range each {
				if err := client.Send(r.cfg.IngestSocket(), "claude-code", big, waitLimit); err != nil {
					t.Errorf("large message: %v", err)
					return
				}
				sent.Add(1)
			}
		})
	}
	r.waitFor("the large messages to queue up", func() bool { return r.d.ingest.deliveredOf(uint64(os.Getuid())) >= senders/2 })
	small := fixture(t, "stop")
	var took []time.Duration
	for sent.Load() < senders*each {
		start := time.Now()
		if err := client.Send(r.cfg.IngestSocket(), "claude-code", small, waitLimit); err != nil {
			t.Fatalf("small event: %v", err)
		}
		took = append(took, time.Since(start))
	}
	wg.Wait()
	r.stop()
	slices.Sort(took)
	n := len(took)
	t.Logf("small ack over %d events while %d large appends of %v each were queued: p50 %v, p99 %v, max %v", n, senders*each, delay, took[n/2], took[n*99/100], took[n-1])
	// First in, first out would make each small event wait for some twenty
	// large appends, 600 ms. One in progress and one that had its turn
	// after eight small ones are 60 ms.
	if took[n*99/100] > 5*delay {
		t.Fatalf("p99 of the small acks is %v with large appends of %v", took[n*99/100], delay)
	}
	larges, smalls := 0, 0
	for _, rec := range r.records() {
		switch {
		case isLarge(rec):
			larges++
		case rec.Body.Kind == entry.KindEvent:
			smalls++
		}
	}
	if larges != senders*each || smalls != n {
		t.Fatalf("%d large and %d small events recorded, want %d and %d", larges, smalls, senders*each, n)
	}
}
