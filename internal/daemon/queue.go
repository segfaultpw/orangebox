package daemon

import (
	"encoding/base64"
	"encoding/json"
	"strconv"
	"sync"
	"time"

	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/event"
)

const (
	// observeQueue and observeQueueBytes bound the stored events waiting
	// for the observers, by number and by the size of their text. An event that does not fit is not analysed and
	// a finding says so: the pipeline never waits for the observers, and a
	// flood of large events cannot hold memory or put off the findings of
	// what comes after it without bound.
	observeQueue      = 4096
	observeQueueBytes = 64 << 20
	// shutdownDrain is how long a shutdown lets the observers work on what
	// is queued before it records what is left and stops.
	shutdownDrain = 5 * time.Second
	// skipEvery is the least time between two findings that say events of
	// one session were not analysed; the later one counts those between.
	skipEvery = time.Second
	// maxSkipSessions bounds the sessions counted apart for that; the
	// sessions past it share one count.
	maxSkipSessions = 1024
)

// queueFull is the message of the finding for an event that was stored
// and not analysed.
const queueFull = "not analysed: the detection queue is full"

// observed is one stored event waiting for the observers. It holds the
// stored entry without its norm, and so one copy of the event's text, its
// raw, and the event as it came only when the raw holds less: the event
// the observers read is made from that when its turn comes, see eventOf.
type observed struct {
	b entry.Body
	// unparsed says the entry's raw is the wrapper of a message that was
	// no envelope, see unparsed.
	unparsed bool
	// whole is the event as it came, when the entry holds less of it: a
	// raw whose tool input was trimmed, or none below the free-space floor,
	// see degradedRaw.
	whole json.RawMessage
	// redact says the secrets in the findings on it are to be replaced.
	redact bool
}

func (o *observed) size() int { return len(o.b.Raw) + len(o.whole) }

// obsQueue is the queue between the pipeline goroutine, which pushes, and
// the observer goroutine, which pops.
type obsQueue struct {
	maxLen, maxBytes int

	mu    sync.Mutex
	ready *sync.Cond
	items []observed
	bytes int
	// busy is the entry the observers are reading, 0 for none, and handing
	// says its drafts are on their way to the pipeline, see hand.
	busy    uint64
	handing bool
	// closed says nothing more is pushed; gone that what was queued has
	// been given up.
	closed, gone bool
}

func newObsQueue(maxLen, maxBytes int) *obsQueue {
	q := &obsQueue{maxLen: maxLen, maxBytes: maxBytes}
	q.ready = sync.NewCond(&q.mu)
	return q
}

// push queues o, or reports false when it does not fit.
func (q *obsQueue) push(o observed) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed || len(q.items) >= q.maxLen || q.bytes+o.size() > q.maxBytes {
		return false
	}
	q.items = append(q.items, o)
	q.bytes += o.size()
	q.ready.Signal()
	return true
}

// pop waits for the next event and marks it as being read. It reports
// false when the queue is closed and empty, or given up.
func (q *obsQueue) pop() (observed, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.items) == 0 && !q.closed && !q.gone {
		q.ready.Wait()
	}
	if q.gone || len(q.items) == 0 {
		return observed{}, false
	}
	o := q.items[0]
	// The slot is cleared so that the text is free as soon as the
	// observers are done with it.
	q.items[0] = observed{}
	q.items = q.items[1:]
	if len(q.items) == 0 {
		q.items = nil
	}
	q.bytes -= o.size()
	q.busy = o.b.Seq
	return o, true
}

// hand says the observers have drafts for the event pop gave them and are
// about to send them to the pipeline. It reports false when the queue was
// given up meanwhile: the event was counted as not analysed, and its
// drafts are to be dropped. After true the drafts must be sent, and the
// pipeline takes them even if it gives the queue up then, see abandon.
func (q *obsQueue) hand() bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.gone {
		return false
	}
	q.handing = true
	return true
}

// done says the observers have finished with the event pop gave them and
// its drafts, if any, are with the pipeline.
func (q *obsQueue) done() {
	q.mu.Lock()
	q.busy, q.handing = 0, false
	q.mu.Unlock()
}

// close says nothing more will be pushed.
func (q *obsQueue) close() {
	q.mu.Lock()
	q.closed = true
	q.mu.Unlock()
	q.ready.Broadcast()
}

// abandon gives up what is queued and returns how many events that is,
// the one being read included, and the first and last of their entries.
// An event whose drafts are on their way was analysed and is not among
// them: handing says so, and the caller then takes those drafts.
func (q *obsQueue) abandon() (n int, first, last uint64, handing bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	handing = q.handing
	if q.busy != 0 && !handing {
		n, first, last = 1, q.busy, q.busy
	}
	for i := range q.items {
		seq := q.items[i].b.Seq
		if n == 0 {
			first = seq
		}
		n, last = n+1, seq
	}
	q.items, q.bytes, q.gone = nil, 0, true
	q.ready.Broadcast()
	return n, first, last, handing
}

// eventOf is the event of a stored entry, as draft made it when the entry
// was stored.
func eventOf(o *observed) event.Event {
	raw, msg := receivedOf(o)
	if o.unparsed {
		return event.Fallback(unknownHarness, msg)
	}
	if a, ok := event.Lookup(o.b.Harness); ok {
		if ev, err := a.Normalize(raw); err == nil {
			return ev
		}
	}
	return event.Fallback(o.b.Harness, raw)
}

// receivedOf is the raw the observers read the event from and, when that
// is the wrapper of a message that was no envelope, the message.
func receivedOf(o *observed) (raw json.RawMessage, msg []byte) {
	raw = o.b.Raw
	if o.whole != nil {
		raw = o.whole
	}
	if o.unparsed {
		var w struct {
			B64 string `json:"unparsed_b64"`
		}
		_ = json.Unmarshal(raw, &w) // the daemon wrote it
		msg, _ = base64.StdEncoding.DecodeString(w.B64)
	}
	return raw, msg
}

// skips counts the events of one session that were stored and not
// analysed since the last finding that said so.
type skips struct {
	// told is when that finding was written.
	told        time.Time
	n           int
	first, last uint64
}

// skipped records that the stored event seq of the session key was not
// queued for analysis. The first such event of a session gets its finding
// at once; those of the following skipEvery are counted and told together.
func (d *Daemon) skipped(key string, seq uint64, now time.Time) {
	s, ok := d.skips[key]
	if !ok {
		if len(d.skips) >= maxSkipSessions {
			key = ""
		}
		if s, ok = d.skips[key]; !ok {
			if d.skips == nil {
				d.skips = map[string]*skips{}
			}
			s = &skips{}
			d.skips[key] = s
		}
	}
	if s.n == 0 {
		s.first = seq
	}
	s.n, s.last = s.n+1, seq
	d.tellSkips(now, false)
}

// tellSkips writes the finding of every session whose last one is
// skipEvery old, or with all set of every session, and forgets the
// sessions with nothing left to tell. It reports whether any is still
// waiting.
func (d *Daemon) tellSkips(now time.Time, all bool) (waiting bool) {
	for key, s := range d.skips {
		due := all || now.Sub(s.told) >= skipEvery
		switch {
		case s.n == 0 && due:
			delete(d.skips, key)
		case s.n > 0 && due:
			msg := queueFull
			if s.n > 1 {
				msg += "; " + strconv.Itoa(s.n) + " events of the session were not analysed since the last such finding, the entries " +
					strconv.FormatUint(s.first, 10) + " to " + strconv.FormatUint(s.last, 10)
			}
			d.append(findingDraft(detect.Finding{Rule: detect.RuleAnalysisLimit, Severity: detect.High, Message: msg, Ref: s.first}))
			s.told, s.n = now, 0
		case s.n > 0:
			waiting = true
		}
	}
	return waiting
}

// finishObservers lets the observers work on what is queued for at most
// limit, appending their drafts, and then gives up the rest. It writes
// what is still to be told of events that were never queued, and after it
// one finding that says how many queued events were not analysed, so that
// this is the last entry before daemon_stop.
func (d *Daemon) finishObservers(limit time.Duration) {
	d.obsQ.close()
	timer := time.NewTimer(limit)
	defer timer.Stop()
	n, first, last := 0, uint64(0), uint64(0)
wait:
	for {
		select {
		case drafts, ok := <-d.obsOut:
			if !ok {
				break wait
			}
			d.appendAll(drafts)
		case <-timer.C:
			var handing bool
			if n, first, last, handing = d.obsQ.abandon(); handing {
				// The observers are sending the drafts of an event they
				// finished, and wait for nothing else.
				if drafts, ok := <-d.obsOut; ok {
					d.appendAll(drafts)
				}
			}
			break wait
		}
	}
	d.tellSkips(time.Now(), true)
	if n > 0 {
		d.append(findingDraft(detect.Finding{
			Rule: detect.RuleAnalysisLimit, Severity: detect.High, Ref: first,
			Message: "not analysed: the daemon stopped with " + strconv.Itoa(n) + " stored events still waiting for detection, the entries " +
				strconv.FormatUint(first, 10) + " to " + strconv.FormatUint(last, 10),
		}))
	}
}
