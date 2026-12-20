package daemon

import (
	"strconv"
	"sync"
	"time"

	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/store"
)

const (
	// ruleIntakeFlood is the finding of a uid that keeps sending events
	// faster than flood.events_per_second.
	ruleIntakeFlood = "intake-flood"
	// ruleConnsFull is the finding of connections to the ingest socket
	// that were closed because their uid had flood.max_conns_per_uid open.
	ruleConnsFull = "intake-conns-full"
	// floodEvery is the least time between two intake-flood findings for
	// one uid, and connsEvery that between two intake-conns-full findings.
	floodEvery = 60 * time.Second
	connsEvery = 60 * time.Second
	// floodWindow is the time the rate is measured over, in floodBuckets
	// steps.
	floodWindow  = time.Second
	floodBuckets = 20
	floodStep    = floodWindow / floodBuckets
)

// floodMeter measures the events of each uid over a sliding second and
// turns a rate that stays above the threshold into intake-flood findings,
// at most one for a uid in each floodEvery. Nothing is dropped for its
// rate: the hooks and a misbehaving agent share a uid, so the daemon cannot
// tell them apart and makes the flood loud instead.
//
// It belongs to the pipeline goroutine. A uid is kept while it sends, and
// until what is known of its flood has been told; uids come from the
// kernel, so their number is that of the accounts that connect.
type floodMeter struct {
	every time.Duration
	byUID map[uint64]*uidRate
	// pending is set when a uid is in a flood, whose findings due then
	// has to be asked for; the caller clears it.
	pending bool
}

type uidRate struct {
	peer *entry.Peer
	// buckets count the events of the floodBuckets steps up to step.
	buckets [floodBuckets]int
	step    int64
	// over is since when the rate has been above the threshold, zero when
	// it is not, and seen the last event counted while it was.
	over, seen time.Time
	// told is when the last finding was written. untold is the time above
	// the threshold that no finding has told of yet, peak the highest rate
	// in it and threshold the one in force then.
	told      time.Time
	untold    time.Duration
	peak      int
	threshold int
	// flooding says the rate has been above the threshold for the
	// sustain time.
	flooding bool
}

func newFloodMeter(every time.Duration) *floodMeter {
	return &floodMeter{every: every, byUID: map[uint64]*uidRate{}}
}

// rate counts one event at now and returns the events of the last second.
func (u *uidRate) rate(now time.Time) int {
	step := now.UnixNano() / int64(floodStep)
	if gap := step - u.step; gap >= floodBuckets || gap < 0 {
		// A clock that went back starts the window again.
		u.buckets = [floodBuckets]int{}
	} else {
		for s := u.step + 1; s <= step; s++ {
			u.buckets[s%floodBuckets] = 0
		}
	}
	u.step = step
	u.buckets[step%floodBuckets]++
	n := 0
	for _, b := range u.buckets {
		n += b
	}
	return n
}

// note counts one event of peer at now and returns the finding to record
// for it, if any: the rate has been above threshold for sustain, and the
// uid's last such finding is floodEvery old.
func (m *floodMeter) note(peer *entry.Peer, now time.Time, threshold int, sustain time.Duration) (store.Draft, bool) {
	key := peerKey(peer)
	u, ok := m.byUID[key]
	if !ok {
		u = &uidRate{}
		m.byUID[key] = u
	}
	u.peer = peer
	rate := u.rate(now)
	if rate <= threshold {
		u.over, u.seen, u.flooding = time.Time{}, time.Time{}, false
		if u.untold == 0 {
			u.peak = 0
		}
		return store.Draft{}, false
	}
	if u.over.IsZero() {
		u.over = now
	}
	u.peak, u.threshold = max(u.peak, rate), threshold
	switch {
	case u.flooding:
		u.untold += now.Sub(u.seen)
	case now.Sub(u.over) >= sustain:
		u.flooding = true
		u.untold += now.Sub(u.over)
	}
	u.seen = now
	if !u.flooding {
		return store.Draft{}, false
	}
	m.pending = true
	if !u.told.IsZero() && now.Sub(u.told) < m.every {
		return store.Draft{}, false
	}
	return u.tell(now, false), true
}

// tell makes the finding of what is untold of u.
func (u *uidRate) tell(now time.Time, ended bool) store.Draft {
	first := u.told.IsZero()
	secs := int(u.untold.Round(time.Second) / time.Second)
	who := "unknown"
	if u.peer != nil {
		who = strconv.FormatUint(uint64(u.peer.UID), 10)
	}
	msg := "uid " + who + " sent " + strconv.Itoa(u.peak) + " events in one second, above the threshold of " +
		strconv.Itoa(u.threshold) + " a second, "
	switch {
	case first:
		msg += "and has been above it for " + strconv.Itoa(secs) + " seconds"
	case ended:
		msg += "for " + strconv.Itoa(secs) + " seconds of flood since the last such finding; the flood has ended"
	default:
		msg += "with " + strconv.Itoa(secs) + " seconds of flood since the last such finding, and it goes on"
	}
	msg += ". Every event was recorded: none is dropped for its rate, but a flood can bury the entries that matter and fill the disk"
	f := detect.Finding{
		Rule: ruleIntakeFlood, Severity: detect.Critical, Message: msg,
		Evidence: "uid=" + who + " rate=" + strconv.Itoa(u.peak) + " threshold=" + strconv.Itoa(u.threshold) + " seconds=" + strconv.Itoa(secs),
	}
	u.told, u.untold, u.peak = now, 0, 0
	return findingDraft(f)
}

// due returns the findings of floods that went on after their uid's last
// finding and whose floodEvery has passed, or with all set of every such
// flood, and when the next is due. It forgets the uids that are quiet and
// have nothing left to tell.
func (m *floodMeter) due(now time.Time, all bool) (out []store.Draft, next time.Time) {
	for key, u := range m.byUID {
		end := u.told.Add(m.every)
		quiet := now.Sub(time.Unix(0, u.step*int64(floodStep))) > 2*floodWindow
		if quiet {
			u.over, u.seen, u.flooding = time.Time{}, time.Time{}, false
		}
		switch {
		case u.untold > 0 && (all || !now.Before(end)):
			out = append(out, u.tell(now, !u.flooding))
		case u.untold > 0:
			if next.IsZero() || end.Before(next) {
				next = end
			}
		case quiet && (u.told.IsZero() || !now.Before(end)):
			delete(m.byUID, key)
		case quiet:
			// Kept until its floodEvery ends, so a flood that starts again
			// before then is not told twice in it.
			if next.IsZero() || end.Before(next) {
				next = end
			}
		}
	}
	return out, next
}

// connCap bounds the connections one uid may have open to the ingest
// socket and counts the ones closed for it. The accept loop takes and
// refuses, the connection handlers release, and the pipeline asks for the
// findings, so it locks.
type connCap struct {
	every time.Duration

	mu       sync.Mutex
	open     map[uint64]int
	refusals map[uint64]*connRefusals
}

type connRefusals struct {
	// peer is the newest connection refused.
	peer  *entry.Peer
	limit int
	told  time.Time
	held  int
}

func newConnCap(every time.Duration) *connCap {
	return &connCap{every: every, open: map[uint64]int{}, refusals: map[uint64]*connRefusals{}}
}

// acquire takes a slot of the uid key, or reports false when it has limit
// open.
func (c *connCap) acquire(key uint64, limit int) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.open[key] >= limit {
		return false
	}
	c.open[key]++
	return true
}

func (c *connCap) release(key uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.open[key]--; c.open[key] <= 0 {
		delete(c.open, key)
	}
}

// refuse counts a connection of peer that was closed because its uid had
// limit open.
func (c *connCap) refuse(peer *entry.Peer, limit int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := peerKey(peer)
	r, ok := c.refusals[key]
	if !ok {
		r = &connRefusals{}
		c.refusals[key] = r
	}
	r.peer, r.limit = peer, limit
	r.held++
}

// due returns the findings of the refusals not told yet whose uid's last
// finding is connsEvery old, or with all set of all of them, and when the
// next is due.
func (c *connCap) due(now time.Time, all bool) (out []store.Draft, next time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for key, r := range c.refusals {
		end := r.told.Add(c.every)
		ended := r.told.IsZero() || !now.Before(end)
		switch {
		case r.held > 0 && (all || ended):
			out = append(out, connsFinding(r, !r.told.IsZero()))
			r.told, r.held = now, 0
		case r.held > 0:
			if next.IsZero() || end.Before(next) {
				next = end
			}
		case ended:
			delete(c.refusals, key)
		}
	}
	return out, next
}

// connsFinding is the finding of the refusals held of r; again says an
// earlier one was told.
func connsFinding(r *connRefusals, again bool) store.Draft {
	who, pid := "unknown", "unknown"
	if r.peer != nil {
		who, pid = strconv.FormatUint(uint64(r.peer.UID), 10), strconv.FormatInt(int64(r.peer.PID), 10)
	}
	msg := "a connection to the ingest socket (uid " + who + ", pid " + pid + ") was closed unread: its uid already had the " +
		strconv.Itoa(r.limit) + " connections open that one uid may have; an event sent on it was not recorded"
	if again || r.held > 1 {
		msg += "; " + strconv.Itoa(r.held) + " connections of this uid were refused since the last such finding, this was the newest"
	}
	return findingDraft(detect.Finding{
		Rule: ruleConnsFull, Severity: detect.High, Message: msg,
		Evidence: "uid=" + who + " refused=" + strconv.Itoa(r.held) + " limit=" + strconv.Itoa(r.limit),
	})
}

// limits records the findings of the flood meter and the connection cap
// that are due, and returns when the next is.
func (d *Daemon) limits(now time.Time, all bool) (next time.Time) {
	// A flood that is not told at the stop loses nothing: its events are
	// all in the log. A refused connection is only in its finding.
	floods, nextFlood := d.flood.due(now, false)
	conns, nextConns := d.ingest.due(now, all)
	d.appendAll(floods)
	d.appendAll(conns)
	next = nextFlood
	if next.IsZero() || (!nextConns.IsZero() && nextConns.Before(next)) {
		next = nextConns
	}
	return next
}
