package daemon

import (
	"net"
	"slices"
	"strconv"
	"sync"
	"time"

	"golang.org/x/sys/unix"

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
	// ruleBytesFull is the finding of connections that were closed because
	// their uid had its budget of large message bytes in memory.
	ruleBytesFull = "intake-bytes-full"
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
	if ended {
		// orangebox status tells a flood that goes on from one that ended
		// by this word.
		f.Evidence += " ended"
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
// socket. The hooks and the agent they watch share a uid, so a cap that
// turned new connections away would let the agent shut the hooks out by
// holding the cap of connections open and silent. At the cap the oldest
// connection that has not yet delivered a whole message is closed to make
// room instead: the hook, which sends at once, gets in, and the silent
// connection pays. Only when every connection of the uid has delivered its
// message and waits for the store is a new one closed unread.
//
// The accept loop admits, the connection handlers deliver and release, and
// the pipeline asks for the findings, so it locks.
type connCap struct {
	every time.Duration

	mu     sync.Mutex
	conns  map[uint64][]*ingestConn
	counts map[uint64]*connCounts
}

// ingestConn is one admitted connection. Its fields belong to connCap.
type ingestConn struct {
	c   *net.UnixConn
	key uint64
	// delivered says its message was read whole, after which it is not
	// evicted; evicted says it was closed to make room, and gone is closed
	// with it.
	delivered, evicted bool
	gone               chan struct{}
}

// evictable returns the channel that tells of the eviction of ic, for a
// connection that did not deliver a whole message; for one that did, which
// is never evicted, it returns nil.
func (ic *ingestConn) evictable(whole bool) <-chan struct{} {
	if whole {
		return nil
	}
	return ic.gone
}

// connCounts counts the connections of one uid closed at its cap since
// the last finding that told of them.
type connCounts struct {
	// peer is the newest connection that met the cap.
	peer             *entry.Peer
	limit            int
	told             time.Time
	evicted, refused int
	// starved counts the connections closed for want of room in the uid's
	// budget of message bytes, which is budget.
	starved int
	budget  int64
}

func newConnCap(every time.Duration) *connCap {
	return &connCap{every: every, conns: map[uint64][]*ingestConn{}, counts: map[uint64]*connCounts{}}
}

// admit gives the connection nc of the uid key a slot. With limit open it
// takes the slot of the oldest connection that has not delivered, which is
// returned for the caller to close; when there is none, ic is nil and nc
// has no place.
func (c *connCap) admit(key uint64, limit int, nc *net.UnixConn) (ic, evict *ingestConn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	open := c.conns[key]
	if len(open) >= limit {
		at := slices.IndexFunc(open, func(o *ingestConn) bool { return !o.delivered })
		if at < 0 {
			return nil, nil
		}
		evict = open[at]
		evict.evicted = true
		close(evict.gone)
		open = slices.Delete(open, at, at+1)
	}
	ic = &ingestConn{c: nc, key: key, gone: make(chan struct{})}
	c.conns[key] = append(open, ic)
	return ic, evict
}

// deliver marks ic as having sent its whole message. It reports false when
// ic was evicted meanwhile: what it sent is then not recorded, and its
// sender, who gets no ack, sends it again.
func (c *connCap) deliver(ic *ingestConn) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ic.evicted {
		return false
	}
	ic.delivered = true
	return true
}

// isEvicted reports whether ic was closed to make room.
func (c *connCap) isEvicted(ic *ingestConn) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return ic.evicted
}

// noteStarved counts a connection of peer that was closed because its uid
// had budget bytes of large messages in memory and no room came free in
// time.
func (c *connCap) noteStarved(peer *entry.Peer, budget int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r := c.countsOf(peer)
	r.starved++
	r.budget = budget
}

// countsOf returns the counts of the uid of peer, which it now names as
// the newest connection that met a limit. The caller holds the lock.
func (c *connCap) countsOf(peer *entry.Peer) *connCounts {
	key := peerKey(peer)
	r, ok := c.counts[key]
	if !ok {
		r = &connCounts{}
		c.counts[key] = r
	}
	r.peer = peer
	return r
}

// release gives back the slot of ic, unless an eviction took it already.
func (c *connCap) release(ic *ingestConn) {
	c.mu.Lock()
	defer c.mu.Unlock()
	open := c.conns[ic.key]
	if at := slices.Index(open, ic); at >= 0 {
		open = slices.Delete(open, at, at+1)
	}
	if len(open) == 0 {
		delete(c.conns, ic.key)
	} else {
		c.conns[ic.key] = open
	}
}

// note counts a connection that was closed because the uid of peer had
// limit open: an older one that was evicted for peer, or peer's own, which
// was refused.
func (c *connCap) note(peer *entry.Peer, limit int, evicted bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	r := c.countsOf(peer)
	r.limit = limit
	if evicted {
		r.evicted++
	} else {
		r.refused++
	}
}

// due returns the findings of the closed connections not told yet whose
// uid's last finding is connsEvery old, or with all set of all of them,
// and when the next is due.
func (c *connCap) due(now time.Time, all bool) (out []store.Draft, next time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for key, r := range c.counts {
		end := r.told.Add(c.every)
		ended := r.told.IsZero() || !now.Before(end)
		held := r.evicted+r.refused+r.starved > 0
		switch {
		case held && (all || ended):
			if r.evicted+r.refused > 0 {
				out = append(out, connsFinding(r, !r.told.IsZero()))
			}
			if r.starved > 0 {
				out = append(out, bytesFinding(r, !r.told.IsZero()))
			}
			r.told, r.evicted, r.refused, r.starved = now, 0, 0, 0
		case held:
			if next.IsZero() || end.Before(next) {
				next = end
			}
		case ended:
			delete(c.counts, key)
		}
	}
	return out, next
}

// connsFinding is the finding of the connections closed for r; again says
// an earlier one was told.
func connsFinding(r *connCounts, again bool) store.Draft {
	who, pid := "unknown", "unknown"
	if r.peer != nil {
		who, pid = strconv.FormatUint(uint64(r.peer.UID), 10), strconv.FormatInt(int64(r.peer.PID), 10)
	}
	msg := "uid " + who + " had the " + strconv.Itoa(r.limit) + " connections open to the ingest socket that one uid may have (the newest came from pid " + pid + "). "
	if r.evicted > 0 {
		msg += strconv.Itoa(r.evicted) + " of its oldest connections that had not sent a whole message were closed to let new ones in"
	}
	if r.refused > 0 {
		if r.evicted > 0 {
			msg += ", and "
		}
		msg += strconv.Itoa(r.refused) + " new connections were closed unread, because every open one had sent its message and was waiting for the log"
	}
	msg += ". An event on a closed connection is not recorded unless its sender sends it again, as orangebox hook does once"
	if again {
		msg += "; the counts are since the last such finding"
	}
	return findingDraft(detect.Finding{
		Rule: ruleConnsFull, Severity: detect.High, Message: msg,
		Evidence: "uid=" + who + " evicted=" + strconv.Itoa(r.evicted) + " refused=" + strconv.Itoa(r.refused) + " limit=" + strconv.Itoa(r.limit),
	})
}

// bytesFinding is the finding of the connections closed for want of room
// in the byte budget of r's uid; again says an earlier one was told.
func bytesFinding(r *connCounts, again bool) store.Draft {
	who, pid := "unknown", "unknown"
	if r.peer != nil {
		who, pid = strconv.FormatUint(uint64(r.peer.UID), 10), strconv.FormatInt(int64(r.peer.PID), 10)
	}
	msg := "uid " + who + " had " + sizeText(uint64(max(r.budget, 0))) + " of large messages to the ingest socket in memory, which is what one uid may have: " + //nolint:gosec // not negative
		strconv.Itoa(r.starved) + " of its connections with a message of more than " + sizeText(smallMessage) +
		" got no room before the time to send it was over, and were closed unread (the newest came from pid " + pid +
		"). Their messages were not recorded. Messages up to " + sizeText(smallMessage) + ", as the hooks send them, are not held up by this"
	if again {
		msg += "; the count is since the last such finding"
	}
	return findingDraft(detect.Finding{
		Rule: ruleBytesFull, Severity: detect.High, Message: msg,
		Evidence: "uid=" + who + " closed=" + strconv.Itoa(r.starved) + " budget=" + strconv.FormatInt(r.budget, 10),
	})
}

// reservedFDs are the descriptors the daemon keeps for everything but
// ingest connections: its sockets, the log, the alert subscribers, the
// webhook and the system bus.
const reservedFDs = 256

// clampConns is the connection cap in force for a configured cap and a
// limit of nofile open files: no uid may hold more connections than the
// process can have open at all.
func clampConns(configured int, nofile uint64) int {
	if nofile <= reservedFDs {
		return 1
	}
	if room := nofile - reservedFDs; uint64(max(configured, 1)) > room {
		return int(room) //nolint:gosec // below a descriptor limit
	}
	return max(configured, 1)
}

// setMaxConns puts the configured connection cap in force, lowered to what
// the process's limit of open files allows, and says so when it is.
func (d *Daemon) setMaxConns(configured int) {
	limit := configured
	var rl unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &rl); err == nil {
		if limit = clampConns(configured, rl.Cur); limit != configured {
			d.log.Printf("flood.max_conns_per_uid is %d, more than the %d open files this process may have leave room for; at most %d connections of one uid are held open",
				configured, rl.Cur, limit)
		}
	}
	d.maxConns.Store(int64(limit))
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
