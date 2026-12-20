package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/event"
	"github.com/segfaultpw/orangebox/internal/notify"
	"github.com/segfaultpw/orangebox/internal/store"
)

// Alert is one finding as subscribers of the alerts socket and the webhook
// receive it.
type Alert = notify.Alert

const (
	// maxSubscribers bounds the alerts socket's subscribers. The socket is
	// open to group orangebox, which includes the agent's user.
	maxSubscribers = 16
	// subscriberQueue is how many alerts a subscriber may fall behind
	// before it is dropped.
	subscriberQueue = 256
	// hubQueue is how many alerts the pipeline may hand the hub ahead of
	// it; past that they are not streamed, and counted.
	hubQueue               = 1024
	subscriberWriteTimeout = 5 * time.Second
	// alertsStopLimit is how long a shutdown waits for the hub and for the
	// webhook.
	alertsStopLimit = 2 * time.Second
	// noticeEvery is the window in which one connect and one disconnect
	// entry per uid are recorded; the rest are folded into a count.
	noticeEvery = 10 * time.Second
	// recentEvents is how many of the newest events the alerts can take
	// their session, directory, tool and summary from.
	recentEvents = 4096
	// sideQueue holds the entries the hub and the logind watcher hand the
	// pipeline.
	sideQueue = 64
)

// alerting is the part of the daemon that delivers findings: the alert
// stream, the webhook and the suspend and resume markers.
type alerting struct {
	hub     *hub
	webhook *webhook
	// side carries entries to the pipeline goroutine, which owns the store.
	side   chan store.Draft
	recent *recentRing
	// sleepSrc, when set, is watched for suspend and resume. noticeEvery
	// and sleepRetry, when set, replace their defaults; tests use them.
	sleepSrc    sleepSource
	noticeEvery time.Duration
	sleepRetry  time.Duration
}

// startAlerts starts the hub, the webhook and the logind watcher, and
// returns the function that stops them.
func (d *Daemon) startAlerts() (stop func()) {
	d.side = make(chan store.Draft, sideQueue)
	d.recent = new(recentRing)
	every := d.noticeEvery
	if every <= 0 {
		every = noticeEvery
	}
	d.hub = newHub(d.log, d.side, every)
	d.webhook = newWebhook(d.log)
	go d.hub.run()
	go d.webhook.run()
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	if d.sleepSrc != nil {
		retry := d.sleepRetry
		if retry <= 0 {
			retry = sleepRetryMin
		}
		wg.Go(func() { watchSleep(ctx, d.sleepSrc, d.side, retry, d.log) })
	}
	return func() {
		cancel()
		wg.Wait()
		var final []store.Draft
		var stops sync.WaitGroup
		stops.Go(func() { final = d.hub.stop(alertsStopLimit) })
		stops.Go(func() { d.webhook.stop(alertsStopLimit) })
		stops.Wait()
		for {
			select {
			case dr := <-d.side:
				d.append(dr)
			default:
				d.appendAll(final)
				return
			}
		}
	}
}

// alert hands the finding entry b, whose data is data, to the alert stream
// and the webhook. It runs on the pipeline goroutine and never waits.
func (d *Daemon) alert(b entry.Body, data json.RawMessage) {
	if d.hub == nil {
		return
	}
	var f detect.Finding
	if err := json.Unmarshal(data, &f); err != nil {
		d.log.Printf("finding entry %d cannot be alerted: %v", b.Seq, err)
		return
	}
	a := alertFor(b, f, d.recent)
	d.hub.publish(a)
	minSev, err := detect.ParseSeverity(d.cfg.Webhook.MinSeverity)
	if err != nil {
		minSev = detect.High
	}
	d.webhook.offer(a, d.cfg.Webhook.URL, minSev, time.Duration(d.cfg.DedupSeconds)*time.Second)
}

// remember keeps what the alerts need of the stored event seq.
func (d *Daemon) remember(seq uint64, ev *event.Event) {
	if d.recent != nil {
		d.recent.remember(seq, ev)
	}
}

// alertFor is the alert of the finding f stored as b, with the context of
// the event it refers to when that is among the recent ones.
func alertFor(b entry.Body, f detect.Finding, recent *recentRing) Alert {
	a := Alert{Seq: b.Seq, TS: b.TS, Finding: f, Count: 1}
	if r, ok := recent.lookup(f.Ref); ok {
		a.SessionID, a.CWD, a.ToolName, a.Summary = r.sessionID, r.cwd, r.toolName, r.summary
	}
	return a.Bounded()
}

// recentRing holds what the alerts need of the newest recentEvents events,
// by sequence number.
type recentRing struct {
	items [recentEvents]recentEvent
}

type recentEvent struct {
	seq                               uint64
	sessionID, cwd, toolName, summary string
}

// remember stores copies cut to the alert's limits: a substring would keep
// the whole text of the event, up to megabytes, alive in the ring.
func (r *recentRing) remember(seq uint64, ev *event.Event) {
	a := Alert{SessionID: ev.SessionID, CWD: ev.CWD, ToolName: ev.ToolName, Summary: summaryOf(ev)}.Bounded()
	r.items[seq%recentEvents] = recentEvent{
		seq:       seq,
		sessionID: strings.Clone(a.SessionID),
		cwd:       strings.Clone(a.CWD),
		toolName:  strings.Clone(a.ToolName),
		summary:   strings.Clone(a.Summary),
	}
}

func (r *recentRing) lookup(seq uint64) (recentEvent, bool) {
	if r == nil || seq == 0 {
		return recentEvent{}, false
	}
	it := r.items[seq%recentEvents]
	return it, it.seq == seq
}

// summaryOf is the command of ev, or else its paths, or else its URLs, cut
// to notify.SummaryMax bytes.
func summaryOf(ev *event.Event) string {
	var parts []string
	switch {
	case ev.Command != "":
		parts = []string{ev.Command}
	case len(ev.Paths) > 0:
		parts = ev.Paths
	default:
		parts = ev.URLs
	}
	var b strings.Builder
	for _, p := range parts {
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(notify.Truncate(p, notify.SummaryMax+1-b.Len()))
		if b.Len() > notify.SummaryMax {
			break
		}
	}
	return notify.Truncate(b.String(), notify.SummaryMax)
}

// serveAlerts accepts subscribers until l is closed and hands them to the
// hub.
func (d *Daemon) serveAlerts(l *net.UnixListener) {
	defer d.conns.Done()
	for {
		c, err := l.AcceptUnix()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			d.log.Printf("accept on alerts socket: %v", err)
			time.Sleep(acceptBackoff)
			continue
		}
		peer, err := peerCred(c)
		if err != nil {
			d.log.Printf("peer credentials of a subscriber: %v", err)
		}
		d.hub.add(c, peer)
	}
}

// hub streams alerts to the subscribers of the alerts socket from its own
// goroutine. Subscribers are untrusted: nothing is read from them but the
// end of the connection, their number is bounded, and each has a bounded
// buffer and a write deadline, so none can hold the hub or the pipeline.
type hub struct {
	log   *log.Logger
	in    chan Alert
	join  chan *subscriber
	leave chan *subscriber
	// out takes the connect and disconnect entries to the pipeline.
	out  chan<- store.Draft
	quit chan struct{}
	done chan struct{}
	// final holds the disconnects of the subscribers still connected at
	// the stop.
	final []store.Draft

	subs         map[*subscriber]struct{}
	wg           sync.WaitGroup
	notices      noticeLimiter
	writeTimeout time.Duration

	// dropped counts the alerts publish had no room for.
	dropped                      atomic.Uint64
	unsent                       uint64
	dropLog, slowLog, refusedLog throttle
	stopOnce                     sync.Once
}

type subscriber struct {
	conn net.Conn
	peer *entry.Peer
	ch   chan []byte
	quit chan struct{}
}

func newHub(logger *log.Logger, out chan<- store.Draft, every time.Duration) *hub {
	return &hub{
		log:          logger,
		in:           make(chan Alert, hubQueue),
		join:         make(chan *subscriber),
		leave:        make(chan *subscriber),
		out:          out,
		quit:         make(chan struct{}),
		done:         make(chan struct{}),
		subs:         map[*subscriber]struct{}{},
		notices:      noticeLimiter{every: every},
		writeTimeout: subscriberWriteTimeout,
	}
}

// publish hands a to the hub, or counts it as not streamed when the hub is
// behind: recording never waits on alerting.
func (h *hub) publish(a Alert) {
	select {
	case h.in <- a:
	default:
		h.dropped.Add(1)
	}
}

// add hands a new connection to the hub, which closes it once the hub has
// stopped.
func (h *hub) add(c net.Conn, peer *entry.Peer) {
	s := &subscriber{conn: c, peer: peer, ch: make(chan []byte, subscriberQueue), quit: make(chan struct{})}
	select {
	case h.join <- s:
	case <-h.quit:
		_ = c.Close()
	}
}

func (h *hub) run() {
	defer close(h.done)
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	for {
		select {
		case a := <-h.in:
			h.broadcast(a)
		case s := <-h.join:
			h.admit(s)
		case s := <-h.leave:
			h.remove(s)
		case <-timer.C:
		case <-h.quit:
			h.closeAll()
			return
		}
		now := time.Now()
		drafts, next := h.notices.due(now, false)
		h.record(drafts)
		if !next.IsZero() {
			timer.Reset(time.Until(next))
		}
		h.reportDrops(now)
	}
}

// stop ends the hub within limit and returns the entries that record the
// subscribers it disconnected.
func (h *hub) stop(limit time.Duration) []store.Draft {
	h.stopOnce.Do(func() { close(h.quit) })
	t := time.NewTimer(limit)
	defer t.Stop()
	select {
	case <-h.done:
	case <-t.C:
		h.log.Printf("the alert stream did not stop within %v", limit)
		return nil
	}
	waited := make(chan struct{})
	go func() {
		h.wg.Wait()
		close(waited)
	}()
	select {
	case <-waited:
	case <-t.C:
		h.log.Printf("subscriber connections did not close within %v", limit)
	}
	return h.final
}

func (h *hub) broadcast(a Alert) {
	line, err := json.Marshal(a)
	if err != nil {
		h.log.Printf("encode alert %d: %v", a.Seq, err)
		return
	}
	line = append(line, '\n')
	for s := range h.subs {
		select {
		case s.ch <- line:
		default:
			if ok, held := h.slowLog.allow(time.Now()); ok {
				h.log.Printf("subscriber (pid %s) fell %d alerts behind and was disconnected%s", pidOf(s.peer), subscriberQueue, heldNote(held))
			}
			h.remove(s)
		}
	}
}

func (h *hub) admit(s *subscriber) {
	if len(h.subs) >= maxSubscribers {
		_ = s.conn.Close()
		if ok, held := h.refusedLog.allow(time.Now()); ok {
			h.log.Printf("refused a subscriber (pid %s): %d are connected%s", pidOf(s.peer), maxSubscribers, heldNote(held))
		}
		return
	}
	h.subs[s] = struct{}{}
	h.wg.Add(2)
	go h.write(s)
	go h.read(s)
	h.notice(entry.KindNotifierConnect, s.peer)
}

func (h *hub) remove(s *subscriber) {
	if _, ok := h.subs[s]; !ok {
		return
	}
	delete(h.subs, s)
	close(s.quit)
	_ = s.conn.Close()
	h.notice(entry.KindNotifierDisconnect, s.peer)
}

func (h *hub) closeAll() {
	now := time.Now()
	for s := range h.subs {
		delete(h.subs, s)
		close(s.quit)
		_ = s.conn.Close()
		if dr, ok := h.notices.note(entry.KindNotifierDisconnect, s.peer, now); ok {
			h.final = append(h.final, dr)
		}
	}
	drafts, _ := h.notices.due(now, true)
	h.final = append(h.final, drafts...)
}

func (h *hub) notice(k entry.Kind, peer *entry.Peer) {
	if dr, ok := h.notices.note(k, peer, time.Now()); ok {
		h.record([]store.Draft{dr})
	}
}

// record hands drafts to the pipeline. The pipeline never waits on the
// hub, so the hub may wait on it.
func (h *hub) record(drafts []store.Draft) {
	for _, dr := range drafts {
		select {
		case h.out <- dr:
		case <-h.quit:
			return
		}
	}
}

func (h *hub) reportDrops(now time.Time) {
	h.unsent += h.dropped.Swap(0)
	if h.unsent == 0 {
		return
	}
	if ok, _ := h.dropLog.allow(now); ok {
		h.log.Printf("the alert stream fell behind: %d alerts were not streamed; they are in the log", h.unsent)
		h.unsent = 0
	}
}

// write sends the subscriber its alerts, each within the write timeout.
func (h *hub) write(s *subscriber) {
	defer h.wg.Done()
	for {
		select {
		case <-s.quit:
			return
		case line := <-s.ch:
			err := s.conn.SetWriteDeadline(time.Now().Add(h.writeTimeout))
			if err == nil {
				_, err = s.conn.Write(line)
			}
			if err != nil {
				h.gone(s)
				return
			}
		}
	}
}

// read waits for the end of the connection. A subscriber has nothing to
// say, so anything it sends ends the subscription as well.
func (h *hub) read(s *subscriber) {
	defer h.wg.Done()
	var b [1]byte
	_, _ = s.conn.Read(b[:])
	h.gone(s)
}

func (h *hub) gone(s *subscriber) {
	select {
	case h.leave <- s:
	case <-s.quit:
	case <-h.quit:
	}
}

// noticeLimiter records at most one notifier_connect and one
// notifier_disconnect per uid in each window, so that a subscriber that
// connects and disconnects in a loop cannot flood the log. What it holds
// back is folded into a count on the next entry it records for that uid,
// and the newest held-back connect or disconnect is recorded when the
// window ends, so the uid's newest entry is that of its newest connection.
//
// It keeps a uid only while its window is open or something is held back;
// only admitted subscribers, at most maxSubscribers at a time, reach it.
type noticeLimiter struct {
	every time.Duration
	byUID map[uint64]*uidNotices
}

type uidNotices struct {
	start           time.Time
	connect, discon bool
	folded          int
	pending         *store.Draft
}

// unknownPeer is the key of subscribers whose credentials could not be
// read, outside the range of uids.
const unknownPeer = uint64(1) << 32

func peerKey(p *entry.Peer) uint64 {
	if p == nil {
		return unknownPeer
	}
	return uint64(p.UID)
}

func (u *uidNotices) used(k entry.Kind) *bool {
	if k == entry.KindNotifierConnect {
		return &u.connect
	}
	return &u.discon
}

// note returns the entry to record for a connect or disconnect of peer at
// now, if any.
func (l *noticeLimiter) note(k entry.Kind, peer *entry.Peer, now time.Time) (store.Draft, bool) {
	if l.byUID == nil {
		l.byUID = map[uint64]*uidNotices{}
	}
	key := peerKey(peer)
	u, ok := l.byUID[key]
	if !ok {
		u = &uidNotices{start: now}
		l.byUID[key] = u
	}
	if now.Sub(u.start) >= l.every {
		u.start, u.connect, u.discon = now, false, false
	}
	if used := u.used(k); !*used {
		*used = true
		folded := u.folded
		if u.pending != nil {
			folded++
		}
		u.folded, u.pending = 0, nil
		return noticeDraft(k, peer, folded), true
	}
	if u.pending != nil {
		u.folded++
	}
	dr := noticeDraft(k, peer, 0)
	u.pending = &dr
	return store.Draft{}, false
}

// due returns the held-back entries whose window has ended by now, or all
// of them, and when the next window with one held back ends.
func (l *noticeLimiter) due(now time.Time, all bool) (out []store.Draft, next time.Time) {
	for key, u := range l.byUID {
		ended := now.Sub(u.start) >= l.every
		switch {
		case u.pending != nil && (all || ended):
			dr := noticeDraft(u.pending.Kind, u.pending.Peer, u.folded)
			out = append(out, dr)
			u.start, u.connect, u.discon = now, false, false
			*u.used(dr.Kind) = true
			u.folded, u.pending = 0, nil
		case u.pending != nil:
			if end := u.start.Add(l.every); next.IsZero() || end.Before(next) {
				next = end
			}
		case ended:
			delete(l.byUID, key)
		}
	}
	return out, next
}

func noticeDraft(k entry.Kind, peer *entry.Peer, folded int) store.Draft {
	dr := store.Draft{Kind: k, Peer: peer}
	if folded > 0 {
		dr.Data = json.RawMessage(`{"folded":` + strconv.Itoa(folded) + `}`)
	}
	return dr
}
