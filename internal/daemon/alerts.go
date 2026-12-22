package daemon

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"maps"
	"net"
	"net/http"
	"slices"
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

// ruleSubscribersFull is the finding of a subscriber the alert stream
// refused because its slots were taken.
const ruleSubscribersFull = "alert-subscribers-full"

// sideDraft is an entry the hub or the logind watcher hands the pipeline.
type sideDraft struct {
	store.Draft
	// synced, when set, takes the outcome once the entry is appended and
	// the log synced; it has room for that one value.
	synced chan error
}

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
	// maxSubscribersPerUID bounds the subscribers of one uid within
	// maxSubscribers, so that one account cannot take every slot.
	maxSubscribersPerUID = 4
	// noticeEvery is the window in which a uid's notifier entries are
	// limited, see noticeLimiter.
	noticeEvery = 10 * time.Second
	// noticeBurst is how many notifier entries a uid may have recorded at
	// once in one window.
	noticeBurst = 4
	// refusalEvery is the least time between two alert-subscribers-full
	// findings for one uid.
	refusalEvery = 60 * time.Second
	// recentEvents is how many sequence numbers back the alerts can take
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
	side   chan sideDraft
	recent *recentRing
	// sleepSrc, when set, is watched for suspend and resume. noticeEvery,
	// sleepRetry and sleepStable, when set, replace their defaults; tests
	// use them.
	sleepSrc sleepSource
	// heads posts where the log stands, see headCopier.
	heads *headCopier
	// clockSleep has a resume entry written when the clocks show that the
	// machine slept, for a system with no sleepSource.
	clockSleep bool
	// clocks, when set, is the watcher clockSleep starts, in place of one
	// on the real clocks; tests use it.
	clocks      *clockWatch
	noticeEvery time.Duration
	sleepRetry  time.Duration
	sleepStable time.Duration
}

// startAlerts starts the hub, the webhook and the logind watcher, and
// returns the function that stops them.
func (d *Daemon) startAlerts() (stop func()) {
	d.side = make(chan sideDraft, sideQueue)
	d.recent = new(recentRing)
	d.hub = newHub(d.log, d.side, orDefault(d.noticeEvery, noticeEvery))
	d.webhook = newWebhook(d.log, http.ProxyFromEnvironment)
	d.webhook.tellProxy(d.cfg.Webhook.URL)
	d.heads = newHeadCopier(d.log, http.ProxyFromEnvironment)
	d.heads.configure(d.cfg.HeadCopy)
	go d.hub.run()
	go d.heads.run()
	go d.webhook.run()
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	if d.sleepSrc != nil {
		w := &sleepWatch{
			src: d.sleepSrc, out: d.side, log: d.log,
			retry: orDefault(d.sleepRetry, sleepRetryMin), stable: orDefault(d.sleepStable, sleepStable),
		}
		wg.Go(func() { w.run(ctx) })
	}
	if d.clockSleep {
		w := d.clocks
		if w == nil {
			wall, mono := realClocks()
			t := time.NewTicker(clockEvery)
			context.AfterFunc(ctx, t.Stop)
			w = &clockWatch{wall: wall, mono: mono, ticks: t.C, margin: clockMargin}
		}
		w.out, w.log = d.side, d.log
		wg.Go(func() { w.run(ctx) })
	}
	return func() {
		cancel()
		wg.Wait()
		var final []store.Draft
		var stops sync.WaitGroup
		stops.Go(func() { final = d.hub.stop(alertsStopLimit) })
		stops.Go(func() { d.webhook.stop(alertsStopLimit) })
		stops.Go(d.heads.stop)
		stops.Wait()
		for {
			select {
			case sd := <-d.side:
				d.appendSide(sd)
			default:
				d.appendAll(final)
				return
			}
		}
	}
}

func orDefault(v, def time.Duration) time.Duration {
	if v <= 0 {
		return def
	}
	return v
}

// appendSide appends an entry from the hub or the logind watcher and, when
// asked, syncs the log and tells the outcome.
func (d *Daemon) appendSide(sd sideDraft) {
	_, ok := d.append(sd.Draft)
	if sd.synced == nil {
		return
	}
	if !ok {
		sd.synced <- errors.New("the entry was not stored")
		return
	}
	err := d.st.Sync()
	if err == nil {
		d.unsynced = false
	}
	sd.synced <- err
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

// recentRing holds what the alerts need of the events among the newest
// recentEvents entries, by sequence number: entries of every kind take a
// place, so an event recentEvents entries old, whatever their kinds, is no
// longer there.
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
// end of the connection, their number is bounded in all and for each uid,
// and each has a bounded buffer and a write deadline, so none can hold the
// hub or the pipeline. A subscriber refused for want of a slot is reported
// by a finding, since a process that takes the slots would otherwise keep
// the owner's notifier out unseen.
type hub struct {
	log   *log.Logger
	in    chan Alert
	join  chan *subscriber
	leave chan *subscriber
	// out takes the hub's entries to the pipeline.
	out  chan<- sideDraft
	quit chan struct{}
	done chan struct{}
	// final holds the disconnects of the subscribers still connected at
	// the stop.
	final []store.Draft

	subs         map[*subscriber]struct{}
	wg           sync.WaitGroup
	notices      noticeLimiter
	refusals     refusalLimiter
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

func newHub(logger *log.Logger, out chan<- sideDraft, every time.Duration) *hub {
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
		refusals:     refusalLimiter{every: refusalEvery},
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
		found, nextRefusal := h.refusals.due(now)
		h.record(append(drafts, found...))
		if next.IsZero() || (!nextRefusal.IsZero() && nextRefusal.Before(next)) {
			next = nextRefusal
		}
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
	holds := h.notices.attachedOf(s.peer)
	if len(h.subs) >= maxSubscribers || holds >= maxSubscribersPerUID {
		_ = s.conn.Close()
		now := time.Now()
		if ok, held := h.refusedLog.allow(now); ok {
			h.log.Printf("refused a subscriber (pid %s): its uid holds %d of %d subscriptions, %d of %d are in use%s",
				pidOf(s.peer), holds, maxSubscribersPerUID, len(h.subs), maxSubscribers, heldNote(held))
		}
		if dr, ok := h.refusals.refuse(s.peer, holds, len(h.subs), now); ok {
			h.record([]store.Draft{dr})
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
	h.final = append(h.final, h.refusals.flush()...)
}

func (h *hub) notice(k entry.Kind, peer *entry.Peer) {
	if dr, ok := h.notices.note(k, peer, time.Now()); ok {
		h.record([]store.Draft{dr})
	}
}

// record hands drafts to the pipeline. The pipeline never waits on the
// hub, so the hub may wait on it. The stop ends the wait: what is not
// handed over by then is not recorded, and a line says what that was.
func (h *hub) record(drafts []store.Draft) {
	for i, dr := range drafts {
		select {
		case h.out <- sideDraft{Draft: dr}:
		case <-h.quit:
			left := map[entry.Kind]int{}
			for _, d := range drafts[i:] {
				left[d.Kind]++
			}
			for _, k := range slices.Sorted(maps.Keys(left)) {
				what := "entries were"
				if left[k] == 1 {
					what = "entry was"
				}
				h.log.Printf("the alert stream is stopping: %d %s %s not recorded", left[k], k, what)
			}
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

// notifierData is the data of a notifier_connect or notifier_disconnect
// entry. Attached is the number of subscribers of the entry's uid
// connected after its event, and AttachedTotal that of all uids, so the
// newest notifier entry since the newest daemon_start tells what is
// attached. The folded counts are the connects and disconnects of the uid
// that were not recorded as entries of their own since its previous entry,
// so that the totals of each kind can be added up from the log.
type notifierData struct {
	Attached          int `json:"attached"`
	AttachedTotal     int `json:"attached_total"`
	FoldedConnects    int `json:"folded_connects"`
	FoldedDisconnects int `json:"folded_disconnects"`
}

// noticeLimiter decides which connects and disconnects become entries, so
// that a subscriber that connects and disconnects in a loop cannot flood
// the log. In each window of a uid, up to noticeBurst entries are recorded
// at once: the first connect, the first disconnect, and every event that
// takes the uid's subscribers from none to some or from some to none,
// which is what orangebox status reports. Any other event is held back:
// the newest held-back event is recorded when the window ends, and the
// ones before it are folded into the counts of the uid's next entry. A uid
// that keeps flapping past the burst is thus at most one window behind.
//
// It keeps a uid while its window is open, something is held back or a
// subscriber of it is attached; only admitted subscribers, at most
// maxSubscribers at a time, reach it.
type noticeLimiter struct {
	every    time.Duration
	byUID    map[uint64]*uidNotices
	attached map[uint64]int
	total    int
}

type uidNotices struct {
	start                             time.Time
	recorded                          int
	connect, discon                   bool
	foldedConnects, foldedDisconnects int
	pending                           *heldNotice
}

type heldNotice struct {
	kind entry.Kind
	peer *entry.Peer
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

func (u *uidNotices) fold(k entry.Kind) {
	if k == entry.KindNotifierConnect {
		u.foldedConnects++
	} else {
		u.foldedDisconnects++
	}
}

func (u *uidNotices) open(now time.Time) {
	u.start, u.recorded, u.connect, u.discon = now, 0, false, false
}

// attachedOf is the number of subscribers of peer's uid attached.
func (l *noticeLimiter) attachedOf(peer *entry.Peer) int {
	return l.attached[peerKey(peer)]
}

// note counts a connect or disconnect of peer at now and returns the
// entry to record for it at once, if any.
func (l *noticeLimiter) note(k entry.Kind, peer *entry.Peer, now time.Time) (store.Draft, bool) {
	if l.byUID == nil {
		l.byUID, l.attached = map[uint64]*uidNotices{}, map[uint64]int{}
	}
	key := peerKey(peer)
	before := l.attached[key]
	switch {
	case k == entry.KindNotifierConnect:
		l.attached[key]++
		l.total++
	case before > 0:
		l.attached[key]--
		l.total--
	}
	if l.attached[key] == 0 {
		delete(l.attached, key)
	}
	turned := (before == 0) != (l.attached[key] == 0)
	u, ok := l.byUID[key]
	if !ok {
		u = &uidNotices{}
		u.open(now)
		l.byUID[key] = u
	}
	if now.Sub(u.start) >= l.every {
		u.open(now)
	}
	if u.recorded < noticeBurst && (turned || !*u.used(k)) {
		return l.take(u, key, k, peer), true
	}
	if u.pending != nil {
		u.fold(u.pending.kind)
	}
	u.pending = &heldNotice{kind: k, peer: peer}
	return store.Draft{}, false
}

// take makes the entry of an event of the uid key, with what was held back
// before it folded in.
func (l *noticeLimiter) take(u *uidNotices, key uint64, k entry.Kind, peer *entry.Peer) store.Draft {
	if u.pending != nil {
		u.fold(u.pending.kind)
		u.pending = nil
	}
	data, _ := json.Marshal(notifierData{ // a struct of ints always encodes
		Attached: l.attached[key], AttachedTotal: l.total,
		FoldedConnects: u.foldedConnects, FoldedDisconnects: u.foldedDisconnects,
	})
	u.foldedConnects, u.foldedDisconnects = 0, 0
	*u.used(k) = true
	u.recorded++
	return store.Draft{Kind: k, Peer: peer, Data: data}
}

// due returns the held-back entries whose window has ended by now, or all
// of them, and when the next window with one held back ends.
func (l *noticeLimiter) due(now time.Time, all bool) (out []store.Draft, next time.Time) {
	for key, u := range l.byUID {
		ended := now.Sub(u.start) >= l.every
		switch {
		case u.pending != nil && (all || ended):
			p := u.pending
			u.pending = nil
			u.open(now)
			out = append(out, l.take(u, key, p.kind, p.peer))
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

// refusalLimiter turns refused subscribers into alert-subscribers-full
// findings, at most one per uid in each refusalEvery, with the refusals
// between counted.
type refusalLimiter struct {
	every time.Duration
	byUID map[uint64]*uidRefusals
}

type uidRefusals struct {
	told time.Time
	held int
	// last describes the newest refusal held back.
	last refusal
}

type refusal struct {
	peer         *entry.Peer
	holds, inUse int
}

// refuse counts a refused subscriber of peer, whose uid held holds slots
// while inUse were in use, and returns the finding to record now, if any.
func (l *refusalLimiter) refuse(peer *entry.Peer, holds, inUse int, now time.Time) (store.Draft, bool) {
	if l.byUID == nil {
		l.byUID = map[uint64]*uidRefusals{}
	}
	key := peerKey(peer)
	u, ok := l.byUID[key]
	r := refusal{peer: peer, holds: holds, inUse: inUse}
	if ok && now.Sub(u.told) < l.every {
		u.held++
		u.last = r
		return store.Draft{}, false
	}
	held := 0
	if ok {
		held = u.held
	}
	l.byUID[key] = &uidRefusals{told: now}
	return refusalFinding(r, held+1), true
}

// due returns the findings of refusals held back whose uid's window has
// ended, and when the next such window ends.
func (l *refusalLimiter) due(now time.Time) (out []store.Draft, next time.Time) {
	for key, u := range l.byUID {
		end := u.told.Add(l.every)
		switch {
		case u.held > 0 && !now.Before(end):
			out = append(out, refusalFinding(u.last, u.held))
			u.told, u.held = now, 0
		case u.held > 0:
			if next.IsZero() || end.Before(next) {
				next = end
			}
		case !now.Before(end):
			delete(l.byUID, key)
		}
	}
	return out, next
}

// flush returns the findings of every refusal held back.
func (l *refusalLimiter) flush() (out []store.Draft) {
	for _, u := range l.byUID {
		if u.held > 0 {
			out = append(out, refusalFinding(u.last, u.held))
			u.held = 0
		}
	}
	return out
}

// refusalFinding is the finding of n refusals of the uid of r, r the newest.
func refusalFinding(r refusal, n int) store.Draft {
	who := "uid unknown, pid unknown"
	if r.peer != nil {
		who = "uid " + strconv.FormatUint(uint64(r.peer.UID), 10) + ", pid " + strconv.FormatInt(int64(r.peer.PID), 10)
	}
	msg := "a subscriber to the alert stream (" + who + ") was refused: its uid holds " +
		strconv.Itoa(r.holds) + " of the " + strconv.Itoa(maxSubscribersPerUID) + " subscriptions one uid may have, and " +
		strconv.Itoa(r.inUse) + " of " + strconv.Itoa(maxSubscribers) + " are in use; the desktop notifier may be shut out"
	if n > 1 {
		msg += "; " + strconv.Itoa(n) + " subscribers of this uid were refused since the last such finding, this was the newest"
	}
	return findingDraft(detect.Finding{Rule: ruleSubscribersFull, Severity: detect.High, Message: msg})
}
