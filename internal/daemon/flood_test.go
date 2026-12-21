package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/client"
	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/event"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
	"github.com/segfaultpw/orangebox/internal/timingtest"
	"github.com/segfaultpw/orangebox/internal/verify"
)

// feed counts n events of peer a second, evenly spaced, from from until to,
// and returns the findings the meter gave.
func feed(m *floodMeter, peer *entry.Peer, perSecond int, from, to time.Time, threshold int, sustain time.Duration) []detect.Finding {
	var out []detect.Finding
	step := time.Second / time.Duration(perSecond)
	for now := from; now.Before(to); now = now.Add(step) {
		if dr, ok := m.note(peer, now, threshold, sustain); ok {
			out = append(out, draftFinding(dr))
		}
	}
	return out
}

func draftFinding(dr store.Draft) detect.Finding {
	var f detect.Finding
	dec := json.NewDecoder(bytes.NewReader(dr.Data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil || dr.Kind != entry.KindFinding {
		panic(fmt.Sprintf("not a finding draft: %+v: %v", dr, err))
	}
	return f
}

func TestFloodRaisesCriticalFindingOnce(t *testing.T) {
	t.Run("meter", func(t *testing.T) {
		m := newFloodMeter(floodEvery)
		peer := &entry.Peer{UID: 1000, GID: 1000, PID: 77}
		t0 := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
		// 400 a second against a threshold of 200, sustained for 5 seconds.
		got := feed(m, peer, 400, t0, t0.Add(4*time.Second), 200, 5*time.Second)
		if len(got) != 0 {
			t.Fatalf("finding after 4 seconds: %+v", got)
		}
		got = feed(m, peer, 400, t0.Add(4*time.Second), t0.Add(50*time.Second), 200, 5*time.Second)
		if len(got) != 1 {
			t.Fatalf("%d findings in the first minute of a flood, want one: %+v", len(got), got)
		}
		f := got[0]
		if f.Rule != ruleIntakeFlood || f.Severity != detect.Critical {
			t.Fatalf("finding %+v", f)
		}
		for _, want := range []string{"uid 1000", "400 events in one second", "threshold of 200 a second", "for 5 seconds"} {
			if !strings.Contains(f.Message, want) {
				t.Fatalf("message %q lacks %q", f.Message, want)
			}
		}
		if f.Evidence != "uid=1000 rate=400 threshold=200 seconds=5" {
			t.Fatalf("evidence %q", f.Evidence)
		}
		// The flood goes on: one more finding a minute after the first,
		// with the seconds of flood since.
		got = feed(m, peer, 400, t0.Add(50*time.Second), t0.Add(70*time.Second), 200, 5*time.Second)
		if len(got) != 1 || got[0].Evidence != "uid=1000 rate=400 threshold=200 seconds=60" ||
			!strings.Contains(got[0].Message, "60 seconds of flood since the last such finding") {
			t.Fatalf("second minute: %+v", got)
		}
		// It ends ten seconds after that finding. What was not told yet is told when the
		// minute is over, and then the uid is forgotten.
		feed(m, peer, 400, t0.Add(70*time.Second), t0.Add(76*time.Second), 200, 5*time.Second)
		if out, next := m.due(t0.Add(80*time.Second), false); len(out) != 0 || next.Before(t0.Add(125*time.Second)) || next.After(t0.Add(126*time.Second)) {
			t.Fatalf("due before the minute is over: %d drafts, next %v", len(out), next)
		}
		out, next := m.due(t0.Add(126*time.Second), false)
		if len(out) != 1 || !next.IsZero() {
			t.Fatalf("due when the minute is over: %d drafts, next %v", len(out), next)
		}
		if f := draftFinding(out[0]); f.Evidence != "uid=1000 rate=400 threshold=200 seconds=10 ended" || !strings.Contains(f.Message, "the flood has ended") {
			t.Fatalf("closing finding %+v", f)
		}
		if out, _ := m.due(t0.Add(200*time.Second), false); len(out) != 0 || len(m.byUID) != 0 {
			t.Fatalf("after the flood: %d drafts, %d uids kept", len(out), len(m.byUID))
		}
	})

	t.Run("each uid is measured alone", func(t *testing.T) {
		m := newFloodMeter(floodEvery)
		t0 := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
		a, b := &entry.Peer{UID: 1000}, &entry.Peer{UID: 1001}
		var got []detect.Finding
		for now := t0; now.Before(t0.Add(10 * time.Second)); now = now.Add(time.Second / 150) {
			for _, p := range []*entry.Peer{a, b} {
				if dr, ok := m.note(p, now, 200, 5*time.Second); ok {
					got = append(got, draftFinding(dr))
				}
			}
		}
		if len(got) != 0 {
			t.Fatalf("two uids at 150 a second each raised %+v", got)
		}
	})

	t.Run("daemon", func(t *testing.T) {
		e := newEnv(t)
		e.cfg.Flood.EventsPerSecond = 20
		e.cfg.Flood.SustainSeconds = 1
		// A blocked observer with a full queue does not keep the finding
		// out: the pipeline writes it itself.
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })
		e.queueBytes = 1
		e.drainLimit = 50 * time.Millisecond
		r := e.start(blockingObserver{release})
		raw := fixture(t, "pretooluse_bash")
		sent := 0
		deadline := time.Now().Add(waitLimit)
		flood := func() []detect.Finding { return findingsOf(t, r.records(), ruleIntakeFlood) }
		for len(flood()) == 0 {
			if time.Now().After(deadline) {
				t.Fatalf("no intake-flood finding after %d events; log: %s", sent, r.logs.String())
			}
			for range 50 {
				r.send("claude-code", raw)
				sent++
			}
		}
		for range 200 {
			r.send("claude-code", raw)
			sent++
		}
		r.stop()
		recs := r.records()
		got := findingsOf(t, recs, ruleIntakeFlood)
		if len(got) != 1 {
			t.Fatalf("%d intake-flood findings within a minute, want one: %+v", len(got), got)
		}
		if got[0].Severity != detect.Critical || !strings.Contains(got[0].Message, fmt.Sprintf("uid %d", os.Getuid())) ||
			!strings.Contains(got[0].Message, "threshold of 20 a second") || !strings.HasPrefix(got[0].Evidence, fmt.Sprintf("uid=%d rate=", os.Getuid())) {
			t.Fatalf("finding %+v", got[0])
		}
		// Nothing was dropped for the rate.
		if n := countKind(recs, entry.KindEvent); n != sent {
			t.Fatalf("%d events stored of %d sent", n, sent)
		}
		rep, err := verify.Run(verify.Options{Dir: e.cfg.StateDir, Roots: seal.Roots(e.root)})
		if err != nil || !rep.OK() || len(rep.UnusedRoots) != 0 {
			t.Fatalf("verify: %+v %v", rep, err)
		}
	})
}

// blockingObserver holds the observer goroutine until release is closed.
type blockingObserver struct{ release <-chan struct{} }

func (o blockingObserver) OnEntry(entry.Body, *event.Event) []store.Draft {
	<-o.release
	return nil
}

func TestBurstBelowSustainIsQuiet(t *testing.T) {
	t.Run("meter", func(t *testing.T) {
		m := newFloodMeter(floodEvery)
		peer := &entry.Peer{UID: 1000}
		t0 := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
		// Bursts of 4 seconds far above the threshold, a second apart,
		// never reach 5 seconds above it.
		for i := range 10 {
			from := t0.Add(time.Duration(i) * 6 * time.Second)
			if got := feed(m, peer, 2000, from, from.Add(4*time.Second), 200, 5*time.Second); len(got) != 0 {
				t.Fatalf("burst %d raised %+v", i, got)
			}
			if out, _ := m.due(from.Add(5500*time.Millisecond), false); len(out) != 0 {
				t.Fatalf("burst %d left %d findings due", i, len(out))
			}
		}
		// A rate at the threshold is not above it.
		if got := feed(m, &entry.Peer{UID: 1001}, 200, t0, t0.Add(20*time.Second), 200, 5*time.Second); len(got) != 0 {
			t.Fatalf("a rate at the threshold raised %+v", got)
		}
	})

	t.Run("daemon", func(t *testing.T) {
		e := newEnv(t)
		e.cfg.Flood.EventsPerSecond = 5
		e.cfg.Flood.SustainSeconds = 30
		r := e.start()
		raw := fixture(t, "stop")
		for range 300 {
			r.send("claude-code", raw)
		}
		r.stop()
		recs := r.records()
		if got := findingsOf(t, recs, ruleIntakeFlood); len(got) != 0 {
			t.Fatalf("a burst raised %+v", got)
		}
		if n := countKind(recs, entry.KindEvent); n != 300 {
			t.Fatalf("%d events stored of 300", n)
		}
	})
}

// dialIngest connects to the ingest socket and sends nothing.
func (r *running) dialIngest() *net.UnixConn {
	r.t.Helper()
	var dl net.Dialer
	c, err := dl.DialContext(context.Background(), "unix", r.cfg.IngestSocket())
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { _ = c.Close() })
	return c.(*net.UnixConn)
}

// closedUnacked reports whether the daemon closed c without an ack.
func closedUnacked(t *testing.T, c *net.UnixConn) bool {
	t.Helper()
	if err := c.SetDeadline(time.Now().Add(waitLimit)); err != nil {
		t.Fatal(err)
	}
	// The daemon may have closed its end already.
	_ = c.CloseWrite()
	reply, _ := io.ReadAll(c)
	return len(reply) == 0
}

// openOf is the number of connections of the uid key that hold a slot.
func (c *connCap) openOf(key uint64) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.conns[key])
}

// storeGate is a store whose appends of events wait until it is opened.
type storeGate struct {
	*store.Store
	open    chan struct{}
	once    sync.Once
	waiting atomic.Int64
}

func (g *storeGate) Append(d store.Draft) (entry.Body, error) {
	if d.Kind == entry.KindEvent {
		g.waiting.Add(1)
		<-g.open
	}
	return g.Store.Append(d)
}

func withGate(e *env) *storeGate {
	g := &storeGate{open: make(chan struct{})}
	e.wrap = func(s *store.Store) appender {
		g.Store = s
		return g
	}
	return g
}

// release opens the gate, once.
func (g *storeGate) release() { g.once.Do(func() { close(g.open) }) }

func connsEvidence(t *testing.T, f detect.Finding) (uid, evicted, refused, limit int) {
	t.Helper()
	if _, err := fmt.Sscanf(f.Evidence, "uid=%d evicted=%d refused=%d limit=%d", &uid, &evicted, &refused, &limit); err != nil || f.Rule != ruleConnsFull || f.Severity != detect.High {
		t.Fatalf("finding %+v: %v", f, err)
	}
	return uid, evicted, refused, limit
}

func TestConnectionCapPerUID(t *testing.T) {
	t.Run("slots", func(t *testing.T) {
		c := newConnCap(60 * time.Second)
		var held []*ingestConn
		for i := range 3 {
			ic, evicted := c.admit(1000, 3, nil)
			if ic == nil || evicted != nil {
				t.Fatalf("connection %d of 3: admitted %v, evicted %v", i+1, ic != nil, evicted != nil)
			}
			held = append(held, ic)
		}
		if ic, evicted := c.admit(1001, 3, nil); ic == nil || evicted != nil {
			t.Fatal("another uid was held up by the first one's connections")
		}
		// At the cap the oldest connection that has not delivered a whole
		// message makes room.
		fourth, evicted := c.admit(1000, 3, nil)
		if fourth == nil || evicted != held[0] || c.openOf(1000) != 3 {
			t.Fatalf("at the cap: admitted %v, evicted the oldest %v, %d open", fourth != nil, evicted == held[0], c.openOf(1000))
		}
		// The one that was evicted is told when it has read its message,
		// and one that delivered can no longer be evicted.
		if c.deliver(held[0]) {
			t.Fatal("an evicted connection delivered its message")
		}
		if !c.deliver(held[1]) {
			t.Fatal("a connection within the cap could not deliver")
		}
		fifth, evicted := c.admit(1000, 3, nil)
		if fifth == nil || evicted != held[2] {
			t.Fatalf("the connection that delivered was evicted in place of the next one")
		}
		// With every slot taken by a connection that delivered, a new one
		// has no place.
		if !c.deliver(fourth) || !c.deliver(fifth) {
			t.Fatal("deliver")
		}
		if ic, evicted := c.admit(1000, 3, nil); ic != nil || evicted != nil {
			t.Fatal("a connection was admitted past a cap of connections that all delivered")
		}
		c.release(held[1])
		c.release(held[0])
		if ic, evicted := c.admit(1000, 3, nil); ic == nil || evicted != nil || c.openOf(1000) != 3 {
			t.Fatalf("a freed slot was not given again: %d open", c.openOf(1000))
		}
	})

	t.Run("findings", func(t *testing.T) {
		c := newConnCap(60 * time.Second)
		t0 := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
		peer := &entry.Peer{UID: 1000, GID: 1000, PID: 9}
		c.note(peer, 3, true)
		out, next := c.due(t0, false)
		if len(out) != 1 || !next.IsZero() {
			t.Fatalf("first eviction: %d findings, next %v", len(out), next)
		}
		f := draftFinding(out[0])
		if f.Rule != ruleConnsFull || f.Severity != detect.High || f.Evidence != "uid=1000 evicted=1 refused=0 limit=3" ||
			!strings.Contains(f.Message, "uid 1000") || !strings.Contains(f.Message, "the 3 connections") {
			t.Fatalf("finding %+v", f)
		}
		for range 7 {
			c.note(peer, 3, true)
		}
		c.note(peer, 3, false)
		out, next = c.due(t0.Add(30*time.Second), false)
		if len(out) != 0 || !next.Equal(t0.Add(60*time.Second)) {
			t.Fatalf("within the minute: %d findings, next %v", len(out), next)
		}
		out, _ = c.due(t0.Add(60*time.Second), false)
		if len(out) != 1 || draftFinding(out[0]).Evidence != "uid=1000 evicted=7 refused=1 limit=3" ||
			!strings.Contains(draftFinding(out[0]).Message, "since the last such finding") {
			t.Fatalf("after the minute: %+v", out)
		}
		c.note(nil, 3, false)
		if out, _ := c.due(t0.Add(61*time.Second), true); len(out) != 1 || !strings.Contains(draftFinding(out[0]).Message, "uid unknown") {
			t.Fatalf("a connection of an unknown peer: %+v", out)
		}
	})

	t.Run("daemon evicts the oldest idle connection", func(t *testing.T) {
		e := newEnv(t)
		e.cfg.Flood.MaxConnsPerUID = 3
		r := e.start()
		held := []*net.UnixConn{r.dialIngest(), r.dialIngest(), r.dialIngest()}
		r.waitFor("the three to hold their slots", func() bool { return r.d.ingest.openOf(uint64(os.Getuid())) == 3 })
		// The daemon reads from a connection for two seconds before it
		// gives up, so the three are still open and silent. An event is
		// recorded all the same, at the cost of the oldest of them; the
		// second event finds the slot the first one gave back.
		r.send("claude-code", fixture(t, "stop"))
		// The ack reaches the sender before the daemon has given the
		// connection's slot back, so a second event sent at once can still
		// find the cap full and cost another idle connection.
		r.waitFor("the first event's slot to be given back", func() bool { return r.d.ingest.openOf(uint64(os.Getuid())) == 2 })
		r.send("claude-code", fixture(t, "stop"))
		if !closedUnacked(t, held[0]) {
			t.Fatal("the oldest idle connection was not closed without an ack")
		}
		if closedUnacked(t, held[1]) || closedUnacked(t, held[2]) {
			t.Fatal("a second idle connection was evicted with a slot free")
		}
		r.stop()
		recs := r.records()
		if n := countKind(recs, entry.KindEvent); n != 2 {
			t.Fatalf("%d events recorded of the 2 sent at the cap", n)
		}
		got := findingsOf(t, recs, ruleConnsFull)
		if len(got) != 1 {
			t.Fatalf("findings %+v", got)
		}
		if uid, evicted, refused, limit := connsEvidence(t, got[0]); uid != os.Getuid() || evicted != 1 || refused != 0 || limit != 3 {
			t.Fatalf("finding %+v", got[0])
		}
	})

	t.Run("daemon refuses when every connection has delivered", func(t *testing.T) {
		e := newEnv(t)
		e.cfg.Flood.MaxConnsPerUID = 3
		g := withGate(e)
		r := e.start()
		// Three whole messages wait for the store, which does not take them.
		var senders sync.WaitGroup
		for range 3 {
			senders.Go(func() {
				if err := client.Send(r.cfg.IngestSocket(), "claude-code", fixture(t, "stop"), waitLimit); err != nil {
					t.Errorf("a sender within the cap: %v", err)
				}
			})
		}
		r.waitFor("the three to have delivered", func() bool { return r.d.ingest.deliveredOf(uint64(os.Getuid())) == 3 })
		if !closedUnacked(t, r.dialIngest()) {
			t.Fatal("a fourth connection was served past a cap of connections that all delivered")
		}
		g.release()
		senders.Wait()
		r.stop()
		recs := r.records()
		if n := countKind(recs, entry.KindEvent); n != 3 {
			t.Fatalf("%d events, want the three within the cap", n)
		}
		got := findingsOf(t, recs, ruleConnsFull)
		if len(got) != 1 {
			t.Fatalf("findings %+v", got)
		}
		if _, evicted, refused, _ := connsEvidence(t, got[0]); evicted != 0 || refused != 1 {
			t.Fatalf("finding %+v", got[0])
		}
	})
}

// deliveredOf is the number of connections of the uid key whose message
// was read whole.
func (c *connCap) deliveredOf(key uint64) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, ic := range c.conns[key] {
		if ic.delivered {
			n++
		}
	}
	return n
}

func TestConnCapIsKeptBelowTheDescriptorLimit(t *testing.T) {
	for _, tc := range []struct {
		configured int
		nofile     uint64
		want       int
	}{
		{1024, 16384, 1024},
		{1024, 1024, 1024 - reservedFDs},
		{64, 1024, 64},
		{5000, 4096, 4096 - reservedFDs},
		{10, reservedFDs, 1},
		{10, 0, 1},
	} {
		if got := clampConns(tc.configured, tc.nofile); got != tc.want {
			t.Errorf("a cap of %d with %d descriptors: %d, want %d", tc.configured, tc.nofile, got, tc.want)
		}
	}
	// The daemon says so when it starts with less than it was told.
	e := newEnv(t)
	e.cfg.Flood.MaxConnsPerUID = 1 << 30
	r := e.start()
	if got := r.d.maxConns.Load(); got >= 1<<30 || got < 1 {
		t.Fatalf("cap %d with a configured cap no process can hold", got)
	}
	if !strings.Contains(r.logs.String(), "flood.max_conns_per_uid is 1073741824, more than the ") || !strings.Contains(r.logs.String(), "open files this process may have") {
		t.Fatalf("log = %q", r.logs.String())
	}
}

// TestFloodSettingsReload: a reload takes a new connection cap.
func TestFloodSettingsReload(t *testing.T) {
	e := newEnv(t)
	r := e.start()
	if got := r.d.maxConns.Load(); got != 1024 {
		t.Fatalf("cap %d, want the default 1024", got)
	}
	e.writeConfig("[flood]\nmax_conns_per_uid = 2\n")
	before := countKind(r.records(), entry.KindConfigLoad)
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	r.waitFor("the reload", func() bool { return countKind(r.records(), entry.KindConfigLoad) > before })
	r.waitFor("the new cap", func() bool { return r.d.maxConns.Load() == 2 })
}

// TestIdleConnectionsAtTheCapDoNotBlindTheHooks: one uid holds its whole
// cap of connections open and silent, and opens each again as soon as the
// daemon closes it. Events of the same uid are recorded all the same, every
// one of them, and ten thousand evictions change nothing for their acks.
func TestIdleConnectionsAtTheCapDoNotBlindTheHooks(t *testing.T) {
	if testing.Short() {
		t.Skip("timing test; skipped under -short")
	}
	const limit = 64
	e := newEnv(t)
	e.cfg.Flood.MaxConnsPerUID = limit
	r := e.start()
	raw := fixture(t, "pretooluse_bash")
	// measure sends events one after the other, at least hooks of them
	// and until done says so, and returns how long their acks took.
	const hooks = 300
	measure := func(done func() bool) (n int, p50, p99, slowest time.Duration) {
		var took []time.Duration
		for len(took) < hooks || !done() {
			start := time.Now()
			if err := client.Send(r.cfg.IngestSocket(), "claude-code", raw, timingtest.Scale(t, 400*time.Millisecond)); err != nil {
				t.Fatalf("hook %d: %v", len(took), err)
			}
			took = append(took, time.Since(start))
		}
		slices.Sort(took)
		n = len(took)
		return n, took[n/2], took[n*99/100-1], took[n-1]
	}
	qn, q50, q99, qmax := measure(func() bool { return true })

	var stop atomic.Bool
	var evictions atomic.Int64
	var holders sync.WaitGroup
	for range limit {
		holders.Go(func() {
			for !stop.Load() {
				var dl net.Dialer
				c, err := dl.DialContext(context.Background(), "unix", r.cfg.IngestSocket())
				if err != nil {
					continue
				}
				// Silent until the daemon closes it: at once when it is
				// evicted, after two seconds when it is not.
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				if reply, _ := io.ReadAll(c); len(reply) == 0 {
					evictions.Add(1)
				}
				_ = c.Close()
			}
		})
	}
	r.waitFor("the cap to be held", func() bool { return r.d.ingest.openOf(uint64(os.Getuid())) >= limit })
	const wantEvictions = 10000
	fn, f50, f99, fmax := measure(func() bool { return evictions.Load() >= wantEvictions })
	during := evictions.Load()
	stop.Store(true)
	holders.Wait()
	t.Logf("hook ack over %d events, quiet: p50 %v, p99 %v, max %v", qn, q50, q99, qmax)
	t.Logf("hook ack over %d events, with the cap of %d held by idle connections and %d of them evicted: p50 %v, p99 %v, max %v", fn, limit, during, f50, f99, fmax)
	// The hook gives up at 400ms; on a slower machine than the reference
	// one its acks are slower too.
	if bound := timingtest.Scale(t, 400*time.Millisecond); fmax > bound {
		t.Fatalf("the slowest ack took %v, bound %v; the hook gives up at 400ms", fmax, bound)
	}
	r.stop()
	recs := r.records()
	if n := countKind(recs, entry.KindEvent); n != qn+fn {
		t.Fatalf("%d events stored of %d", n, qn+fn)
	}
	total := 0
	for _, f := range findingsOf(t, recs, ruleConnsFull) {
		_, evicted, _, lim := connsEvidence(t, f)
		if lim != limit {
			t.Fatalf("finding %+v", f)
		}
		total += evicted
	}
	if int64(total) < during {
		t.Fatalf("the findings count %d evictions, the holders saw at least %d", total, during)
	}
}

// TestIdleConnectionReadTimeoutsAreLoggedOnce: connections that send
// nothing until the daemon gives up on them do not fill its log.
func TestIdleConnectionReadTimeoutsAreLoggedOnce(t *testing.T) {
	e := newEnv(t)
	e.setup = func(d *Daemon) { d.readTimeout = 30 * time.Millisecond }
	r := e.start()
	for range 20 {
		c := r.dialIngest()
		if err := c.SetDeadline(time.Now().Add(waitLimit)); err != nil {
			t.Fatal(err)
		}
		// Nothing is sent and the write side stays open.
		if reply, _ := io.ReadAll(c); !bytes.Equal(reply, []byte{client.Ack}) {
			t.Fatalf("an idle connection got %q when the daemon gave up reading", reply)
		}
	}
	if n := strings.Count(r.logs.String(), "i/o timeout"); n != 1 {
		t.Fatalf("%d read timeout lines for 20 idle connections within 10s, want 1: %q", n, r.logs.String())
	}
}

// TestStalledSendersStayEvictable: a connection that sent part of a message
// and then stalls holds its slot no more firmly than a silent one. It can
// be evicted until its message is whole, also after the daemon gave up
// reading it and while what it sent waits to be recorded. What a stalled
// sender left is still recorded once, when its turn comes.
func TestStalledSendersStayEvictable(t *testing.T) {
	e := newEnv(t)
	e.cfg.Flood.MaxConnsPerUID = 4
	e.setup = func(d *Daemon) { d.readTimeout = 100 * time.Millisecond }
	g := withGate(e)
	r := e.start()
	// A failure with the gate shut must still let the daemon stop.
	t.Cleanup(g.release)
	uid := uint64(os.Getuid())
	var senders sync.WaitGroup
	send := func() {
		senders.Go(func() {
			if err := client.Send(r.cfg.IngestSocket(), "claude-code", fixture(t, "stop"), waitLimit); err != nil {
				t.Errorf("a whole event: %v", err)
			}
		})
	}
	// One whole event is in the store's hands, which does not move.
	send()
	r.waitFor("the first event to reach the store", func() bool { return g.waiting.Load() == 1 })
	// Three connections send ten bytes each and nothing more.
	var stalled []*net.UnixConn
	for i := range 3 {
		c := r.dialIngest()
		if _, err := fmt.Fprintf(c, "partial %02d", i); err != nil {
			t.Fatal(err)
		}
		stalled = append(stalled, c)
	}
	r.waitFor("the cap to be full", func() bool { return r.d.ingest.openOf(uid) == 4 })
	// The daemon gives up reading them; what they sent now waits for the
	// store behind the first event.
	time.Sleep(3 * 100 * time.Millisecond)
	if n := r.d.ingest.deliveredOf(uid); n != 1 {
		t.Fatalf("%d connections count as having delivered a whole message, want only the first event's", n)
	}
	// A whole event still gets in, at the cost of the oldest stalled one.
	send()
	r.waitFor("the new event to be admitted", func() bool { return r.d.ingest.deliveredOf(uid) == 2 })
	if reply, _ := io.ReadAll(stalled[0]); len(reply) != 0 {
		t.Fatalf("the oldest stalled connection got %q, want to be closed without an ack", reply)
	}
	g.release()
	senders.Wait()
	for _, c := range stalled[1:] {
		if err := c.SetDeadline(time.Now().Add(waitLimit)); err != nil {
			t.Fatal(err)
		}
		if reply, _ := io.ReadAll(c); !bytes.Equal(reply, []byte{client.Ack}) {
			t.Fatalf("a stalled connection that was not evicted got %q, want the ack for what it had sent", reply)
		}
	}
	r.stop()
	var whole int
	var partial []string
	for _, rec := range r.records() {
		if rec.Body.Kind != entry.KindEvent {
			continue
		}
		if rec.Body.Harness == unknownHarness {
			msg, _ := unparsedOf(t, rec)
			partial = append(partial, string(msg))
		} else {
			whole++
		}
	}
	slices.Sort(partial)
	if whole != 2 || !slices.Equal(partial, []string{"partial 01", "partial 02"}) {
		t.Fatalf("%d whole events and the partial messages %q; want the two events and what the two stalled senders that were not evicted left, once each", whole, partial)
	}
}

func TestByteBudget(t *testing.T) {
	b := newByteBudget(100)
	far := time.Now().Add(waitLimit)
	if !b.acquire(1, 60, far, nil) || !b.acquire(1, 40, far, nil) || b.usedBy(1) != 100 {
		t.Fatalf("within the budget: %d used", b.usedBy(1))
	}
	// Another uid has a budget of its own, and one that holds nothing gets
	// even more than the budget, so that one large message is always read.
	if !b.acquire(2, 250, far, nil) {
		t.Fatal("a uid that held nothing was kept waiting")
	}
	// No room: the wait ends at the deadline, or when the connection is
	// evicted.
	start := time.Now()
	if b.acquire(1, 1, start.Add(50*time.Millisecond), nil) || time.Since(start) < 50*time.Millisecond {
		t.Fatal("bytes past the budget were granted, or refused before the deadline")
	}
	gone := make(chan struct{})
	close(gone)
	if b.acquire(1, 1, far, gone) {
		t.Fatal("bytes were granted to a connection that is gone")
	}
	// Room that comes free wakes a waiter.
	got := make(chan bool, 1)
	go func() { got <- b.acquire(1, 30, far, nil) }()
	time.Sleep(20 * time.Millisecond)
	b.release(1, 40)
	select {
	case ok := <-got:
		if !ok || b.usedBy(1) != 90 {
			t.Fatalf("after a release: granted %v, %d used", ok, b.usedBy(1))
		}
	case <-time.After(waitLimit):
		t.Fatal("a waiter was not woken by a release")
	}
	b.release(1, 90)
	b.release(2, 250)
	b.release(2, 0)
	if b.usedBy(1) != 0 || b.usedBy(2) != 0 || len(b.used) != 0 {
		t.Fatalf("after every release: %v", b.used)
	}
}

// TestLargeMessagesWaitForTheirUidsBudget: with the budget of bytes in
// flight taken by messages that wait for the writer, another large message
// is not read into memory: its connection waits, and when no room comes it
// is closed without an ack and counted. A small event goes through all the
// while, and nothing that was acked is missing.
func TestLargeMessagesWaitForTheirUidsBudget(t *testing.T) {
	e := newEnv(t)
	e.setup = func(d *Daemon) {
		d.readTimeout = 300 * time.Millisecond
		d.inflight = newByteBudget(3 << 20)
	}
	g := withGate(e)
	r := e.start()
	t.Cleanup(g.release)
	uid := uint64(os.Getuid())
	big := bashHook(t, "echo "+strings.Repeat("c", 900<<10))
	var acked, closed atomic.Int64
	var senders sync.WaitGroup
	sendBig := func() {
		senders.Go(func() {
			c := r.dialIngest()
			if err := c.SetDeadline(time.Now().Add(waitLimit)); err != nil {
				t.Error(err)
				return
			}
			// The daemon may stop reading and close while this is written.
			_, _ = c.Write(client.Envelope("claude-code", big))
			_ = c.CloseWrite()
			if reply, _ := io.ReadAll(c); bytes.Equal(reply, []byte{client.Ack}) {
				acked.Add(1)
			} else {
				closed.Add(1)
			}
		})
	}
	// A reader takes room for the largest message before it reads past
	// 64 KiB, which a budget of 3 MiB grants only to a uid that holds
	// nothing. When the 900 KiB are in, in a buffer of 1 MiB, it keeps
	// that megabyte, and the next reader finds no room for a largest one.
	sendBig()
	r.waitFor("the first large message to reach the store", func() bool { return g.waiting.Load() == 1 })
	held := r.d.inflight.usedBy(uid)
	if held == 0 || held > 3<<20 {
		t.Fatalf("%d bytes charged for one message of %d", held, len(big))
	}
	for range 5 {
		sendBig()
	}
	// The small event is not held up by any of this.
	start := time.Now()
	smallDone := make(chan error, 1)
	go func() { smallDone <- client.Send(r.cfg.IngestSocket(), "claude-code", fixture(t, "stop"), waitLimit) }()
	r.waitFor("the waiting senders to be given up", func() bool { return closed.Load() >= 3 })
	if used := r.d.inflight.usedBy(uid); used > 3<<20 {
		t.Fatalf("%d bytes in flight with a budget of %d", used, 3<<20)
	}
	g.release()
	if err := <-smallDone; err != nil {
		t.Fatalf("the small event: %v after %v", err, time.Since(start))
	}
	senders.Wait()
	r.stop()
	recs := r.records()
	large := 0
	for _, rec := range recs {
		if isLarge(rec) {
			large++
		}
	}
	if int64(large) != acked.Load() || acked.Load()+closed.Load() != 6 || closed.Load() == 0 {
		t.Fatalf("%d large messages recorded, %d acked and %d closed of 6", large, acked.Load(), closed.Load())
	}
	// Every one that was closed is counted.
	counted := 0
	for _, f := range findingsOf(t, recs, ruleBytesFull) {
		var u, n int
		var budget int64
		if _, err := fmt.Sscanf(f.Evidence, "uid=%d closed=%d budget=%d", &u, &n, &budget); err != nil || f.Severity != detect.High || budget != 3<<20 || u != os.Getuid() {
			t.Fatalf("finding %+v: %v", f, err)
		}
		counted += n
	}
	if int64(counted) != closed.Load() {
		t.Fatalf("the findings count %d closed connections, the senders saw %d", counted, closed.Load())
	}
	if used := r.d.inflight.usedBy(uid); used != 0 {
		t.Fatalf("%d bytes still charged after everything was written", used)
	}
}

// TestHookKnowsWhatIsReadAtOnce: the hook sends a reduced copy of a large
// event below the size the daemon reads without its sender's budget of
// large message bytes.
func TestHookKnowsWhatIsReadAtOnce(t *testing.T) {
	if smallMessage != client.SmallMessage || client.ReducedMax >= smallMessage {
		t.Fatalf("the daemon reads %d bytes at once, the hook takes it for %d and keeps a copy to %d", smallMessage, client.SmallMessage, client.ReducedMax)
	}
}
