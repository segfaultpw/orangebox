package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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
		if f := draftFinding(out[0]); f.Evidence != "uid=1000 rate=400 threshold=200 seconds=10" || !strings.Contains(f.Message, "the flood has ended") {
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
		rep, err := verify.Run(verify.Options{Dir: e.cfg.StateDir, Roots: []seal.Key{e.root}})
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

// refusedConn reports whether the daemon closed c without an ack.
func refusedConn(t *testing.T, c *net.UnixConn) bool {
	t.Helper()
	if err := c.SetDeadline(time.Now().Add(waitLimit)); err != nil {
		t.Fatal(err)
	}
	if err := c.CloseWrite(); err != nil && !errors.Is(err, net.ErrClosed) {
		// The daemon may have closed its end already.
		var se *os.SyscallError
		if !errors.As(err, &se) {
			t.Fatal(err)
		}
	}
	reply, _ := io.ReadAll(c)
	return len(reply) == 0
}

func TestConnectionCapPerUID(t *testing.T) {
	t.Run("limiter", func(t *testing.T) {
		c := newConnCap(60 * time.Second)
		for i := range 3 {
			if !c.acquire(1000, 3) {
				t.Fatalf("connection %d of 3 refused", i+1)
			}
		}
		if c.acquire(1000, 3) {
			t.Fatal("a fourth connection of the uid was let in")
		}
		if !c.acquire(1001, 3) {
			t.Fatal("another uid was refused for the first one's connections")
		}
		c.release(1000)
		if !c.acquire(1000, 3) {
			t.Fatal("a freed slot was not given again")
		}
		t0 := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
		peer := &entry.Peer{UID: 1000, GID: 1000, PID: 9}
		c.refuse(peer, 3)
		out, next := c.due(t0, false)
		if len(out) != 1 || !next.IsZero() {
			t.Fatalf("first refusal: %d findings, next %v", len(out), next)
		}
		f := draftFinding(out[0])
		if f.Rule != ruleConnsFull || f.Severity != detect.High || f.Evidence != "uid=1000 refused=1 limit=3" ||
			!strings.Contains(f.Message, "uid 1000") || !strings.Contains(f.Message, "3 connections") {
			t.Fatalf("finding %+v", f)
		}
		for range 7 {
			c.refuse(peer, 3)
		}
		out, next = c.due(t0.Add(30*time.Second), false)
		if len(out) != 0 || !next.Equal(t0.Add(60*time.Second)) {
			t.Fatalf("within the minute: %d findings, next %v", len(out), next)
		}
		out, _ = c.due(t0.Add(60*time.Second), false)
		if len(out) != 1 || draftFinding(out[0]).Evidence != "uid=1000 refused=7 limit=3" ||
			!strings.Contains(draftFinding(out[0]).Message, "7 connections of this uid were refused since the last such finding") {
			t.Fatalf("after the minute: %+v", out)
		}
		c.refuse(nil, 3)
		if out, _ := c.due(t0.Add(61*time.Second), true); len(out) != 1 || !strings.Contains(draftFinding(out[0]).Message, "uid unknown") {
			t.Fatalf("refusal of an unknown peer: %+v", out)
		}
	})

	t.Run("daemon", func(t *testing.T) {
		e := newEnv(t)
		e.cfg.Flood.MaxConnsPerUID = 3
		r := e.start()
		held := []*net.UnixConn{r.dialIngest(), r.dialIngest(), r.dialIngest()}
		// The daemon reads from a connection for two seconds before it
		// gives up, so the three stay open while the next ones are tried.
		for i := range 4 {
			if !refusedConn(t, r.dialIngest()) {
				t.Fatalf("connection %d past the cap was served", i+1)
			}
		}
		r.waitFor("the finding", func() bool { return len(findingsOf(t, r.records(), ruleConnsFull)) == 1 })
		for _, c := range held {
			if refusedConn(t, c) {
				t.Fatal("a connection within the cap was not acked")
			}
		}
		// The slots are free again.
		r.send("claude-code", fixture(t, "stop"))
		r.stop()
		recs := r.records()
		got := findingsOf(t, recs, ruleConnsFull)
		// The first refusals are told at once and the ones after them when
		// the daemon stops, within the minute: four in all.
		total := 0
		for _, f := range got {
			var uid, n, limit int
			if _, err := fmt.Sscanf(f.Evidence, "uid=%d refused=%d limit=%d", &uid, &n, &limit); err != nil || uid != os.Getuid() || limit != 3 || f.Severity != detect.High {
				t.Fatalf("finding %+v: %v", f, err)
			}
			total += n
		}
		if len(got) < 1 || len(got) > 2 || total != 4 {
			t.Fatalf("%d findings counting %d refusals, want one or two counting 4: %+v", len(got), total, got)
		}
		if n := countKind(recs, entry.KindEvent); n != 1 {
			t.Fatalf("%d events, want the one sent after the slots were free", n)
		}
	})
}

// TestFloodSettingsReload: a reload takes a new connection cap.
func TestFloodSettingsReload(t *testing.T) {
	e := newEnv(t)
	r := e.start()
	if got := r.d.maxConns.Load(); got != 64 {
		t.Fatalf("cap %d, want the default 64", got)
	}
	e.writeConfig("[flood]\nmax_conns_per_uid = 2\n")
	before := countKind(r.records(), entry.KindConfigLoad)
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	r.waitFor("the reload", func() bool { return countKind(r.records(), entry.KindConfigLoad) > before })
	r.waitFor("the new cap", func() bool { return r.d.maxConns.Load() == 2 })
}

// TestRefusedConnectionsDoNotDelayAcks: connections of a uid past its cap
// are closed at accept, and ten thousand of them change nothing for the
// hooks of another uid. The peer credentials are replaced so that one
// process can be two uids.
func TestRefusedConnectionsDoNotDelayAcks(t *testing.T) {
	if testing.Short() {
		t.Skip("timing test; skipped under -short")
	}
	const floodUID = 4242
	var flooding atomic.Bool
	e := newEnv(t)
	e.cfg.Flood.MaxConnsPerUID = 4
	// The flooder's connections are told by their address: it binds its end.
	e.setup = func(d *Daemon) {
		d.peerOf = func(c *net.UnixConn) (*entry.Peer, error) {
			p, err := peerCred(c)
			if err == nil && c.RemoteAddr() != nil && strings.Contains(c.RemoteAddr().String(), "flood") {
				p.UID = floodUID
			}
			return p, err
		}
	}
	r := e.start()
	raw := fixture(t, "pretooluse_bash")
	// measure sends events one after the other, at least hooks of them
	// and until done says so, and returns how long their acks took.
	const hooks = 500
	measure := func(done func() bool) (n int, p50, p99, slowest time.Duration) {
		var took []time.Duration
		for len(took) < hooks || !done() {
			start := time.Now()
			if err := client.Send(r.cfg.IngestSocket(), "claude-code", raw, timingtest.Scale(t, 2*time.Second)); err != nil {
				t.Fatalf("hook %d: %v", len(took), err)
			}
			took = append(took, time.Since(start))
		}
		slices.Sort(took)
		n = len(took)
		return n, took[n/2], took[n*99/100-1], took[n-1]
	}
	qn, q50, q99, qmax := measure(func() bool { return true })

	// Four connections of the flooding uid stay open and take its slots.
	dialFlood := func(i int) (*net.UnixConn, error) {
		local := &net.UnixAddr{Name: fmt.Sprintf("@obx-flood-%d-%d", os.Getpid(), i), Net: "unix"}
		dl := net.Dialer{LocalAddr: local}
		c, err := dl.DialContext(context.Background(), "unix", r.cfg.IngestSocket())
		if err != nil {
			return nil, err
		}
		return c.(*net.UnixConn), nil
	}
	var holders sync.WaitGroup
	var stopHolders atomic.Bool
	for i := range 4 {
		holders.Go(func() {
			for !stopHolders.Load() {
				c, err := dialFlood(i)
				if err != nil {
					t.Errorf("holder %d: %v", i, err)
					return
				}
				// The daemon closes an idle connection after two seconds,
				// and one past the cap at once; the holder then connects
				// again.
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				_, _ = io.ReadAll(c)
				_ = c.Close()
			}
		})
	}
	r.waitFor("the flooding uid's slots to be taken", func() bool { return r.d.ingest.openOf(floodUID) == 4 })

	const refusals = 10000
	var refused atomic.Int64
	var flood sync.WaitGroup
	flooding.Store(true)
	for w := range 8 {
		flood.Go(func() {
			for flooding.Load() {
				c, err := dialFlood(1000 + w)
				if err != nil {
					continue
				}
				if refusedConn(t, c) {
					refused.Add(1)
				}
				_ = c.Close()
			}
		})
	}
	fn, f50, f99, fmax := measure(func() bool { return refused.Load() >= refusals })
	during := refused.Load()
	flooding.Store(false)
	flood.Wait()
	stopHolders.Store(true)
	holders.Wait()
	t.Logf("hook ack over %d events, quiet: p50 %v, p99 %v, max %v", qn, q50, q99, qmax)
	t.Logf("hook ack over %d events, while %d connections were refused: p50 %v, p99 %v, max %v", fn, during, f50, f99, fmax)
	// The hook gives up at 400ms; on a slower machine than the reference
	// one its acks are slower too.
	if bound := timingtest.Scale(t, 400*time.Millisecond); fmax > bound {
		t.Fatalf("the slowest ack during the flood took %v, bound %v; the hook gives up at 400ms", fmax, bound)
	}
	r.stop()
	recs := r.records()
	if n := countKind(recs, entry.KindEvent); n != qn+fn {
		t.Fatalf("%d events stored of %d", n, qn+fn)
	}
	got := findingsOf(t, recs, ruleConnsFull)
	total := 0
	for _, f := range got {
		var uid, n, limit int
		if _, err := fmt.Sscanf(f.Evidence, "uid=%d refused=%d limit=%d", &uid, &n, &limit); err != nil || uid != floodUID || limit != 4 {
			t.Fatalf("finding %+v: %v", f, err)
		}
		total += n
	}
	// A few of the holders' own reconnects may have been refused as well.
	if len(got) < 1 || len(got) > 3 || int64(total) < refused.Load() {
		t.Fatalf("%d findings counting %d refusals, want one to three counting at least %d", len(got), total, refused.Load())
	}
}

// openOf is the number of connections of the uid key that are open.
func (c *connCap) openOf(key uint64) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.open[key]
}
