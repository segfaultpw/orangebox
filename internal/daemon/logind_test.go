package daemon

import (
	"context"
	"errors"
	"io"
	"log"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/store"
	"github.com/segfaultpw/orangebox/internal/timingtest"
)

// fakeSleep is a sleepSource whose subscriptions the test drives: each
// call to subscribe takes the next result from results. inhibit fails
// with inhibitErr when it is set, and otherwise hands out fakeLocks that
// call onRelease when closed.
type fakeSleep struct {
	mu         sync.Mutex
	results    []fakeSub
	calls      int
	inhibitErr error
	locks      int
	held       int
	onRelease  func()
}

type fakeSub struct {
	ch  chan bool
	err error
}

func (f *fakeSleep) subscribe(ctx context.Context) (<-chan bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if len(f.results) == 0 {
		// Connected and quiet until the daemon stops.
		ch := make(chan bool)
		context.AfterFunc(ctx, func() { close(ch) })
		return ch, nil
	}
	r := f.results[0]
	f.results = f.results[1:]
	return r.ch, r.err
}

func (f *fakeSleep) inhibit(context.Context) (io.Closer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.locks++
	if f.inhibitErr != nil {
		return nil, f.inhibitErr
	}
	f.held++
	return fakeLock{f}, nil
}

type fakeLock struct{ f *fakeSleep }

// Close calls onRelease before the lock counts as let go, so a test that
// waits for that sees what onRelease saw.
func (l fakeLock) Close() error {
	if l.f.onRelease != nil {
		l.f.onRelease()
	}
	l.f.mu.Lock()
	l.f.held--
	l.f.mu.Unlock()
	return nil
}

func (f *fakeSleep) subscriptions() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *fakeSleep) lockState() (taken, held int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.locks, f.held
}

// opsStore records the appends and syncs of the store, in order.
type opsStore struct {
	*store.Store
	mu  sync.Mutex
	ops []string
}

func (o *opsStore) Append(d store.Draft) (entry.Body, error) {
	b, err := o.Store.Append(d)
	o.mu.Lock()
	o.ops = append(o.ops, "append "+string(d.Kind))
	o.mu.Unlock()
	return b, err
}

func (o *opsStore) Sync() error {
	err := o.Store.Sync()
	o.mu.Lock()
	o.ops = append(o.ops, "sync")
	o.mu.Unlock()
	return err
}

func (o *opsStore) snapshot() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.ops...)
}

func TestSuspendResumeEntries(t *testing.T) {
	first := make(chan bool)
	src := &fakeSleep{results: []fakeSub{
		{err: errors.New("system bus not found")},
		{err: errors.New("system bus not found")},
		{ch: first},
	}}
	ops := &opsStore{}
	var atRelease [][]string
	src.onRelease = func() { atRelease = append(atRelease, ops.snapshot()) }
	e := newEnv(t)
	e.wrap = func(s *store.Store) appender {
		ops.Store = s
		return ops
	}
	e.setup = func(d *Daemon) {
		d.sleepSrc = src
		d.sleepRetry = 20 * time.Millisecond
	}
	r := e.start()
	// The bus was not there at first; recording goes on meanwhile.
	r.send("claude-code", fixture(t, "stop"))
	r.waitFor("the subscription and its lock", func() bool {
		taken, held := src.lockState()
		return src.subscriptions() >= 3 && taken == 1 && held == 1
	})
	first <- true
	r.waitFor("the lock to be let go", func() bool {
		_, held := src.lockState()
		return held == 0
	})
	// The suspend entry was appended, then the log synced, before the
	// machine was let go.
	snap := atRelease[0]
	i := slices.Index(snap, "append suspend")
	if i < 0 || !slices.Contains(snap[i+1:], "sync") {
		t.Fatalf("store operations when the lock was let go: %v", snap)
	}
	first <- false
	r.waitFor("resume and a new lock", func() bool {
		taken, held := src.lockState()
		return countKind(r.records(), entry.KindResume) == 1 && taken == 2 && held == 1
	})
	// The connection drops soon after it was made: the lock is let go, and
	// the watcher subscribes again after its backoff, without a new line.
	close(first)
	r.waitFor("a new subscription", func() bool { return src.subscriptions() >= 4 })
	r.send("claude-code", fixture(t, "stop"))
	r.stop()
	if taken, held := src.lockState(); held != 0 || taken != 3 {
		t.Fatalf("%d locks taken, %d still held after the stop", taken, held)
	}

	var got []entry.Kind
	for _, rec := range e.records() {
		switch rec.Body.Kind {
		case entry.KindSuspend, entry.KindResume, entry.KindEvent:
			got = append(got, rec.Body.Kind)
			if rec.Body.Kind != entry.KindEvent && (rec.Body.Peer != nil || len(rec.Body.Data) != 0) {
				t.Fatalf("%s entry carries %+v %s", rec.Body.Kind, rec.Body.Peer, rec.Body.Data)
			}
		}
	}
	if want := []entry.Kind{entry.KindEvent, entry.KindSuspend, entry.KindResume, entry.KindEvent}; !reflect.DeepEqual(got, want) {
		t.Fatalf("kinds = %v, want %v", got, want)
	}
	logs := r.logs.String()
	if n := strings.Count(logs, "cannot watch logind"); n != 1 ||
		!strings.Contains(logs, "cannot watch logind for suspend and resume, trying again: system bus not found") {
		t.Fatalf("log = %q, want one line for the outage that lasted", logs)
	}
	if strings.Contains(logs, "cannot delay sleep") {
		t.Fatalf("log = %q", logs)
	}
}

func TestSuspendWithoutADelayLock(t *testing.T) {
	sig := make(chan bool)
	src := &fakeSleep{results: []fakeSub{{ch: sig}}, inhibitErr: errors.New("access denied")}
	e := newEnv(t)
	e.setup = func(d *Daemon) { d.sleepSrc = src }
	r := e.start()
	r.waitFor("the subscription", func() bool { return src.subscriptions() == 1 })
	sig <- true
	r.waitFor("suspend", func() bool { return countKind(r.records(), entry.KindSuspend) == 1 })
	sig <- false
	r.waitFor("resume", func() bool { return countKind(r.records(), entry.KindResume) == 1 })
	r.waitFor("the second attempt at the lock", func() bool {
		taken, _ := src.lockState()
		return taken == 2
	})
	logs := r.logs.String()
	if n := strings.Count(logs, "cannot delay sleep to record the suspend marker, recording it without: access denied"); n != 1 {
		t.Fatalf("log = %q, want the denied lock told once", logs)
	}
}

func TestSleepWatchBacksOffWhenTheBusFlaps(t *testing.T) {
	src := &flappingSleep{}
	logs := &syncBuffer{}
	w := &sleepWatch{
		src: src, out: make(chan sideDraft, 8), log: log.New(logs, "", 0),
		retry: 20 * time.Millisecond, stable: time.Hour,
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	w.run(ctx)
	// 20, 40, 80, 160, 320 ms: about six subscriptions in a second, not
	// fifty.
	if n := src.calls.Load(); n > 8 {
		t.Fatalf("%d subscriptions in a second", n)
	}
	if n := strings.Count(logs.String(), "cannot watch logind"); n != 1 {
		t.Fatalf("log = %q", logs.String())
	}
}

// flappingSleep accepts every subscription and drops it at once.
type flappingSleep struct{ calls atomic.Int64 }

func (f *flappingSleep) subscribe(context.Context) (<-chan bool, error) {
	f.calls.Add(1)
	ch := make(chan bool)
	close(ch)
	return ch, nil
}

func (f *flappingSleep) inhibit(context.Context) (io.Closer, error) {
	return nil, errors.New("no lock")
}

func TestSleepWatchBackoffIsCapped(t *testing.T) {
	if got := nextSleepRetry(40 * time.Second); got != sleepRetryMax {
		t.Fatalf("after 40s: %v, want %v", got, sleepRetryMax)
	}
	if got := nextSleepRetry(time.Second); got != 2*time.Second {
		t.Fatalf("after 1s: %v", got)
	}
	if sleepRetryMax != 60*time.Second {
		t.Fatalf("sleepRetryMax = %v", sleepRetryMax)
	}
}

func TestSleepValue(t *testing.T) {
	const owner = ":1.7"
	ok := &dbus.Signal{Sender: owner, Path: logindPath, Name: prepareForSleep, Body: []any{true}}
	if v, valid := sleepValue(ok, owner); !valid || !v {
		t.Fatalf("PrepareForSleep(true) = %v %v", v, valid)
	}
	resume := *ok
	resume.Body = []any{false}
	if v, valid := sleepValue(&resume, owner); !valid || v {
		t.Fatalf("PrepareForSleep(false) = %v %v", v, valid)
	}
	for name, s := range map[string]dbus.Signal{
		"another sender": {Sender: ":1.99", Path: logindPath, Name: prepareForSleep, Body: []any{true}},
		"another path":   {Sender: owner, Path: "/x", Name: prepareForSleep, Body: []any{true}},
		"another signal": {Sender: owner, Path: logindPath, Name: "org.freedesktop.login1.Manager.PrepareForShutdown", Body: []any{true}},
		"no argument":    {Sender: owner, Path: logindPath, Name: prepareForSleep},
		"not a bool":     {Sender: owner, Path: logindPath, Name: prepareForSleep, Body: []any{"yes"}},
	} {
		if _, valid := sleepValue(&s, owner); valid {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLogindSourceWithoutABus(t *testing.T) {
	t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", "unix:path="+filepath.Join(t.TempDir(), "no-bus"))
	ctx, cancel := context.WithTimeout(context.Background(), waitLimit)
	defer cancel()
	if ch, err := (logindSource{}).subscribe(ctx); err == nil || ch != nil {
		t.Fatalf("subscribe = %v, %v; want an error", ch, err)
	}
	if lock, err := (logindSource{}).inhibit(ctx); err == nil || lock != nil {
		t.Fatalf("inhibit = %v, %v; want an error", lock, err)
	}
}

// TestSuspendHandoffIsBounded: the machine is let go two seconds after the
// suspend signal at the latest, also when the pipeline does not take the
// suspend entry at all.
func TestSuspendHandoffIsBounded(t *testing.T) {
	logs := &syncBuffer{}
	// Nothing takes the entry.
	w := &sleepWatch{out: make(chan sideDraft), log: log.New(logs, "", 0), limit: 100 * time.Millisecond}
	start := time.Now()
	w.record(context.Background(), entry.KindSuspend, true)
	if took, bound := time.Since(start), timingtest.Plus(t, 100*time.Millisecond, 1900*time.Millisecond); took < 100*time.Millisecond || took > bound {
		t.Fatalf("record returned after %v, want after its limit of 100ms and by %v", took, bound)
	}
	if !strings.Contains(logs.String(), "the suspend entry was not recorded within 100ms; letting the machine sleep") {
		t.Fatalf("log = %q", logs.String())
	}

	// The limit covers the handover and the wait for the sync together.
	logs = &syncBuffer{}
	out := make(chan sideDraft)
	w = &sleepWatch{out: out, log: log.New(logs, "", 0), limit: 300 * time.Millisecond}
	go func() {
		time.Sleep(200 * time.Millisecond)
		<-out
	}()
	start = time.Now()
	w.record(context.Background(), entry.KindSuspend, true)
	if took, bound := time.Since(start), timingtest.Plus(t, 300*time.Millisecond, 1700*time.Millisecond); took < 250*time.Millisecond || took > bound {
		t.Fatalf("record returned after %v, want at its limit of 300ms and by %v", took, bound)
	}
	if !strings.Contains(logs.String(), "the suspend entry was not on disk within 300ms; letting the machine sleep") {
		t.Fatalf("log = %q", logs.String())
	}
	if suspendSyncLimit != 2*time.Second {
		t.Fatalf("the whole hold is %v, want 2s", suspendSyncLimit)
	}
}
