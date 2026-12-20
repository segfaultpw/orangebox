package daemon

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/segfaultpw/orangebox/internal/entry"
)

// fakeSleep is a sleepSource whose subscriptions the test drives: each
// call to subscribe takes the next result from results.
type fakeSleep struct {
	mu      sync.Mutex
	results []fakeSub
	calls   int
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

func (f *fakeSleep) subscriptions() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func TestSuspendResumeEntries(t *testing.T) {
	first := make(chan bool)
	src := &fakeSleep{results: []fakeSub{
		{err: errors.New("system bus not found")},
		{err: errors.New("system bus not found")},
		{ch: first},
	}}
	e := newEnv(t)
	e.setup = func(d *Daemon) {
		d.sleepSrc = src
		d.sleepRetry = 20 * time.Millisecond
	}
	r := e.start()
	// The bus was not there at first; recording goes on meanwhile.
	r.send("claude-code", fixture(t, "stop"))
	r.waitFor("the subscription", func() bool { return src.subscriptions() >= 3 })
	first <- true
	r.waitFor("suspend", func() bool { return countKind(r.records(), entry.KindSuspend) == 1 })
	first <- false
	r.waitFor("resume", func() bool { return countKind(r.records(), entry.KindResume) == 1 })
	// The connection drops; the watcher subscribes again.
	close(first)
	r.waitFor("a new subscription", func() bool { return src.subscriptions() >= 4 })
	r.send("claude-code", fixture(t, "stop"))
	r.stop()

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
	if n := strings.Count(logs, "cannot watch logind"); n != 2 {
		t.Fatalf("%d lines about logind, want one for each outage: %q", n, logs)
	}
	if !strings.Contains(logs, "cannot watch logind for suspend and resume, trying again: system bus not found") ||
		!strings.Contains(logs, "the connection to the system bus closed") {
		t.Fatalf("log = %q", logs)
	}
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
}
