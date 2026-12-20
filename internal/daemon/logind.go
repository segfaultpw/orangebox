package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/store"
)

const (
	logindName      = "org.freedesktop.login1"
	logindPath      = dbus.ObjectPath("/org/freedesktop/login1")
	logindManager   = "org.freedesktop.login1.Manager"
	prepareForSleep = logindManager + ".PrepareForSleep"
	sleepRetryMin   = time.Second
	sleepRetryMax   = 60 * time.Second
	// sleepStable is how long a subscription must last for the backoff to
	// start again from sleepRetryMin, so a bus that accepts and drops at
	// once is not tried every second.
	sleepStable    = 30 * time.Second
	busCallTimeout = 5 * time.Second
	// suspendSyncLimit bounds the whole hold of the delay lock once the
	// machine wants to sleep: handing the suspend entry to the pipeline and
	// waiting for it to be on disk.
	suspendSyncLimit = 2 * time.Second
)

// sleepSource is logind as the daemon uses it.
type sleepSource interface {
	// subscribe connects and returns the PrepareForSleep signals: true
	// before the machine sleeps, false after it wakes. The channel is
	// closed when the connection ends or ctx is done.
	subscribe(ctx context.Context) (<-chan bool, error)
	// inhibit takes a delay lock on sleep, which logind waits for, up to
	// its InhibitDelayMaxSec, before the machine sleeps; closing it lets
	// the machine go.
	inhibit(ctx context.Context) (io.Closer, error)
}

// logindSource is the sleepSource of the system bus.
type logindSource struct{}

func (logindSource) subscribe(ctx context.Context) (<-chan bool, error) {
	conn, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		return nil, fmt.Errorf("connect to the system bus: %w", err)
	}
	owner, err := nameOwner(ctx, conn)
	if err == nil {
		// The bus matches the sender against the owner of logind's name,
		// so no other client can pass for logind.
		err = conn.AddMatchSignal(
			dbus.WithMatchSender(logindName), dbus.WithMatchObjectPath(logindPath),
			dbus.WithMatchInterface(logindManager), dbus.WithMatchMember("PrepareForSleep"),
		)
	}
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	sigs := make(chan *dbus.Signal, 16)
	conn.Signal(sigs)
	out := make(chan bool)
	go func() {
		defer close(out)
		defer func() { _ = conn.Close() }()
		for {
			select {
			case <-ctx.Done():
				return
			case s, ok := <-sigs:
				if !ok {
					return
				}
				if s.Sender != owner {
					// logind restarted under a new unique name.
					if o, err := nameOwner(ctx, conn); err == nil {
						owner = o
					}
				}
				v, ok := sleepValue(s, owner)
				if !ok {
					continue
				}
				select {
				case out <- v:
				case <-ctx.Done():
					return
				}
			}
		}
	}()
	return out, nil
}

func nameOwner(ctx context.Context, conn *dbus.Conn) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, busCallTimeout)
	defer cancel()
	var owner string
	if err := conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetNameOwner", 0, logindName).Store(&owner); err != nil {
		return "", fmt.Errorf("find logind on the system bus: %w", err)
	}
	return owner, nil
}

func (logindSource) inhibit(ctx context.Context) (io.Closer, error) {
	conn, err := dbus.ConnectSystemBus(dbus.WithContext(ctx))
	if err != nil {
		return nil, fmt.Errorf("connect to the system bus: %w", err)
	}
	defer func() { _ = conn.Close() }()
	if !conn.SupportsUnixFDs() {
		return nil, errors.New("the system bus connection cannot pass file descriptors")
	}
	ctx, cancel := context.WithTimeout(ctx, busCallTimeout)
	defer cancel()
	var fd dbus.UnixFD
	err = conn.Object(logindName, logindPath).CallWithContext(ctx, logindManager+".Inhibit", 0,
		"sleep", "orangebox", "record the suspend marker", "delay").Store(&fd)
	if err != nil {
		return nil, fmt.Errorf("take a delay lock on sleep: %w", err)
	}
	if fd < 0 {
		return nil, errors.New("take a delay lock on sleep: logind gave no file descriptor")
	}
	return os.NewFile(uintptr(fd), "logind-delay-lock"), nil
}

// sleepValue reads a PrepareForSleep signal from owner.
func sleepValue(s *dbus.Signal, owner string) (sleeping, ok bool) {
	if s.Sender != owner || s.Path != logindPath || s.Name != prepareForSleep || len(s.Body) != 1 {
		return false, false
	}
	sleeping, ok = s.Body[0].(bool)
	return sleeping, ok
}

// sleepWatch appends a suspend entry before the machine sleeps and a
// resume entry after it wakes. It holds a delay lock on sleep while the
// machine is awake, and lets it go once the suspend entry is on disk. When
// logind cannot be reached, or the lock cannot be had, it says so once and
// carries on; recording does not depend on it.
type sleepWatch struct {
	src           sleepSource
	out           chan<- sideDraft
	log           *log.Logger
	retry, stable time.Duration
	// limit, when set, replaces suspendSyncLimit; tests set it.
	limit time.Duration

	lock       io.Closer
	lockFailed bool
}

func (w *sleepWatch) run(ctx context.Context) {
	defer w.release()
	wait := w.retry
	down := false
	for {
		ch, err := w.src.subscribe(ctx)
		if err == nil {
			start := time.Now()
			w.hold(ctx)
			if !w.follow(ctx, ch) {
				return
			}
			w.release()
			if time.Since(start) >= w.stable {
				down, wait = false, w.retry
			}
			err = errors.New("the connection to the system bus closed")
		}
		if ctx.Err() != nil {
			return
		}
		if !down {
			w.log.Printf("cannot watch logind for suspend and resume, trying again: %v", err)
			down = true
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		wait = nextSleepRetry(wait)
	}
}

// follow records the signals of one subscription until it ends, and
// reports false if ctx ended it.
func (w *sleepWatch) follow(ctx context.Context, ch <-chan bool) bool {
	for {
		select {
		case <-ctx.Done():
			return false
		case sleeping, ok := <-ch:
			switch {
			case !ok:
				return true
			case sleeping:
				w.record(ctx, entry.KindSuspend, true)
				w.release()
			default:
				w.record(ctx, entry.KindResume, false)
				w.hold(ctx)
			}
		}
	}
}

// hold takes the delay lock unless it is held.
func (w *sleepWatch) hold(ctx context.Context) {
	if w.lock != nil {
		return
	}
	lock, err := w.src.inhibit(ctx)
	if err != nil {
		if !w.lockFailed && ctx.Err() == nil {
			w.log.Printf("cannot delay sleep to record the suspend marker, recording it without: %v", err)
			w.lockFailed = true
		}
		return
	}
	w.lock = lock
}

func (w *sleepWatch) release() {
	if w.lock != nil {
		_ = w.lock.Close()
		w.lock = nil
	}
}

// record hands the entry of kind k to the pipeline. With synced set it
// then waits until the entry is appended and on disk, and the handover and
// that wait together take at most suspendSyncLimit: the machine is held
// awake meanwhile, and a pipeline that is behind must not hold it longer.
func (w *sleepWatch) record(ctx context.Context, k entry.Kind, synced bool) {
	sd := sideDraft{Draft: store.Draft{Kind: k}}
	if !synced {
		select {
		case w.out <- sd:
		case <-ctx.Done():
		}
		return
	}
	sd.synced = make(chan error, 1)
	limit := orDefault(w.limit, suspendSyncLimit)
	t := time.NewTimer(limit)
	defer t.Stop()
	select {
	case w.out <- sd:
	case <-t.C:
		w.log.Printf("the %s entry was not recorded within %v; letting the machine sleep", k, limit)
		return
	case <-ctx.Done():
		return
	}
	select {
	case err := <-sd.synced:
		if err != nil {
			w.log.Printf("the %s entry may not be on disk before the machine sleeps: %v", k, err)
		}
	case <-t.C:
		w.log.Printf("the %s entry was not on disk within %v; letting the machine sleep", k, limit)
	case <-ctx.Done():
	}
}

func nextSleepRetry(wait time.Duration) time.Duration {
	return min(wait*2, sleepRetryMax)
}
