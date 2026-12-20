package daemon

import (
	"context"
	"errors"
	"fmt"
	"log"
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
	busCallTimeout  = 5 * time.Second
)

// sleepSource delivers logind's PrepareForSleep signals: true before the
// machine sleeps, false after it wakes.
type sleepSource interface {
	// subscribe connects and returns the signals. The channel is closed
	// when the connection ends or ctx is done.
	subscribe(ctx context.Context) (<-chan bool, error)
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

// sleepValue reads a PrepareForSleep signal from owner.
func sleepValue(s *dbus.Signal, owner string) (sleeping, ok bool) {
	if s.Sender != owner || s.Path != logindPath || s.Name != prepareForSleep || len(s.Body) != 1 {
		return false, false
	}
	sleeping, ok = s.Body[0].(bool)
	return sleeping, ok
}

// watchSleep appends a suspend entry before the machine sleeps and a
// resume entry after it wakes, until ctx is done. When logind cannot be
// reached it says so once and tries again with a backoff from retry up to
// sleepRetryMax; recording does not depend on it.
func watchSleep(ctx context.Context, src sleepSource, out chan<- store.Draft, retry time.Duration, logger *log.Logger) {
	wait := retry
	down := false
	for {
		ch, err := src.subscribe(ctx)
		if err == nil {
			if down {
				logger.Printf("watching logind for suspend and resume again")
				down = false
			}
			wait = retry
			for sleeping := range ch {
				k := entry.KindResume
				if sleeping {
					k = entry.KindSuspend
				}
				select {
				case out <- store.Draft{Kind: k}:
				case <-ctx.Done():
					return
				}
			}
			err = errors.New("the connection to the system bus closed")
		}
		if ctx.Err() != nil {
			return
		}
		if !down {
			logger.Printf("cannot watch logind for suspend and resume, trying again: %v", err)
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

func nextSleepRetry(wait time.Duration) time.Duration {
	return min(wait*2, sleepRetryMax)
}
