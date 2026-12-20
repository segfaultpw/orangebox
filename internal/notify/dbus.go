package notify

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
)

const (
	notifyDest   = "org.freedesktop.Notifications"
	notifyPath   = "/org/freedesktop/Notifications"
	notifyMethod = notifyDest + ".Notify"
	appName      = "orangebox"
	// callTimeout bounds one call, so a notification server that hangs
	// does not stop the notifier.
	callTimeout = 5 * time.Second
	// Urgency levels of the freedesktop notification specification.
	urgencyNormal   = byte(1)
	urgencyCritical = byte(2)
)

// caller is the part of a bus connection the sender uses; tests replace it.
type caller interface {
	call(ctx context.Context, method string, args ...any) error
	close()
}

type dbusSender struct {
	mu   sync.Mutex
	dial func() (caller, error)
	c    caller
}

// NewDBusSender connects to the session bus and returns a Sender that
// posts freedesktop notifications. After a failure of the connection
// itself, the next notification connects again.
func NewDBusSender() (Sender, error) {
	s := &dbusSender{dial: dialSession}
	c, err := s.dial()
	if err != nil {
		return nil, err
	}
	s.c = c
	return s, nil
}

func (s *dbusSender) Notify(title, body string, critical bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.c == nil {
		c, err := s.dial()
		if err != nil {
			return err
		}
		s.c = c
	}
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	err := s.c.call(ctx, notifyMethod, notifyArgs(title, body, critical)...)
	// A D-Bus error reply, such as no notification service, comes over a
	// working connection; anything else may mean the connection is gone.
	var de dbus.Error
	if err != nil && !errors.As(err, &de) {
		s.c.close()
		s.c = nil
	}
	return err
}

// notifyArgs are the arguments of org.freedesktop.Notifications.Notify:
// app name, id to replace, icon, summary, body, actions, hints, timeout.
func notifyArgs(title, body string, critical bool) []any {
	urgency := urgencyNormal
	if critical {
		urgency = urgencyCritical
	}
	return []any{
		appName, uint32(0), "", title, body, []string{},
		map[string]dbus.Variant{"urgency": dbus.MakeVariant(urgency)}, int32(-1),
	}
}

type busCaller struct{ conn *dbus.Conn }

func (b busCaller) call(ctx context.Context, method string, args ...any) error {
	return b.conn.Object(notifyDest, notifyPath).CallWithContext(ctx, method, 0, args...).Err
}

func (b busCaller) close() { _ = b.conn.Close() }

func dialSession() (caller, error) {
	addr, err := sessionBusAddress(os.Getenv)
	if err != nil {
		return nil, err
	}
	conn, err := dbus.Connect(addr)
	if err != nil {
		return nil, fmt.Errorf("connect to the session bus: %w", err)
	}
	return busCaller{conn}, nil
}

// sessionBusAddress finds the session bus the way the desktop does. It
// never starts a bus: dbus.ConnectSessionBus may launch one when it finds
// none, which would only show notifications to nobody.
func sessionBusAddress(getenv func(string) string) (string, error) {
	if a := getenv("DBUS_SESSION_BUS_ADDRESS"); a != "" && a != "autolaunch:" {
		return a, nil
	}
	if dir := getenv("XDG_RUNTIME_DIR"); dir != "" {
		return "unix:path=" + filepath.Join(dir, "bus"), nil
	}
	return "", errors.New("no session bus: neither DBUS_SESSION_BUS_ADDRESS nor XDG_RUNTIME_DIR is set")
}
