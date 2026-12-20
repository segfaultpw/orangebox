package notify

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/godbus/dbus/v5"
)

type fakeCall struct {
	method string
	args   []any
}

type fakeCaller struct {
	calls  *[]fakeCall
	err    error
	closed *int
}

func (f fakeCaller) call(_ context.Context, method string, args ...any) error {
	*f.calls = append(*f.calls, fakeCall{method, args})
	return f.err
}

func (f fakeCaller) close() { *f.closed++ }

func TestDBusSenderCallsNotify(t *testing.T) {
	var calls []fakeCall
	closed := 0
	s := &dbusSender{dial: func() (caller, error) { return fakeCaller{calls: &calls, closed: &closed}, nil }}
	if err := s.Notify("orangebox: high r", "body", false); err != nil {
		t.Fatal(err)
	}
	if err := s.Notify("orangebox: critical r", "body", true); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 || calls[0].method != "org.freedesktop.Notifications.Notify" {
		t.Fatalf("calls = %+v", calls)
	}
	want := []any{
		"orangebox", uint32(0), "", "orangebox: high r", "body", []string{},
		map[string]dbus.Variant{"urgency": dbus.MakeVariant(byte(1))}, int32(-1),
	}
	if !reflect.DeepEqual(calls[0].args, want) {
		t.Fatalf("args = %#v\nwant %#v", calls[0].args, want)
	}
	if got := calls[1].args[6]; !reflect.DeepEqual(got, map[string]dbus.Variant{"urgency": dbus.MakeVariant(byte(2))}) {
		t.Fatalf("hints of a critical finding = %#v", got)
	}
}

func TestDBusSenderReconnectsAfterAConnectionError(t *testing.T) {
	var calls []fakeCall
	closed, dials := 0, 0
	var next error
	s := &dbusSender{dial: func() (caller, error) {
		dials++
		return fakeCaller{calls: &calls, closed: &closed, err: next}, nil
	}}
	// A reply that is a D-Bus error, such as no notification service,
	// keeps the connection.
	next = dbus.Error{Name: "org.freedesktop.DBus.Error.ServiceUnknown"}
	if err := s.Notify("t", "b", false); err == nil {
		t.Fatal("no error")
	}
	if err := s.Notify("t", "b", false); err == nil {
		t.Fatal("no error")
	}
	if dials != 1 || closed != 0 {
		t.Fatalf("dials %d closed %d after D-Bus errors, want the first connection kept", dials, closed)
	}
	// Any other failure drops the connection and the next call dials again.
	s.c = fakeCaller{calls: &calls, closed: &closed, err: errors.New("connection reset")}
	next = nil
	if err := s.Notify("t", "b", false); err == nil {
		t.Fatal("no error")
	}
	if err := s.Notify("t", "b", false); err != nil {
		t.Fatal(err)
	}
	if dials != 2 || closed != 1 {
		t.Fatalf("dials %d closed %d, want a new connection after the failure", dials, closed)
	}
}

func TestSessionBusAddress(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	for _, tc := range []struct {
		env  map[string]string
		want string
	}{
		{map[string]string{"DBUS_SESSION_BUS_ADDRESS": "unix:path=/x/bus", "XDG_RUNTIME_DIR": "/run/user/7"}, "unix:path=/x/bus"},
		{map[string]string{"XDG_RUNTIME_DIR": "/run/user/7"}, "unix:path=/run/user/7/bus"},
		{map[string]string{"DBUS_SESSION_BUS_ADDRESS": "autolaunch:", "XDG_RUNTIME_DIR": "/run/user/7"}, "unix:path=/run/user/7/bus"},
	} {
		got, err := sessionBusAddress(env(tc.env))
		if err != nil || got != tc.want {
			t.Errorf("%v: %q %v, want %q", tc.env, got, err, tc.want)
		}
	}
	if _, err := sessionBusAddress(env(nil)); err == nil {
		t.Error("no error without an address or a runtime directory")
	}
}

func TestNewDBusSenderWithoutABus(t *testing.T) {
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path="+filepath.Join(t.TempDir(), "no-bus"))
	s, err := NewDBusSender()
	if err == nil || s != nil {
		t.Fatalf("NewDBusSender = %v, %v; want an error", s, err)
	}
	if !strings.Contains(err.Error(), "session bus") {
		t.Fatalf("error = %v", err)
	}
}
