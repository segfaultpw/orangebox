package notify

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestDesktopSenderIsTheSessionBus: on Linux the desktop is reached over
// the session bus, and without one the notifier is told so.
func TestDesktopSenderIsTheSessionBus(t *testing.T) {
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path="+filepath.Join(t.TempDir(), "no-bus"))
	s, err := NewDesktopSender()
	if err == nil || s != nil || !strings.Contains(err.Error(), "session bus") {
		t.Fatalf("NewDesktopSender = %v, %v; want the session bus's error", s, err)
	}
}
