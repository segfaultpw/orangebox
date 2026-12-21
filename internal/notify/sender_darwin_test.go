package notify

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// TestDesktopSenderIsOsascript: on macOS the desktop is reached through
// osascript, with the time limit of one call.
func TestDesktopSenderIsOsascript(t *testing.T) {
	s, err := NewDesktopSender()
	o, ok := s.(*osascriptSender)
	if err != nil || !ok || o.limit != callTimeout || o.run == nil {
		t.Fatalf("NewDesktopSender = %T %+v, %v", s, s, err)
	}
}

// TestRunQuietReportsWhatTheProgramPrinted: an osascript that fails says
// why on its standard error, and that is the error the notifier logs.
func TestRunQuietReportsWhatTheProgramPrinted(t *testing.T) {
	ctx := context.Background()
	if err := runQuiet(ctx, "/bin/sh", "-c", "exit 0"); err != nil {
		t.Fatal(err)
	}
	err := runQuiet(ctx, "/bin/sh", "-c", "echo 'execution error: no' >&2; exit 1")
	if err == nil || err.Error() != "execution error: no" {
		t.Fatalf("got %v", err)
	}
	if err := runQuiet(ctx, "/bin/sh", "-c", "exit 3"); err == nil || !strings.Contains(err.Error(), "/bin/sh") {
		t.Fatalf("a silent failure: %v", err)
	}
	short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if err := runQuiet(short, "/bin/sh", "-c", "sleep 30"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a program that hangs: %v", err)
	}
}

// TestOsascriptAcceptsTheScript runs the real osascript on the script the
// sender uses, with a body that would break out of a quoted string. It
// asserts only that osascript takes the script and the arguments; whether
// a banner appears is for a person to see.
func TestOsascriptAcceptsTheScript(t *testing.T) {
	if testing.Short() {
		t.Skip("shows a notification on the desktop; skipped with -short")
	}
	s, _ := NewDesktopSender()
	if err := s.Notify("orangebox test", `a "quoted" body & do shell script "id"`, false); err != nil {
		t.Fatal(err)
	}
}
