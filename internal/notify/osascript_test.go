package notify

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestOsascriptArgsPassTextAsArguments: the title and the body of a
// finding hold what an agent wrote. They reach osascript as arguments of
// a fixed script and are never part of the script, so nothing in them is
// run.
func TestOsascriptArgsPassTextAsArguments(t *testing.T) {
	title := `HIGH pipe-to-shell "x" & do shell script "id"`
	body := "c\\d`e $(x)\n'; display dialog \"owned\""
	got := osascriptArgs(title, body, false)
	want := []string{
		"-e", "on run argv",
		"-e", "display notification (item 2 of argv) with title (item 1 of argv)",
		"-e", "end run",
		"--", title, body,
	}
	if !slices.Equal(got, want) {
		t.Fatalf("arguments %q\nwant      %q", got, want)
	}
}

func TestOsascriptArgsCriticalAddsASound(t *testing.T) {
	got := osascriptArgs("t", "b", true)
	if want := `display notification (item 2 of argv) with title (item 1 of argv) sound name "Basso"`; got[3] != want {
		t.Fatalf("display line %q, want %q", got[3], want)
	}
	if !slices.Equal(got[len(got)-3:], []string{"--", "t", "b"}) {
		t.Fatalf("arguments end in %q", got[len(got)-3:])
	}
}

// TestOsascriptArgsThatLookLikeOptions: text that starts with a dash, or
// is empty, is still the text.
func TestOsascriptArgsThatLookLikeOptions(t *testing.T) {
	for _, tc := range [][2]string{{"-e", "do shell script \"id\""}, {"--", "-"}, {"", ""}} {
		got := osascriptArgs(tc[0], tc[1], false)
		i := slices.Index(got, "--")
		if i != 6 || len(got) != 9 || got[7] != tc[0] || got[8] != tc[1] {
			t.Errorf("%q: arguments %q", tc, got)
		}
		for _, line := range []string{got[1], got[3], got[5]} {
			if tc[1] != "" && strings.Contains(line, tc[1]) {
				t.Errorf("%q: the script holds the text: %q", tc, line)
			}
		}
	}
}

func TestOsascriptSenderRunsOsascript(t *testing.T) {
	var name string
	var args []string
	s := &osascriptSender{limit: time.Second, run: func(_ context.Context, n string, a ...string) error {
		name, args = n, a
		return nil
	}}
	if err := s.Notify("title", "body", true); err != nil {
		t.Fatal(err)
	}
	if name != "/usr/bin/osascript" || !slices.Equal(args, osascriptArgs("title", "body", true)) {
		t.Fatalf("ran %q %q", name, args)
	}
	boom := errors.New("execution error: Not authorized to send Apple events (-1743)")
	s.run = func(context.Context, string, ...string) error { return boom }
	if err := s.Notify("t", "b", false); !errors.Is(err, boom) {
		t.Fatalf("got %v, want the error of osascript", err)
	}
}

// TestOsascriptSenderGivesUpOnAHungOsascript: a notification that cannot
// be shown must not stop the notifier.
func TestOsascriptSenderGivesUpOnAHungOsascript(t *testing.T) {
	s := &osascriptSender{limit: 20 * time.Millisecond, run: func(ctx context.Context, _ string, _ ...string) error {
		<-ctx.Done()
		return ctx.Err()
	}}
	start := time.Now()
	err := s.Notify("t", "b", false)
	if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 5*time.Second {
		t.Fatalf("got %v after %v", err, time.Since(start))
	}
}
