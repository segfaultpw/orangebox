package notify

import (
	"context"
	"time"
)

// osascriptPath is the program that shows a notification on macOS for a
// process that is not an application with a bundle of its own.
const osascriptPath = "/usr/bin/osascript"

// osascriptSender shows notifications by running osascript. run runs one
// program until it ends or ctx is done; tests replace it. This file has
// no build constraint so that the script it runs is tested on every
// system.
type osascriptSender struct {
	run   func(ctx context.Context, name string, args ...string) error
	limit time.Duration
}

func (s *osascriptSender) Notify(title, body string, critical bool) error {
	ctx, cancel := context.WithTimeout(context.Background(), s.limit)
	defer cancel()
	return s.run(ctx, osascriptPath, osascriptArgs(title, body, critical)...)
}

// osascriptArgs are the arguments that make osascript show a notification.
// The title and the body come from a finding, which holds text an agent
// chose. They are handed to a fixed script as its arguments, after --, so
// that no quoting stands between that text and being run as AppleScript.
func osascriptArgs(title, body string, critical bool) []string {
	show := "display notification (item 2 of argv) with title (item 1 of argv)"
	if critical {
		show += ` sound name "Basso"`
	}
	return []string{"-e", "on run argv", "-e", show, "-e", "end run", "--", title, body}
}
