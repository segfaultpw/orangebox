package notify

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// NewDesktopSender returns the Sender that shows notifications on this
// system's desktop. A process without an application bundle cannot post
// to the notification centre itself, so osascript does it; the
// notification carries the name of Script Editor.
func NewDesktopSender() (Sender, error) {
	return &osascriptSender{run: runQuiet, limit: callTimeout}, nil
}

// runQuiet runs a program and turns a failure into what it printed.
func runQuiet(ctx context.Context, name string, args ...string) error {
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput() //nolint:gosec // the program is fixed and the text is passed as arguments, see osascriptArgs
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if text := strings.TrimSpace(string(out)); text != "" {
		return errors.New(text)
	}
	return fmt.Errorf("%s: %w", name, err)
}
