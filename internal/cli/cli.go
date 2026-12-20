// Package cli implements the orangebox command line.
package cli

import (
	"fmt"
	"io"

	"github.com/segfaultpw/orangebox/internal/version"
)

const usage = `usage: orangebox <command> [arguments]

commands:
  log            list recorded events with their findings
                 [--session <id>] [--since <t>] [--until <t>] [--cwd <dir>]
                 [--tool <name>] [--grep <regexp>] [--severity <level>] [--json]
  alerts         log, only entries with findings (--severity low by default)
  show <seq>     print one entry in full: every field, its raw JSON, the
                 decoded layers of its command and the findings about it
  sessions       list sessions with start, working directory and counts
                 [--session <id>] [--since <t>] [--until <t>] [--cwd <dir>]
  tail           print the last entries and follow new ones [-n <count>]
  head           print the newest entry as seq=<n> ts=<time> hash=<hex>
  verify         check the hash chain, the signatures and the time gaps
                 [--key-file <path> | --no-key] [--max-ratchet <steps>]
                 exit status 0: passed, 1: failed, 2: passed with unclean gaps
  status         check the daemon, the log, the hooks and the notifier
  notify         show findings as desktop notifications, as the user service
                 orangebox-notify does; reconnects when the daemon restarts
                 [--socket <path>] [--min-severity <level>] [--config <path>]
  hook --harness <name> [--socket <path>]
                 send one hook event from stdin to orangeboxd; always exits 0
                 and prints nothing
  version        print the version
  help           print this help

Commands that read the log take --dir <path> (default: state_dir from the
configuration) and --config <path> (default: /etc/orangebox/config.toml).
<t> is a duration before now, such as 90m, 2d or 1w, or an RFC 3339 time.
`

// Main runs the command line with args (without the program name) and
// returns the exit status.
func Main(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, usage)
		return 2
	}
	rest := args[1:]
	switch args[0] {
	case "hook":
		return Hook(rest, stdin)
	case "log":
		return runLog(rest, stdout, stderr)
	case "alerts":
		return runAlerts(rest, stdout, stderr)
	case "show":
		return runShow(rest, stdout, stderr)
	case "sessions":
		return runSessions(rest, stdout, stderr)
	case "tail":
		return runTail(rest, stdout, stderr)
	case "head":
		return runHead(rest, stdout, stderr)
	case "verify":
		return runVerify(rest, stdin, stdout, stderr)
	case "status":
		return runStatus(rest, stdout, stderr)
	case "notify":
		return runNotify(rest, stderr)
	case "version":
		_, _ = fmt.Fprintf(stdout, "orangebox %s\n", version.String())
		return 0
	case "help", "-h", "--help":
		_, _ = io.WriteString(stdout, usage)
		return 0
	}
	_, _ = fmt.Fprintf(stderr, "orangebox: unknown command %q\n%s", args[0], usage)
	return 2
}
