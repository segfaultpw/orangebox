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
  report         sum up a period: sessions, tool calls, files written, rules
                 that fired and the worst alerts (--since 24h by default)
                 [--session <id>] [--since <t>] [--until <t>] [--cwd <dir>]
  tail           print the last entries and follow new ones [-n <count>]
  head           print the newest entry as seq=<n> ts=<time> hash=<hex>
                 exit status 3: printed, but unreadable lines were seen; a
                 partial last line of the newest segment is a write in
                 progress, not damage, and leaves the status at 0
  verify         check the hash chain, the signatures and the time gaps
                 [--key-file <path> | --no-key] [--heads <path>]
                 [--max-ratchet <steps>]
                 on a terminal it asks for the keys; anywhere else it needs
                 --key-file, or --no-key to check the hash chain only
                 --heads <path> also checks saved "orangebox head" lines:
                 each must be in the log with the hash it was saved with
                 exit status 0: passed, 1: failed or used wrongly, 2: passed
                 with unclean gaps or a rekey that did not take effect
  status         check the daemon, the log, the hooks and the notifier; a
                 harness that is installed and not recorded fails it
  init           as root: create the key, print it once, add the sudo user
                 to group orangebox and enable the units
                 [--state-dir <path>] [--no-systemd]
  rekey          as root: start a new chain with a new key and print it once;
                 orangeboxd must be running [--state-dir <path>] [--no-systemd]
                 if rekey is killed after writing <state_dir>/rekey.pending,
                 wait 30 seconds before reloading orangeboxd, which then
                 discards the file, or remove the file and run rekey again
  harness list   show each supported harness, where its program is and
                 whether its hooks run orangebox
  harness install [<name>...]
                 as root: register the hooks of Codex (codex) and Gemini CLI
                 (gemini-cli) in their system-wide files, keeping what else
                 those hold; without a name, of each one found in PATH. The
                 hooks of Claude Code come with the package
  harness remove [<name>...]
                 as root: take those hooks out again
  notify         show findings as desktop notifications, as the user service
                 orangebox-notify does; reconnects when the daemon restarts
                 [--socket <path>] [--min-severity <level>] [--config <path>]
                 --test shows one notification and exits
  hook --harness <name> [--socket <path>]
                 send one hook event from stdin to orangeboxd; always exits 0
                 and prints nothing
  version        print the version
  help           print this help

Commands that read the log take --dir <path> (default: state_dir from the
configuration) and --config <path> (default: /etc/orangebox/config.toml).
init and rekey take --config too.
<t> is a duration before now, such as 90m, 2d or 1w, or an RFC 3339 time.
`

// Main runs the command line with args (without the program name) and
// returns the exit status.
func Main(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return MainWith(args, stdin, stdout, stderr, newHostSystem())
}

// MainWith is Main with the machine access of init and rekey given by sys.
func MainWith(args []string, stdin io.Reader, stdout, stderr io.Writer, sys System) int {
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
	case "report":
		return runReport(rest, stdout, stderr)
	case "tail":
		return runTail(rest, stdout, stderr)
	case "head":
		return runHead(rest, stdout, stderr)
	case "verify":
		return runVerify(rest, stdin, stdout, stderr)
	case "status":
		return runStatus(rest, stdout, stderr)
	case "init":
		return runInit(rest, sys, stdout, stderr)
	case "rekey":
		return runRekey(rest, sys, stdout, stderr)
	case "harness":
		return runHarness(rest, sys, stdout, stderr)
	case "notify":
		return runNotify(rest, stdout, stderr)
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
