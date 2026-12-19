// Package cli implements the orangebox command line.
package cli

import (
	"fmt"
	"io"

	"github.com/segfaultpw/orangebox/internal/version"
)

const usage = `usage: orangebox <command> [arguments]

commands:
  hook --harness <name> [--socket <path>]
                 send one hook event from stdin to orangeboxd; always exits 0
                 and prints nothing
  version        print the version
  help           print this help
`

// Main runs the command line with args (without the program name) and
// returns the exit status.
func Main(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = io.WriteString(stderr, usage)
		return 2
	}
	switch args[0] {
	case "hook":
		return Hook(args[1:], stdin)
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
