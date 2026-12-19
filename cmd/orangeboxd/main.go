// Command orangeboxd is the orangebox daemon. It records agent events sent
// to its ingest socket in a sealed, append-only log.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/segfaultpw/orangebox/internal/config"
	"github.com/segfaultpw/orangebox/internal/daemon"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stderr))
}

func run(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("orangeboxd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("config", config.DefaultPath, "configuration file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "orangeboxd: unexpected argument %q\n", fs.Arg(0))
		return 2
	}
	cfg, _, err := config.Load(*path)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "orangeboxd: %v\n", err)
		return 1
	}
	if err := daemon.Run(context.Background(), cfg, *path); err != nil {
		_, _ = fmt.Fprintf(stderr, "orangeboxd: %v\n", err)
		return 1
	}
	return 0
}
