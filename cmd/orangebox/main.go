// Command orangebox is the orangebox command line and the hook client that
// harnesses run.
package main

import (
	"os"

	"github.com/segfaultpw/orangebox/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
