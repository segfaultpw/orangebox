package e2e

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestMain(m *testing.M) {
	os.Exit(run(m))
}

func run(m *testing.M) int {
	dir, err := os.MkdirTemp("", "obx-bin")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer func() { _ = os.RemoveAll(dir) }()
	for _, b := range []struct {
		dst *string
		pkg string
	}{
		{&OrangeboxBin, "github.com/segfaultpw/orangebox/cmd/orangebox"},
		{&OrangeboxdBin, "github.com/segfaultpw/orangebox/cmd/orangeboxd"},
	} {
		*b.dst = filepath.Join(dir, filepath.Base(b.pkg))
		cmd := exec.CommandContext(context.Background(), "go", "build", "-o", *b.dst, b.pkg)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		if err := cmd.Run(); err != nil {
			fmt.Fprintf(os.Stderr, "build %s: %v\n", b.pkg, err)
			return 1
		}
	}
	firstRun(OrangeboxBin, "version")
	firstRun(OrangeboxdBin, "-h")
	return m.Run()
}
