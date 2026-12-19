package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunReportsArgumentAndStartupErrors(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.toml")
	if err := os.WriteFile(bad, []byte("unknown_key = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	noKey := filepath.Join(dir, "nokey.toml")
	state := filepath.Join(dir, "state")
	if err := os.WriteFile(noKey, []byte("state_dir = \""+state+"\"\nrun_dir = \""+filepath.Join(dir, "run")+"\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args   []string
		code   int
		stderr string
	}{
		{[]string{"--nope"}, 2, "flag provided but not defined"},
		{[]string{"--config", bad, "extra"}, 2, `orangeboxd: unexpected argument "extra"`},
		{[]string{"--config", bad}, 1, "orangeboxd: config " + bad + ": unknown key unknown_key"},
		{[]string{"--config", noKey}, 1, "orangeboxd: not initialized, run: sudo orangebox init\n"},
	} {
		var stderr bytes.Buffer
		if code := run(tc.args, &stderr); code != tc.code || !strings.Contains(stderr.String(), tc.stderr) {
			t.Errorf("%q: exit %d stderr %q, want %d containing %q", tc.args, code, stderr.String(), tc.code, tc.stderr)
		}
	}
}
