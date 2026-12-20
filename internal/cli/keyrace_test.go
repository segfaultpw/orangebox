package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// TestInitKeyFileRaceNeverTouchesALinkTarget plays the daemon's account
// against init: it keeps renaming a link to a file outside the state
// directory over seal.key while init creates and fills that file. Whatever
// the interleaving, the target must never be modified.
func TestInitKeyFileRaceNeverTouchesALinkTarget(t *testing.T) {
	if testing.Short() {
		t.Skip("2,000 rounds of a race; skipped with -short")
	}
	t.Setenv("SUDO_USER", "")
	const rounds = 2000
	base := t.TempDir()
	victim := filepath.Join(base, "victim")
	const text = "root must not touch this file\n"
	if err := os.WriteFile(victim, []byte(text), 0o644); err != nil { //nolint:gosec // the test checks this mode stays
		t.Fatal(err)
	}
	cfg := filepath.Join(base, "config.toml")
	if err := os.WriteFile(cfg, nil, 0o600); err != nil {
		t.Fatal(err)
	}

	var target atomic.Pointer[string]
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			dir := target.Load()
			if dir == nil {
				continue
			}
			tmp := filepath.Join(*dir, ".plant")
			if os.Symlink(victim, tmp) == nil {
				_ = os.Rename(tmp, filepath.Join(*dir, "seal.key"))
			}
		}
	})
	sys := newFakeSystem()
	outcomes := map[string]int{}
	for i := range rounds {
		dir := filepath.Join(base, fmt.Sprintf("state-%d", i))
		if err := os.Mkdir(dir, 0o750); err != nil {
			t.Fatal(err)
		}
		target.Store(&dir)
		code, _, errs := runAdmin(sys, "init", "--state-dir", dir, "--config", cfg, "--no-systemd")
		switch {
		case code == 0:
			outcomes["initialized"]++
		case strings.Contains(errs, "already initialized"):
			outcomes["link planted before init"]++
		case strings.Contains(errs, "cannot write the key file"):
			outcomes["link planted while writing"]++
		default:
			outcomes[errs]++
		}
	}
	close(stop)
	wg.Wait()
	t.Logf("outcomes over %d rounds: %v", rounds, outcomes)

	fi, err := os.Stat(victim)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(victim)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != text || fi.Mode().Perm() != 0o644 {
		t.Fatalf("after %d rounds the link target holds %q with mode %v", rounds, data, fi.Mode().Perm())
	}
}
