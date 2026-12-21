package cli

import (
	"slices"
	"strings"
	"testing"
)

func TestHostSystemCommandLines(t *testing.T) {
	var got []string
	h := hostSystem{command: func(name string, args ...string) error {
		got = append(got, strings.Join(append([]string{name}, args...), " "))
		return nil
	}}
	for _, err := range []error{
		h.AddToGroup("alice", "orangebox"),
		h.Systemctl("enable", "--now", "orangeboxd.socket"),
		h.SystemctlUser("alice", "enable", "--now", "orangebox-notify.service"),
		h.Systemctl("reload", "orangeboxd.service"),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	want := []string{
		"usermod -aG orangebox alice",
		"systemctl enable --now orangeboxd.socket",
		"systemctl --user --machine=alice@ enable --now orangebox-notify.service",
		"systemctl reload orangeboxd.service",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("commands %q, want %q", got, want)
	}
}

// needsLockHolder is for tests that find the running daemon by the lock it
// holds, which Linux can.
func needsLockHolder(*testing.T) {}
