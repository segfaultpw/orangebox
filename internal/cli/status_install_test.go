package cli

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/segfaultpw/orangebox/internal/config"
)

// TestInstallCheck: status says whether anyone but root could replace what
// was installed, and names the first path that someone could.
func TestInstallCheck(t *testing.T) {
	dir := fs.ModeDir | 0o755
	f := fakeFiles{
		"/": {0, dir, ""}, "/opt": {0, dir, ""}, "/opt/orangebox": {0, dir, ""}, "/opt/orangebox/bin": {0, dir, ""},
		"/opt/orangebox/bin/orangebox": {0, 0o755, ""}, "/opt/orangebox/bin/orangeboxd": {0, 0o755, ""},
	}
	paths := []string{"/opt/orangebox/bin/orangebox", "/opt/orangebox/bin/orangeboxd"}
	ch := installCheck(paths, f)
	if !ch.ok || ch.name != "install" || ch.text != "only root can change the 2 installed files and the directories above them" {
		t.Fatalf("a root-owned install: %+v", ch)
	}
	f["/opt/orangebox/bin"] = node{501, dir, ""}
	ch = installCheck(paths, f)
	want := "/opt/orangebox/bin is owned by uid 501, not by root: whoever that is can replace /opt/orangebox/bin/orangebox, and with it what is recorded"
	if ch.ok || ch.text != want {
		t.Fatalf("a user's directory: %+v\nwant %q", ch, want)
	}
	delete(f, "/opt/orangebox/bin/orangeboxd")
	f["/opt/orangebox/bin"] = node{0, dir, ""}
	if ch = installCheck(paths, f); ch.ok || !strings.Contains(ch.text, "/opt/orangebox/bin/orangeboxd does not exist") {
		t.Fatalf("a missing program: %+v", ch)
	}
}

// TestPolicyCheck: a managed-preferences file for Claude Code outranks the
// managed settings files, hooks included, and status must say so.
func TestPolicyCheck(t *testing.T) {
	dir := t.TempDir()
	if ch := policyCheck(dir); !ch.ok || ch.name != "policy" || ch.text != "no managed preferences for Claude Code in "+dir {
		t.Fatalf("no profile: %+v", ch)
	}
	// A directory that is not there is the usual case on a Mac nobody
	// manages.
	if ch := policyCheck(filepath.Join(dir, "absent")); !ch.ok {
		t.Fatalf("no directory: %+v", ch)
	}
	// Other domains, and other files of a user, say nothing.
	write := func(rel string) string {
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("bplist00"), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	write("com.apple.screensaver.plist")
	write("alice/com.google.Chrome.plist")
	if ch := policyCheck(dir); !ch.ok {
		t.Fatalf("other domains: %+v", ch)
	}
	user := write("alice/com.anthropic.claudecode.plist")
	ch := policyCheck(dir)
	if ch.ok || !strings.Contains(ch.text, user) ||
		!strings.Contains(ch.text, "Claude Code then ignores the hooks in its managed settings files unless that profile sets managedSourcesBehavior to merge") {
		t.Fatalf("a user's profile: %+v", ch)
	}
	machine := write("com.anthropic.claudecode.plist")
	if ch = policyCheck(dir); ch.ok || !strings.Contains(ch.text, machine) || !strings.Contains(ch.text, user) {
		t.Fatalf("both profiles: %+v", ch)
	}
}

// TestStatusChecksTheInstallOnlyOfThisMachine: status on a copy of a log,
// or with another configuration, is not about what is installed here.
func TestStatusChecksTheInstallOnlyOfThisMachine(t *testing.T) {
	for _, tc := range []struct {
		c    common
		want bool
	}{
		{common{config: config.DefaultPath}, true},
		{common{config: config.DefaultPath, dir: "/mnt/copy"}, false},
		{common{config: "/tmp/other.toml"}, false},
	} {
		if got := tc.c.thisMachine(); got != tc.want {
			t.Errorf("%+v: %v, want %v", tc.c, got, tc.want)
		}
	}
}
