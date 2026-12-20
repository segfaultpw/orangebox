package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/event"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
)

func headsFile(t *testing.T, lines ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "heads.log")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// headLine is what orangebox head printed when seq was the newest entry.
func headLine(t *testing.T, dir string, seq uint64) string {
	t.Helper()
	for rec, err := range store.Read(dir) {
		if err != nil {
			t.Fatal(err)
		}
		if rec.Body.Seq == seq {
			return fmt.Sprintf("seq=%d ts=%s hash=%s", rec.Body.Seq, rec.Body.TS, rec.Line.Hash)
		}
	}
	t.Fatalf("no entry with seq %d", seq)
	return ""
}

func TestVerifyHeadsMatch(t *testing.T) {
	l := newTestLog(t)
	first := l.event(event.Event{SessionID: "s1", Event: event.Prompt}, "")
	second := l.event(event.Event{SessionID: "s1", Event: event.Stop}, "")
	l.event(event.Event{SessionID: "s2", Event: event.Prompt}, "")
	l.close()
	key := keyFile(t, seal.EncodeRoot(l.root, 0))

	// What head prints for the log as it is now is a head that matches.
	code, out, errs := runMain([]string{"head", "--dir", l.dir}, nil)
	if code != 0 || errs != "" {
		t.Fatalf("head: %d %q", code, errs)
	}
	heads := headsFile(t, headLine(t, l.dir, first), "", "# kept on the backup host", headLine(t, l.dir, second), strings.TrimSpace(out))
	code, out, errs = runMain([]string{"verify", "--dir", l.dir, "--key-file", key, "--heads", heads}, nil)
	if code != 0 || errs != "" || !strings.Contains(out, "Heads:       OK (3 saved heads from "+heads+" match the log)\n") {
		t.Fatalf("verify --heads: %d %q\n%s", code, errs, out)
	}
	one := headsFile(t, headLine(t, l.dir, second))
	code, out, _ = runMain([]string{"verify", "--dir", l.dir, "--no-key", "--heads", one}, nil)
	if code != 0 || !strings.Contains(out, "Heads:       OK (1 saved head from "+one+" matches the log)\n") {
		t.Fatalf("verify --heads with one head: %d\n%s", code, out)
	}
}

// TestVerifyHeadsCatchACutTail: a log cut back to an earlier entry, and
// then continued, verifies with its key. Only the saved head shows it.
func TestVerifyHeadsCatchACutTail(t *testing.T) {
	l := newTestLog(t)
	l.event(event.Event{SessionID: "s1", Event: event.Prompt}, "")
	kept := l.event(event.Event{SessionID: "s1", Event: event.Stop}, "")
	l.close()
	key := keyFile(t, seal.EncodeRoot(l.root, 0))
	keptLine := headLine(t, l.dir, kept)

	for name, tc := range map[string]struct {
		lines []string
		want  string
	}{
		"an entry past the end": {
			[]string{keptLine, fmt.Sprintf("seq=%d ts=2026-12-20T10:00:00Z hash=%s", kept+5, strings.Repeat("ab", 32))},
			fmt.Sprintf("line 2: seq %d was saved, and the log ends at seq %d: it was cut back or replaced", kept+5, kept),
		},
		"another hash": {
			[]string{fmt.Sprintf("seq=%d ts=2026-12-20T10:00:00Z hash=%s", kept, strings.Repeat("cd", 32))},
			fmt.Sprintf("line 1: seq %d has another hash in the log than the one saved: the log was rewritten", kept),
		},
	} {
		t.Run(name, func(t *testing.T) {
			heads := headsFile(t, tc.lines...)
			code, out, errs := runMain([]string{"verify", "--dir", l.dir, "--key-file", key, "--heads", heads}, nil)
			if code != 1 || errs != "" {
				t.Fatalf("exit %d %q\n%s", code, errs, out)
			}
			if !strings.Contains(out, "Signatures:  OK") || !strings.Contains(out, "Heads:       FAILED (1 of ") || !strings.Contains(out, tc.want) {
				t.Fatalf("output:\n%s\nwant a passing log whose Heads line fails with %q", out, tc.want)
			}
		})
	}
}

func TestVerifyHeadsBeforeAPrunedStart(t *testing.T) {
	l := newTestLog(t)
	old := l.event(event.Event{SessionID: "s1", Event: event.Prompt}, "")
	oldLine := headLine(t, l.dir, old)
	l.at(48 * time.Hour)
	kept := l.event(event.Event{SessionID: "s2", Event: event.Prompt}, "")
	removed, err := l.st.Prune(logStart.Add(24 * time.Hour))
	if err != nil || len(removed) == 0 {
		t.Fatalf("Prune removed %v: %v", removed, err)
	}
	l.close()
	key := keyFile(t, seal.EncodeRoot(l.root, 0))

	both := headsFile(t, oldLine, headLine(t, l.dir, kept))
	code, out, errs := runMain([]string{"verify", "--dir", l.dir, "--key-file", key, "--heads", both}, nil)
	if code != 0 || errs != "" || !strings.Contains(out, " match") ||
		!strings.Contains(out, "1 older saved head is from before the start of the log and could not be checked\n") {
		t.Fatalf("a head before the pruned start beside one that matches: %d %q\n%s", code, errs, out)
	}
	// With no head in the range of the log, nothing was checked, and that
	// must not read as a pass.
	onlyOld := headsFile(t, oldLine)
	code, out, _ = runMain([]string{"verify", "--dir", l.dir, "--key-file", key, "--heads", onlyOld}, nil)
	if code != 1 || !strings.Contains(out, "every saved head is older than the start of the log at seq ") {
		t.Fatalf("only heads from before the start: %d\n%s", code, out)
	}
}

func TestVerifyHeadsFileErrors(t *testing.T) {
	l := newTestLog(t)
	l.event(event.Event{SessionID: "s1", Event: event.Prompt}, "")
	l.close()
	for name, tc := range map[string]struct{ path, want string }{
		"absent":      {filepath.Join(t.TempDir(), "absent"), "cannot read heads file "},
		"empty":       {headsFile(t, "", "# nothing yet"), " holds no line of orangebox head output"},
		"not a head":  {headsFile(t, "seq=1 ts=2026-12-20T10:00:00Z hash=aa", "ssh: connection refused"), " line 2 is not a line of orangebox head output"},
		"no hash":     {headsFile(t, "seq=4 ts=2026-12-20T10:00:00Z"), " line 1 is not a line of orangebox head output"},
		"seq not set": {headsFile(t, "seq=zero hash=aa"), " line 1 is not a line of orangebox head output"},
	} {
		t.Run(name, func(t *testing.T) {
			code, out, errs := runMain([]string{"verify", "--dir", l.dir, "--no-key", "--heads", tc.path}, nil)
			if code != 1 || out != "" || !strings.Contains(errs, tc.want) {
				t.Fatalf("exit %d, stdout %q, stderr %q, want a failure with %q", code, out, errs, tc.want)
			}
		})
	}
}
