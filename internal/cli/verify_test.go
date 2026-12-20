package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/event"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
	"github.com/segfaultpw/orangebox/internal/verify"
)

func keyFile(t *testing.T, lines ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "keys")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// fakeTerminal makes stdin a terminal that answers each prompt with the
// next of answers, and records the prompts.
func fakeTerminal(t *testing.T, answers ...string) *int {
	t.Helper()
	oldTerm, oldRead := stdinTerminal, readSecret
	t.Cleanup(func() { stdinTerminal, readSecret = oldTerm, oldRead })
	asked := new(int)
	stdinTerminal = func(io.Reader) (int, bool) { return 7, true }
	readSecret = func(fd int) ([]byte, error) {
		if fd != 7 {
			t.Errorf("read from fd %d, want the terminal", fd)
		}
		if *asked >= len(answers) {
			return nil, errors.New("no more input")
		}
		*asked++
		return []byte(answers[*asked-1]), nil
	}
	return asked
}

func rekeyedLog(t *testing.T) (*testLog, seal.Key, uint64) {
	t.Helper()
	l := newTestLog(t)
	l.event(event.Event{SessionID: "s1", Event: event.Prompt}, "")
	next, err := seal.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	if err := l.st.Rekey(next); err != nil {
		t.Fatal(err)
	}
	from := l.event(event.Event{SessionID: "s1", Event: event.Stop}, "")
	l.close()
	return l, next, from
}

func TestVerifyRekeyedLogWithMissingKeyFails(t *testing.T) {
	l, next, from := rekeyedLog(t)
	code, out, errs := runMain([]string{"verify", "--dir", l.dir, "--key-file", keyFile(t, seal.EncodeRoot(l.root))}, nil)
	if code != 1 || errs != "" {
		t.Fatalf("one key for a rekeyed log: %d %q %q", code, out, errs)
	}
	for _, want := range []string{
		"Signatures:  FAILED using key from ",
		"entries " + thousands(from) + " to " + thousands(from) + " do not verify with any key given: either their key is missing, or they were altered.",
		"Rekeys:      at seq 2\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("output lacks %q:\n%s", want, out)
		}
	}

	code, out, _ = runMain([]string{"verify", "--dir", l.dir, "--key-file", keyFile(t, seal.EncodeRoot(l.root), "", seal.EncodeRoot(next), "")}, nil)
	if code != 0 || !strings.Contains(out, "Signatures:  OK (3 entries) using 2 keys from ") {
		t.Fatalf("both keys: %d\n%s", code, out)
	}
}

func TestVerifyPromptsForKeys(t *testing.T) {
	l, next, from := rekeyedLog(t)
	asked := fakeTerminal(t, seal.EncodeRoot(l.root), " "+strings.ToLower(seal.EncodeRoot(next))+" ")
	code, out, errs := runMain([]string{"verify", "--dir", l.dir}, nil)
	if code != 0 || *asked != 2 || !strings.Contains(out, "Signatures:  OK (3 entries) using 2 keys from prompt\n") {
		t.Fatalf("prompted twice: %d asked %d\n%s\n%s", code, *asked, out, errs)
	}
	seq := strconv.FormatUint(from, 10)
	if !strings.HasPrefix(errs, "Recovery code: \nEntries "+seq+" to "+seq+" do not verify with any key given: either their key is missing, or they were altered.\nAnother recovery code (Enter to stop): \n") {
		t.Fatalf("prompts %q", errs)
	}

	asked = fakeTerminal(t, seal.EncodeRoot(l.root), "")
	code, out, _ = runMain([]string{"verify", "--dir", l.dir}, nil)
	if code != 1 || *asked != 2 || !strings.Contains(out, "do not verify with any key given: either their key is missing, or they were altered.") {
		t.Fatalf("second key left out: %d asked %d\n%s", code, *asked, out)
	}

	fakeTerminal(t, "")
	code, _, errs = runMain([]string{"verify", "--dir", l.dir}, nil)
	if code != 1 || !strings.Contains(errs, "no recovery code entered; use --no-key") {
		t.Fatalf("empty first answer: %d %q", code, errs)
	}

	fakeTerminal(t, "obx1-AAAA")
	code, _, errs = runMain([]string{"verify", "--dir", l.dir}, nil)
	if code != 1 || !strings.Contains(errs, "orangebox: recovery code has the wrong length\n") {
		t.Fatalf("bad code: %d %q", code, errs)
	}

	asked = fakeTerminal(t)
	code, out, _ = runMain([]string{"verify", "--no-key", "--dir", l.dir}, nil)
	if code != 0 || *asked != 0 || !strings.Contains(out, "Signatures:  not checked (no key supplied)") {
		t.Fatalf("--no-key on a terminal: %d asked %d\n%s", code, *asked, out)
	}
}

func TestVerifyKeyFileErrors(t *testing.T) {
	l := newTestLog(t)
	l.event(event.Event{Event: event.Stop}, "")
	l.close()
	for _, tc := range []struct {
		path, want string
	}{
		{filepath.Join(t.TempDir(), "absent"), "cannot read key file "},
		{keyFile(t, "", "  "), " holds no recovery code"},
		{keyFile(t, seal.EncodeRoot(l.root), "obx1-zzzz-zzzz"), " line 2: recovery code "},
	} {
		code, out, errs := runMain([]string{"verify", "--dir", l.dir, "--key-file", tc.path}, nil)
		if code != 1 || out != "" || !strings.Contains(errs, tc.want) || strings.Count(errs, "\n") != 1 {
			t.Errorf("%s: %d %q %q", tc.path, code, out, errs)
		}
	}
}

func TestVerifyNoticeAndMaxRatchet(t *testing.T) {
	dir := t.TempDir()
	root, err := seal.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	const first = slowStartSeq + 1
	if err := seal.SaveState(filepath.Join(dir, store.KeyFileName), seal.State{Seq: first, Key: root}); err != nil {
		t.Fatal(err)
	}
	st, _, err := store.Open(store.Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Append(store.Draft{Kind: entry.KindHeartbeat}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	keys := keyFile(t, seal.EncodeRoot(root))
	code, out, errs := runMain([]string{"verify", "--dir", dir, "--key-file", keys, "--max-ratchet", "5"}, nil)
	if code != 1 || !strings.Contains(errs, "the log starts at seq 10,000,001") || strings.Count(errs, "\n") != 1 {
		t.Fatalf("notice: %d %q", code, errs)
	}
	if !strings.Contains(out, "Signatures:  FAILED using key from ") || !strings.Contains(out, "MaxRatchet budget of 5") ||
		!strings.Contains(out, "History:     starts at seq 10,000,001 (earlier entries were pruned or are missing)") {
		t.Fatalf("budget: \n%s", out)
	}
	code, _, errs = runMain([]string{"verify", "--dir", dir, "--no-key"}, nil)
	if code != 0 || errs != "" {
		t.Fatalf("no notice without a key: %d %q", code, errs)
	}
}

func TestWriteVerifyReport(t *testing.T) {
	loc := time.UTC
	t0 := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
	rep := verify.Report{
		Entries: 184202, FirstSeq: 1, LastSeq: 184202, FirstTS: t0, LastTS: t0.Add(16 * 24 * time.Hour),
		LastAge: 12 * time.Second, ChainOK: true, MACChecked: true, MACOK: true,
		Gaps: []verify.Gap{
			{AfterSeq: 100, From: t0.Add(time.Hour), To: t0.Add(9 * time.Hour), Clean: true},
			{AfterSeq: 200, From: t0.Add(10 * time.Hour), To: t0.Add(11 * time.Hour), Clean: true},
		},
	}
	var buf bytes.Buffer
	suspended := map[uint64]entry.Kind{100: entry.KindSuspend, 200: entry.KindSuspend}
	if code := writeVerify(&buf, rep, "key from prompt", loc, suspended); code != 0 {
		t.Fatalf("exit %d", code)
	}
	want := "Hash chain:  OK (184,202 entries, 2026-12-19 to 2027-01-04)\n" +
		"History:     starts at seq 1\n" +
		"Signatures:  OK (184,202 entries) using key from prompt\n" +
		"Gaps:        2 clean (suspend), 0 unclean\n" +
		"             suspend after seq 100: 2026-12-19 09:00:00 to 2026-12-19 17:00:00 (8h0m0s)\n" +
		"             suspend after seq 200: 2026-12-19 18:00:00 to 2026-12-19 19:00:00 (1h0m0s)\n" +
		"Last entry:  12 seconds ago\n"
	if buf.String() != want {
		t.Fatalf("report:\n%s\nwant:\n%s", buf.String(), want)
	}

	bad := verify.Report{
		Entries: 50, FirstSeq: 1, ChainOK: false, BreakCount: 25, SeqZeroEntries: 1,
		MACChecked: true, MACOK: false, BadMACCount: 30, MACBadSeq: 4,
		LastTS: t0, LastAge: -5 * time.Minute,
		Gaps:           []verify.Gap{{AfterSeq: 7, From: t0, To: t0.Add(time.Hour)}},
		ClockStepCount: 3, ClockSteps: []verify.ClockStep{{AfterSeq: 9, From: t0.Add(time.Hour), To: t0}},
	}
	bad.Breaks = append(bad.Breaks, verify.Break{Seq: 0, Reason: "an entry in seg has seq 0"})
	for i := range 21 {
		bad.Breaks = append(bad.Breaks, verify.Break{Seq: uint64(10 + i), Reason: "entry " + strconv.Itoa(10+i) + " in seg does not match its hash"})
		bad.BadMACs = append(bad.BadMACs, uint64(4+i))
	}
	buf.Reset()
	if code := writeVerify(&buf, bad, "key from k", loc, nil); code != 1 {
		t.Fatalf("a failed report exits %d", code)
	}
	out := buf.String()
	for _, want := range []string{
		"Hash chain:  FAILED (25 breaks in 50 entries)\n             an entry in seg has seq 0\n",
		"             and 5 more\n",
		"Signatures:  FAILED using key from k\n             30 entries do not verify, the first at seq 4\n",
		"             bad: seq 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23 and 10 more\n",
		"Gaps:        0 clean, 1 unclean\n             unclean after seq 7: ",
		"Clock:       stepped back 3 times; informational, but a gap after a step can stay hidden\n             first after seq 9: ",
		"Last entry:  5 minutes in the future, ahead of this machine's clock\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "seq 0 ") || strings.Contains(out, "at seq 0") {
		t.Errorf("report names seq 0:\n%s", out)
	}

	gapOnly := verify.Report{Entries: 3, FirstSeq: 1, ChainOK: true, LastTS: t0, LastAge: 3 * time.Hour,
		Gaps: []verify.Gap{{AfterSeq: 2, From: t0, To: t0.Add(time.Hour)}}}
	buf.Reset()
	if code := writeVerify(&buf, gapOnly, "no key", loc, nil); code != 2 || !strings.Contains(buf.String(), "Signatures:  not checked (no key supplied)\n") ||
		!strings.Contains(buf.String(), "Last entry:  3 hours ago\n") {
		t.Fatalf("unclean gap: %d\n%s", code, buf.String())
	}

	buf.Reset()
	if code := writeVerify(&buf, verify.Report{ChainOK: true}, "no key", loc, nil); code != 0 ||
		buf.String() != "Hash chain:  OK (no entries)\nSignatures:  not checked (no key supplied)\nGaps:        none\nLast entry:  none\n" {
		t.Fatalf("empty log: %d\n%s", code, buf.String())
	}
}

func TestGapSummary(t *testing.T) {
	for _, tc := range []struct {
		by   map[string]int
		want string
	}{
		{map[string]int{}, "0 clean"},
		{map[string]int{"suspend": 2}, "2 clean (suspend)"},
		{map[string]int{"stop": 1}, "1 clean (stop)"},
		{map[string]int{"suspend": 2, "stop": 1}, "3 clean (2 suspend, 1 stop)"},
		{map[string]int{"clean": 2}, "2 clean"},
		{map[string]int{"stop": 1, "clean": 1}, "2 clean (1 stop, 1 other)"},
	} {
		if got := cleanSummary(tc.by); got != tc.want {
			t.Errorf("cleanSummary(%v) = %q, want %q", tc.by, got, tc.want)
		}
	}
}

func TestAgo(t *testing.T) {
	for d, want := range map[time.Duration]string{
		0:                           "just now",
		time.Second:                 "1 second ago",
		59 * time.Second:            "59 seconds ago",
		time.Minute:                 "1 minute ago",
		47 * time.Hour:              "47 hours ago",
		72 * time.Hour:              "3 days ago",
		-90 * time.Second:           "1 minute in the future, ahead of this machine's clock",
		-(24*time.Hour + time.Hour): "25 hours in the future, ahead of this machine's clock",
	} {
		if got := ago(d); got != want {
			t.Errorf("ago(%v) = %q, want %q", d, got, want)
		}
	}
}
