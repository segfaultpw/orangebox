package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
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
	if err := l.st.Rekey(store.OfferNext(l.st, next)); err != nil {
		t.Fatal(err)
	}
	from := l.event(event.Event{SessionID: "s1", Event: event.Stop}, "")
	l.close()
	return l, next, from
}

func TestVerifyRekeyedLogWithMissingKeyFails(t *testing.T) {
	l, next, from := rekeyedLog(t)
	code, out, errs := runMain([]string{"verify", "--dir", l.dir, "--key-file", keyFile(t, seal.EncodeRoot(l.root, 0))}, nil)
	if code != 1 || errs != "" {
		t.Fatalf("one key for a rekeyed log: %d %q %q", code, out, errs)
	}
	for _, want := range []string{
		"Signatures:  FAILED using key from ",
		"entries 4 to " + thousands(from) + " do not verify with any key given: either their key is missing, or they were altered.",
		"Rekeys:      at seq 3\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("output lacks %q:\n%s", want, out)
		}
	}

	code, out, _ = runMain([]string{"verify", "--dir", l.dir, "--key-file", keyFile(t, seal.EncodeRoot(l.root, 0), "", seal.EncodeRoot(next, 1), "")}, nil)
	if code != 0 || !strings.Contains(out, "Signatures:  OK (5 entries) using 2 keys from ") {
		t.Fatalf("both keys: %d\n%s", code, out)
	}
}

func TestVerifyPromptsForKeys(t *testing.T) {
	l, next, from := rekeyedLog(t)
	const intro = "Enter every key you hold for this log, one per line; press Enter on an empty line to finish.\n"
	// Every key is asked for before anything is verified, and the empty
	// line ends the list.
	asked := fakeTerminal(t, seal.EncodeRoot(l.root, 0), " "+strings.ToLower(seal.EncodeRoot(next, 1))+" ", "")
	code, out, errs := runMain([]string{"verify", "--dir", l.dir}, nil)
	if code != 0 || *asked != 3 || !strings.Contains(out, "Signatures:  OK (5 entries) using 2 keys from prompt\n") {
		t.Fatalf("two keys and an empty line: %d asked %d\n%s\n%s", code, *asked, out, errs)
	}
	if errs != intro+"Recovery code 1: \nRecovery code 2: \nRecovery code 3: \n" {
		t.Fatalf("prompts %q", errs)
	}

	asked = fakeTerminal(t, seal.EncodeRoot(l.root, 0), "")
	code, out, _ = runMain([]string{"verify", "--dir", l.dir}, nil)
	seq := strconv.FormatUint(from, 10)
	if code != 1 || *asked != 2 || !strings.Contains(out, "entries 4 to "+seq+" do not verify with any key given: either their key is missing, or they were altered.") {
		t.Fatalf("second key left out: %d asked %d\n%s", code, *asked, out)
	}

	// A code that cannot be read is said and asked for again, under the
	// same number.
	asked = fakeTerminal(t, "obx1-AAAA", seal.EncodeRoot(l.root, 0), "not a code", seal.EncodeRoot(next, 1), "")
	code, out, errs = runMain([]string{"verify", "--dir", l.dir}, nil)
	if code != 0 || *asked != 5 || !strings.Contains(out, "Signatures:  OK (5 entries) using 2 keys from prompt\n") {
		t.Fatalf("two malformed codes among two keys: %d asked %d\n%s\n%s", code, *asked, out, errs)
	}
	if !strings.HasPrefix(errs, intro+"Recovery code 1: \norangebox: recovery code has the wrong length; enter it again\nRecovery code 1: \nRecovery code 2: \norangebox: ") ||
		strings.Count(errs, "; enter it again\n") != 2 || !strings.HasSuffix(errs, "Recovery code 2: \nRecovery code 3: \n") {
		t.Fatalf("prompts %q", errs)
	}

	fakeTerminal(t, "")
	code, _, errs = runMain([]string{"verify", "--dir", l.dir}, nil)
	if code != 1 || !strings.Contains(errs, "no recovery code entered; use --no-key") {
		t.Fatalf("empty first answer: %d %q", code, errs)
	}

	// A terminal that ends while a key is asked for fails the run.
	fakeTerminal(t, "obx1-AAAA")
	code, out, errs = runMain([]string{"verify", "--dir", l.dir}, nil)
	if code != 1 || out != "" || !strings.Contains(errs, "orangebox: recovery code has the wrong length; enter it again\n") || !strings.Contains(errs, "orangebox: read recovery code: no more input\n") {
		t.Fatalf("bad code and then no input: %d %q %q", code, out, errs)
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
		{keyFile(t, seal.EncodeRoot(l.root, 0), "obx1-zzzz-zzzz"), " line 2: recovery code "},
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
	// A log that starts this late is one that was pruned, so its first
	// entry is a segment header that names the first chain. It is written
	// by hand: the store would need the ten million entries before it.
	const first = slowStartSeq + 1
	chain := store.ChainRef{Ordinal: 0, Start: 1, Tag: store.ChainTag(root, 0)}
	data, err := json.Marshal(store.SegmentHeader{PrevSegment: "20261218-000000000001.jsonl", Chain: &chain})
	if err != nil {
		t.Fatal(err)
	}
	header, err := entry.Seal(entry.Body{Seq: first, TS: "2026-12-19T14:02:11.000000000Z", Kind: entry.KindSegmentHeader, Data: data}, root)
	if err != nil {
		t.Fatal(err)
	}
	pruneData, err := json.Marshal(store.PruneData{
		Cutoff:   "2026-12-19T00:00:00.000000000Z",
		Segments: []store.PrunedSegment{{Name: "20261218-000000000001.jsonl", FirstSeq: 1, LastSeq: first - 1}},
	})
	if err != nil {
		t.Fatal(err)
	}
	beat, err := entry.Seal(entry.Body{Seq: first + 1, TS: "2026-12-19T14:02:12.000000000Z", Prev: header.Hash, Kind: entry.KindPrune, Data: pruneData}, root)
	if err != nil {
		t.Fatal(err)
	}
	lines := append(append(append(header.Encode(), '\n'), beat.Encode()...), '\n')
	if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("20261219-%012d.jsonl", first)), lines, 0o600); err != nil {
		t.Fatal(err)
	}
	keys := keyFile(t, seal.EncodeRoot(root, 0))
	code, out, errs := runMain([]string{"verify", "--dir", dir, "--key-file", keys, "--max-ratchet", "5"}, nil)
	if code != 1 || !strings.Contains(errs, "the log starts at seq 10,000,001") || strings.Count(errs, "\n") != 1 {
		t.Fatalf("notice: %d %q", code, errs)
	}
	if !strings.Contains(out, "Signatures:  FAILED using key from ") || !strings.Contains(out, "MaxRatchet budget of 5") ||
		!strings.Contains(out, "History:     starts at seq 10,000,001 (earlier entries were pruned)") {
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
		-time.Nanosecond:            "just now",
		-999 * time.Millisecond:     "just now",
		-time.Second:                "1 second in the future, ahead of this machine's clock",
		-90 * time.Second:           "1 minute in the future, ahead of this machine's clock",
		-(24*time.Hour + time.Hour): "25 hours in the future, ahead of this machine's clock",
	} {
		if got := ago(d); got != want {
			t.Errorf("ago(%v) = %q, want %q", d, got, want)
		}
	}
}

// cutBackLog is a log that was rekeyed on its second day and then cut back
// to before the rekey: the second day's segment, with the rekey entry and
// everything after it, is gone.
func cutBackLog(t *testing.T) (*testLog, seal.Key) {
	t.Helper()
	l := newTestLog(t)
	l.event(event.Event{SessionID: "s1", Event: event.Prompt}, "")
	l.at(24 * time.Hour)
	next, err := seal.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	if err := l.st.Rekey(store.OfferNext(l.st, next)); err != nil {
		t.Fatal(err)
	}
	l.event(event.Event{SessionID: "s1", Event: event.Stop}, "")
	l.close()
	// The second day has two segments: the rekey entry is in the first,
	// and the new chain has its own.
	segs, err := store.ListSegments(l.dir)
	if err != nil || len(segs) != 3 {
		t.Fatalf("segments %v %v", segs, err)
	}
	for _, sg := range segs[1:] {
		if err := os.Remove(filepath.Join(l.dir, sg.Name)); err != nil {
			t.Fatal(err)
		}
	}
	return l, next
}

// TestVerifyPromptTakesEveryKeyBeforeVerifying: a log cut back to before a
// rekey fails when both keys are typed, also oldest first, where the first
// key alone verifies everything that is left.
func TestVerifyPromptTakesEveryKeyBeforeVerifying(t *testing.T) {
	l, next := cutBackLog(t)
	for name, answers := range map[string][]string{
		"oldest first": {seal.EncodeRoot(l.root, 0), seal.EncodeRoot(next, 1), ""},
		"newest first": {seal.EncodeRoot(next, 1), seal.EncodeRoot(l.root, 0), ""},
	} {
		asked := fakeTerminal(t, answers...)
		code, out, errs := runMain([]string{"verify", "--dir", l.dir}, nil)
		if code != 1 || *asked != 3 {
			t.Fatalf("%s: exit %d after %d prompts, want 1 after 3\n%s\n%s", name, code, *asked, out, errs)
		}
		if !strings.Contains(out, "Signatures:  FAILED using 2 keys from prompt") || !strings.Contains(out, " matches nothing in this log: the log may have been cut back to before that key's rekey") {
			t.Fatalf("%s:\n%s", name, out)
		}
	}
	// The same from a key file.
	code, out, _ := runMain([]string{"verify", "--dir", l.dir, "--key-file", keyFile(t, seal.EncodeRoot(l.root, 0), seal.EncodeRoot(next, 1))}, nil)
	if code != 1 || !strings.Contains(out, "key number 2 matches nothing in this log") {
		t.Fatalf("key file: %d\n%s", code, out)
	}
}

// TestVerifyPrunedLog: a log pruned past a rekey passes with every key
// given, and says that one of them belongs to a chain that is gone; it
// passes with the key of what is left alone, and fails without it.
func TestVerifyPrunedLog(t *testing.T) {
	l := newTestLog(t)
	l.event(event.Event{SessionID: "s1", Event: event.Prompt}, "")
	l.at(24 * time.Hour)
	next, err := seal.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	if err := l.st.Rekey(store.OfferNext(l.st, next)); err != nil {
		t.Fatal(err)
	}
	l.event(event.Event{SessionID: "s1", Event: event.Stop}, "")
	l.at(48 * time.Hour)
	l.event(event.Event{SessionID: "s2", Event: event.Prompt}, "")
	// The daemon stops for the night, which makes the day without entries
	// a clean gap.
	l.kind(entry.KindDaemonStop, "")
	l.at(72 * time.Hour)
	l.kind(entry.KindHeartbeat, "")
	removed, err := l.st.Prune(logStart.Add(48 * time.Hour).Truncate(24 * time.Hour))
	// The first day's segment and the two of the second day: the one the
	// rekey entry is in, and the new chain's own.
	if err != nil || len(removed) != 3 {
		t.Fatalf("Prune removed %v: %v", removed, err)
	}
	l.close()
	old, cur := seal.EncodeRoot(l.root, 0), seal.EncodeRoot(next, 1)

	code, out, errs := runMain([]string{"verify", "--dir", l.dir, "--key-file", keyFile(t, old, cur)}, nil)
	if code != 0 || errs != "" {
		t.Fatalf("every key: %d %q\n%s", code, errs, out)
	}
	for _, want := range []string{
		"History:     starts at seq 7 (earlier entries were pruned)\n" +
			"             the newest prune entry, seq 12, removed entries 1 to 6, older than 2026-12-21T00:00:00.000000000Z\n",
		"Signatures:  OK (6 entries) using 2 keys from ",
		"\n             key number 1 is the key of chain 0, which was pruned\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("output lacks %q:\n%s", want, out)
		}
	}

	code, out, _ = runMain([]string{"verify", "--dir", l.dir, "--key-file", keyFile(t, cur)}, nil)
	if code != 0 || !strings.Contains(out, "Signatures:  OK (6 entries) using key from ") || strings.Contains(out, ", which was pruned") {
		t.Fatalf("the key of what is left: %d\n%s", code, out)
	}

	code, out, _ = runMain([]string{"verify", "--dir", l.dir, "--key-file", keyFile(t, old)}, nil)
	if code != 1 || !strings.Contains(out, "do not verify with any key given") || !strings.Contains(out, "key number 1 is the key of chain 0, which was pruned") {
		t.Fatalf("only the pruned chain's key: %d\n%s", code, out)
	}

	// A key of another log is not taken for a pruned chain's.
	other, err := seal.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	code, out, _ = runMain([]string{"verify", "--dir", l.dir, "--key-file", keyFile(t, old, cur, seal.EncodeRoot(other, 0))}, nil)
	if code != 1 || !strings.Contains(out, "key number 1 is the key of chain 0, which was pruned") || !strings.Contains(out, "key number 3 matches nothing in this log") || strings.Count(out, "matches nothing in this log") != 1 {
		t.Fatalf("a key of another log beside the pruned chain's: %d\n%s", code, out)
	}
}

// TestVerifyWithoutATerminalNeedsAKeyOrNoKey: a cron job or a pipe that
// gives no key must say that it wants the chain checked alone. It is a
// usage error otherwise, never a pass without signatures.
func TestVerifyWithoutATerminalNeedsAKeyOrNoKey(t *testing.T) {
	l := newTestLog(t)
	l.event(event.Event{Event: event.Stop}, "")
	l.close()
	code, out, errs := runMain([]string{"verify", "--dir", l.dir}, nil)
	if code != 1 || out != "" || errs != "orangebox verify: no key given and no terminal to ask on; pass --key-file <path>, or --no-key to check the hash chain only\n" {
		t.Fatalf("no key and no terminal: %d %q %q", code, out, errs)
	}
	if code, out, errs := runMain([]string{"verify", "--dir", l.dir, "--no-key"}, nil); code != 0 || errs != "" || !strings.Contains(out, "Signatures:  not checked (no key supplied)") {
		t.Fatalf("--no-key: %d %q %q", code, out, errs)
	}
}

// TestHookBudgetIsTheHooksLimit: the figure the documentation gives for
// how long a hook may take is this constant.
func TestHookBudgetIsTheHooksLimit(t *testing.T) {
	if HookBudget != 400*time.Millisecond {
		t.Fatalf("HookBudget = %v", HookBudget)
	}
}

// TestWriteVerifyReportSleptGaps: a gap the daemon reported as sleep when
// the machine woke is listed as slept and is no warning; an unclean gap
// beside it still is.
func TestWriteVerifyReportSleptGaps(t *testing.T) {
	t0 := time.Date(2026, 12, 21, 8, 0, 0, 0, time.UTC)
	rep := verify.Report{
		Entries: 40, FirstSeq: 1, LastSeq: 40, FirstTS: t0, LastTS: t0.Add(12 * time.Hour),
		LastAge: 12 * time.Second, ChainOK: true, MACChecked: true, MACOK: true,
		Gaps: []verify.Gap{
			{AfterSeq: 10, From: t0.Add(time.Hour), To: t0.Add(9 * time.Hour), Slept: true},
			{AfterSeq: 20, From: t0.Add(10 * time.Hour), To: t0.Add(11 * time.Hour), Clean: true},
		},
	}
	var buf bytes.Buffer
	if code := writeVerify(&buf, rep, "key from prompt", time.UTC, map[uint64]entry.Kind{20: entry.KindDaemonStop}); code != 0 {
		t.Fatalf("exit %d\n%s", code, buf.String())
	}
	want := "Gaps:        2 clean (1 stop, 1 slept), 0 unclean\n" +
		"             slept   after seq 10: 2026-12-21 09:00:00 to 2026-12-21 17:00:00 (8h0m0s), reported on wake\n" +
		"             stop    after seq 20: 2026-12-21 18:00:00 to 2026-12-21 19:00:00 (1h0m0s)\n"
	if !strings.Contains(buf.String(), want) {
		t.Fatalf("report:\n%s\nwant in it:\n%s", buf.String(), want)
	}

	rep.Gaps = []verify.Gap{rep.Gaps[0]}
	buf.Reset()
	if code := writeVerify(&buf, rep, "key from prompt", time.UTC, nil); code != 0 ||
		!strings.Contains(buf.String(), "Gaps:        1 clean (slept), 0 unclean\n") {
		t.Fatalf("only slept gaps: exit %d\n%s", code, buf.String())
	}

	rep.Gaps = append(rep.Gaps, verify.Gap{AfterSeq: 30, From: t0.Add(10 * time.Hour), To: t0.Add(11 * time.Hour)})
	buf.Reset()
	if code := writeVerify(&buf, rep, "key from prompt", time.UTC, nil); code != 2 ||
		!strings.Contains(buf.String(), "Gaps:        1 clean (slept), 1 unclean\n") {
		t.Fatalf("a slept and an unclean gap: exit %d\n%s", code, buf.String())
	}
}
