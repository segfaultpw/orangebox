package cli

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/event"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
	"github.com/segfaultpw/orangebox/internal/verify"
)

func TestVerifyTakesKeysInAnyOrder(t *testing.T) {
	l, next, _ := rekeyedLog(t)
	unrelated, err := seal.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	for _, keys := range [][]string{
		{seal.EncodeRoot(next), seal.EncodeRoot(l.root)},
		{seal.EncodeRoot(unrelated), seal.EncodeRoot(next), seal.EncodeRoot(l.root)},
	} {
		code, out, errs := runMain([]string{"verify", "--dir", l.dir, "--key-file", keyFile(t, keys...)}, nil)
		want := "Key chains:  seq 1 to 2: verified\n             seq 3 to 3: verified\n"
		if code != 0 || errs != "" || !strings.Contains(out, "Signatures:  OK (3 entries) using ") || !strings.Contains(out, want) {
			t.Fatalf("%d keys, newest first: %d %q\n%s", len(keys), code, errs, out)
		}
	}
}

// TestVerifyMissingKeyCostsOnlyItsChain: with the new key alone the chain
// before the rekey is unchecked, not bad, and the chain after it verifies.
func TestVerifyMissingKeyCostsOnlyItsChain(t *testing.T) {
	l, next, _ := rekeyedLog(t)
	code, out, errs := runMain([]string{"verify", "--dir", l.dir, "--key-file", keyFile(t, seal.EncodeRoot(next))}, nil)
	if code != 1 || errs != "" {
		t.Fatalf("only the new key: %d %q\n%s", code, errs, out)
	}
	for _, want := range []string{
		"Signatures:  FAILED using key from ",
		"             signatures from seq 1 to 2 could not be checked: no key given matches them\n",
		"Key chains:  seq 1 to 2: not checked, no key given matches\n             seq 3 to 3: verified\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "not verify") || strings.Contains(out, "bad: seq") {
		t.Fatalf("entries are reported bad for a key that was not given:\n%s", out)
	}

	// One chain and a key that is not its key.
	single := newTestLog(t)
	single.event(event.Event{SessionID: "s1", Event: event.Prompt}, "")
	single.event(event.Event{SessionID: "s1", Event: event.Stop}, "")
	single.close()
	code, out, _ = runMain([]string{"verify", "--dir", single.dir, "--key-file", keyFile(t, seal.EncodeRoot(next))}, nil)
	if code != 1 || !strings.Contains(out, "             signatures from seq 1 to 2 could not be checked: no key given matches them\n") ||
		strings.Contains(out, "Key chains:") || strings.Contains(out, "rekeyed") {
		t.Fatalf("a wrong key for a log with one chain: %d\n%s", code, out)
	}
}

// lostKeyLog is a log whose rekey at seq 2 did not take effect: the store
// started again with the rekey entry on record and its key gone, and went
// on with the old key. noted is the finding the daemon records for it.
func lostKeyLog(t *testing.T, noted bool) *testLog {
	t.Helper()
	l := newTestLog(t)
	l.event(event.Event{SessionID: "s1", Event: event.Prompt}, "")
	lost, err := seal.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	if err := l.st.Rekey(lost); err != nil {
		t.Fatal(err)
	}
	l.close()
	if err := seal.SaveState(filepath.Join(l.dir, store.KeyFileName), seal.State{Seq: 3, Key: seal.At(l.root, 3)}); err != nil {
		t.Fatal(err)
	}
	l.open()
	l.kind("daemon_start", `{"version":"test"}`)
	if noted {
		l.finding(detect.Finding{Rule: store.RuleRekeyIncomplete, Severity: detect.Critical, Message: "a rekey entry is on record at seq 2 but its key file is missing", Ref: 2})
	}
	l.event(event.Event{SessionID: "s1", Event: event.Stop}, "")
	l.close()
	return l
}

func TestVerifyRekeyThatDidNotTakeEffect(t *testing.T) {
	l := lostKeyLog(t, true)
	code, out, errs := runMain([]string{"verify", "--dir", l.dir, "--key-file", keyFile(t, seal.EncodeRoot(l.root))}, nil)
	want := "Signatures:  OK (5 entries) using key from "
	chains := "Key chains:  seq 1 to 2: verified\n" +
		"             seq 3 to 5: verified with the previous key: the rekey at seq 2 did not take effect, which orangeboxd recorded at seq 4\n"
	if code != 0 || errs != "" || !strings.Contains(out, want) || !strings.Contains(out, chains) {
		t.Fatalf("a rekey the daemon recorded as not in effect: %d %q\n%s", code, errs, out)
	}

	l = lostKeyLog(t, false)
	code, out, errs = runMain([]string{"verify", "--dir", l.dir, "--key-file", keyFile(t, seal.EncodeRoot(l.root))}, nil)
	if code != 1 || errs != "" {
		t.Fatalf("a rekey that did not take effect with no finding about it: %d %q\n%s", code, errs, out)
	}
	for _, want := range []string{
		"Signatures:  FAILED using key from ",
		"             the rekey at seq 2 did not take effect: the entries after it are sealed with the previous key, and orangeboxd recorded no finding about it in the 16 entries that follow\n",
		"Key chains:  seq 1 to 2: verified\n" +
			"             seq 3 to 4: verified with the previous key: the rekey at seq 2 did not take effect, and orangeboxd recorded no finding about it\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestVerifyPromptsAgainWhenNoChainMatches(t *testing.T) {
	l := newTestLog(t)
	l.event(event.Event{SessionID: "s1", Event: event.Prompt}, "")
	l.close()
	wrong, err := seal.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	asked := fakeTerminal(t, seal.EncodeRoot(wrong), seal.EncodeRoot(wrong), seal.EncodeRoot(l.root))
	code, out, errs := runMain([]string{"verify", "--dir", l.dir}, nil)
	if code != 0 || *asked != 3 || !strings.Contains(out, "Signatures:  OK (1 entry) using 3 keys from prompt\n") {
		t.Fatalf("right key on the third prompt: %d asked %d\n%s\n%s", code, *asked, out, errs)
	}
	want := "Recovery code: \n" +
		"No key given matches the entries from seq 1. Another recovery code (Enter to stop): \n" +
		"That key matches no entries either. No key given matches the entries from seq 1. Another recovery code (Enter to stop): \n"
	if errs != want {
		t.Fatalf("prompts %q, want %q", errs, want)
	}
}

func TestWriteVerifyKeyChains(t *testing.T) {
	t0 := time.Date(2026, 12, 19, 8, 0, 0, 0, time.UTC)
	rep := verify.Report{
		Entries: 40, FirstSeq: 1, LastSeq: 40, FirstTS: t0, LastTS: t0, ChainOK: true,
		MACChecked: true, MACOK: false, BadMACCount: 2, MACBadSeq: 12, BadMACs: []uint64{12, 13},
		MACUncheckedFrom: 21, KeyChainCount: 4,
		KeyChains: []verify.KeyChain{
			{Start: 1, End: 10, State: verify.ChainVerified},
			{Start: 11, End: 20, State: verify.ChainBad, BadSeq: 12},
			{Start: 21, End: 30, State: verify.ChainUnchecked},
			{Start: 31, End: 40, State: verify.ChainUnchecked},
		},
		Rekeys: []uint64{10, 20, 30},
	}
	var buf bytes.Buffer
	if code := writeVerify(&buf, rep, "2 keys from k", time.UTC, nil); code != 1 {
		t.Fatalf("exit %d", code)
	}
	want := "Hash chain:  OK (40 entries, 2026-12-19 to 2026-12-19)\n" +
		"History:     starts at seq 1\n" +
		"Signatures:  FAILED using 2 keys from k\n" +
		"             2 entries do not verify, the first at seq 12\n" +
		"             bad: seq 12, 13\n" +
		"             signatures from seq 21 to 30 could not be checked: no key given matches them\n" +
		"             signatures from seq 31 on could not be checked: the log was rekeyed and a key is missing (give every key; the order does not matter)\n" +
		"Key chains:  seq 1 to 10: verified\n" +
		"             seq 11 to 20: FAILED, the first bad entry is seq 12\n" +
		"             seq 21 to 30: not checked, no key given matches\n" +
		"             seq 31 to 40: not checked, no key given matches\n" +
		"Gaps:        none\n" +
		"Rekeys:      at seq 10, 20, 30\n" +
		"Last entry:  just now\n"
	if buf.String() != want {
		t.Fatalf("report:\n%s\nwant:\n%s", buf.String(), want)
	}

	many := verify.Report{Entries: 50, FirstSeq: 1, ChainOK: true, MACChecked: true, MACOK: true, KeyChainCount: 1003, MACUncheckedFrom: 9000, LastTS: t0}
	for i := range uint64(25) {
		many.KeyChains = append(many.KeyChains, verify.KeyChain{Start: 2*i + 1, End: 2*i + 2, State: verify.ChainVerified})
	}
	buf.Reset()
	if code := writeVerify(&buf, many, "k", time.UTC, nil); code != 1 {
		t.Fatalf("an unchecked chain past the listed ones exits %d", code)
	}
	for _, want := range []string{
		"             signatures from seq 9,000 could not be checked: no key given matches the chain that starts there\n",
		"             seq 39 to 40: verified\n             and 983 more\n",
	} {
		if !strings.Contains(buf.String(), want) {
			t.Fatalf("report lacks %q:\n%s", want, buf.String())
		}
	}
	if strings.Contains(buf.String(), "seq 41 to 42") {
		t.Fatalf("more than %d chains listed:\n%s", listLimit, buf.String())
	}

	// A rekey that did not take effect fails the report whatever the list
	// of chains holds.
	buf.Reset()
	unexplained := verify.Report{Entries: 5, FirstSeq: 1, ChainOK: true, MACChecked: true, MACOK: true, KeyChainCount: 1, RekeyUnexplained: 3, LastTS: t0}
	if code := writeVerify(&buf, unexplained, "k", time.UTC, nil); code != 1 || !strings.Contains(buf.String(), "Signatures:  FAILED using k\n             the rekey at seq 3 did not take effect") {
		t.Fatalf("unexplained rekey: %d\n%s", code, buf.String())
	}
}
