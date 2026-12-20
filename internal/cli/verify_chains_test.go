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
	for _, keys := range [][]string{
		{seal.EncodeRoot(next), seal.EncodeRoot(l.root)},
		{seal.EncodeRoot(next), seal.EncodeRoot(next), seal.EncodeRoot(l.root)},
	} {
		code, out, errs := runMain([]string{"verify", "--dir", l.dir, "--key-file", keyFile(t, keys...)}, nil)
		want := "Key chains:  seq 1 to 2: verified\n             seq 3 to 3: verified\n"
		if code != 0 || errs != "" || !strings.Contains(out, "Signatures:  OK (3 entries) using ") || !strings.Contains(out, want) {
			t.Fatalf("%d keys, newest first: %d %q\n%s", len(keys), code, errs, out)
		}
	}
}

// TestVerifyMissingKeyCostsOnlyItsChain: with the new key alone the chain
// before the rekey is not verified, which fails, and the chain after it
// verifies.
func TestVerifyMissingKeyCostsOnlyItsChain(t *testing.T) {
	l, next, _ := rekeyedLog(t)
	code, out, errs := runMain([]string{"verify", "--dir", l.dir, "--key-file", keyFile(t, seal.EncodeRoot(next))}, nil)
	if code != 1 || errs != "" {
		t.Fatalf("only the new key: %d %q\n%s", code, errs, out)
	}
	for _, want := range []string{
		"Signatures:  FAILED using key from ",
		"             entries 1 to 2 do not verify with any key given: either their key is missing, or they were altered.\n",
		"Key chains:  seq 1 to 2: not verified by any key given\n             seq 3 to 3: verified\n",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "entries do not verify, the first") || strings.Contains(out, "bad: seq") || strings.Contains(out, "matches nothing") {
		t.Fatalf("entries are reported bad, or a key unmatched, for a key that was not given:\n%s", out)
	}

	// One chain and a key that is not its key.
	single := newTestLog(t)
	single.event(event.Event{SessionID: "s1", Event: event.Prompt}, "")
	single.event(event.Event{SessionID: "s1", Event: event.Stop}, "")
	single.close()
	code, out, _ = runMain([]string{"verify", "--dir", single.dir, "--key-file", keyFile(t, seal.EncodeRoot(next))}, nil)
	if code != 1 || !strings.Contains(out, "             entries 1 to 2 do not verify with any key given: either their key is missing, or they were altered.\n"+
		"             1 of the keys given matches nothing in this log.\n"+
		"             key number 1 matches nothing in this log: the log may have been cut back to before that key's rekey, or the key belongs to another log.\n") ||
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

// TestVerifyPromptsAgainWhenNoChainMatches: the prompt says what does not
// verify without calling a key missing. Every key entered counts: one that
// matches nothing fails the run even when a later one is right.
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
	if code != 1 || *asked != 3 || !strings.Contains(out, "Signatures:  FAILED using 3 keys from prompt\n             key number 1 matches nothing in this log: ") ||
		strings.Contains(out, "do not verify") {
		t.Fatalf("right key on the third prompt: %d asked %d\n%s\n%s", code, *asked, out, errs)
	}
	const ask = "Entries 1 to 1 do not verify with any key given: either their key is missing, or they were altered.\nAnother recovery code (Enter to stop): \n"
	want := "Recovery code: \n" +
		"That key matches nothing in this log. " + ask +
		"That key matches nothing in this log. " + ask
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
		"             entries 21 to 30 do not verify with any key given: either their key is missing, or they were altered.\n" +
		"             entries 31 to 40 do not verify with any key given: either their key is missing, or they were altered.\n" +
		"Key chains:  seq 1 to 10: verified\n" +
		"             seq 11 to 20: FAILED, the first bad entry is seq 12\n" +
		"             seq 21 to 30: not verified by any key given\n" +
		"             seq 31 to 40: not verified by any key given\n" +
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
		"             entries from seq 9,000 on do not verify with any key given: either their key is missing, or they were altered.\n",
		"             seq 39 to 40: verified\n             and 983 more\n",
	} {
		if !strings.Contains(buf.String(), want) {
			t.Fatalf("report lacks %q:\n%s", want, buf.String())
		}
	}
	if strings.Contains(buf.String(), "seq 41 to 42") {
		t.Fatalf("more than %d chains listed:\n%s", listLimit, buf.String())
	}

	// A rekey that did not take effect is a warning whatever the list of
	// chains holds, and a failure wins over it.
	buf.Reset()
	continued := verify.Report{Entries: 5, FirstSeq: 1, ChainOK: true, MACChecked: true, MACOK: true, KeyChainCount: 1, RekeyNotInEffect: 3, LastTS: t0}
	if code := writeVerify(&buf, continued, "k", time.UTC, nil); code != 2 ||
		!strings.Contains(buf.String(), "Signatures:  OK (5 entries) using k\n             the rekey at seq 3 did not take effect; the previous key continued\n") {
		t.Fatalf("a rekey that did not take effect: %d\n%s", code, buf.String())
	}
	continued.UnusedRoots = []int{4}
	buf.Reset()
	if code := writeVerify(&buf, continued, "k", time.UTC, nil); code != 1 || !strings.Contains(buf.String(), "             key number 5 matches nothing in this log: ") {
		t.Fatalf("an unmatched key with a rekey that did not take effect: %d\n%s", code, buf.String())
	}

	// Unmatched keys are listed up to a limit.
	buf.Reset()
	junk := verify.Report{Entries: 5, FirstSeq: 1, ChainOK: true, MACChecked: true, MACOK: true, KeyChainCount: 1, LastTS: t0}
	for i := range 23 {
		junk.UnusedRoots = append(junk.UnusedRoots, i+1)
	}
	if code := writeVerify(&buf, junk, "k", time.UTC, nil); code != 1 || strings.Count(buf.String(), "key number ") != listLimit ||
		!strings.Contains(buf.String(), "             and 3 more keys match nothing in this log\n") {
		t.Fatalf("23 unmatched keys: %d\n%s", code, buf.String())
	}
}
