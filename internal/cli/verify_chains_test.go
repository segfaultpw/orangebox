package cli

import (
	"bytes"
	"os"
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
		{seal.EncodeRoot(next, 1), seal.EncodeRoot(l.root, 0)},
		{seal.EncodeRoot(next, 1), seal.EncodeRoot(next, 1), seal.EncodeRoot(l.root, 0)},
	} {
		code, out, errs := runMain([]string{"verify", "--dir", l.dir, "--key-file", keyFile(t, keys...)}, nil)
		want := "Key chains:  seq 1 to 3: verified\n             seq 4 to 5: verified\n"
		if code != 0 || errs != "" || !strings.Contains(out, "Signatures:  OK (5 entries) using ") || !strings.Contains(out, want) {
			t.Fatalf("%d keys, newest first: %d %q\n%s", len(keys), code, errs, out)
		}
	}
}

// TestVerifyMissingKeyCostsOnlyItsChain: with the new key alone the chain
// before the rekey is not verified, which fails, and the chain after it
// verifies.
func TestVerifyMissingKeyCostsOnlyItsChain(t *testing.T) {
	l, next, _ := rekeyedLog(t)
	code, out, errs := runMain([]string{"verify", "--dir", l.dir, "--key-file", keyFile(t, seal.EncodeRoot(next, 1))}, nil)
	if code != 1 || errs != "" {
		t.Fatalf("only the new key: %d %q\n%s", code, errs, out)
	}
	for _, want := range []string{
		"Signatures:  FAILED using key from ",
		"             entries 1 to 3 do not verify with any key given: either their key is missing, or they were altered.\n",
		"Key chains:  seq 1 to 3: not verified by any key given\n             seq 4 to 5: verified\n",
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
	code, out, _ = runMain([]string{"verify", "--dir", single.dir, "--key-file", keyFile(t, seal.EncodeRoot(next, 1))}, nil)
	if code != 1 || !strings.Contains(out, "             entries 1 to 3 do not verify with any key given: either their key is missing, or they were altered.\n"+
		"             1 of the keys given matches nothing in this log.\n"+
		"             key number 1 matches nothing in this log: the log may have been cut back to before that key's rekey, or the key belongs to another log.\n") ||
		strings.Contains(out, "Key chains:") || strings.Contains(out, "rekeyed") {
		t.Fatalf("a wrong key for a log with one chain: %d\n%s", code, out)
	}
}

// lostKeyLog is a log whose rekey at seq 3 did not take effect: the store
// started again with the rekey entry on record and its key gone, wrote a
// segment header at seq 4 that still names the first chain, and went on
// with the old key. noted is the finding the daemon records for it.
func lostKeyLog(t *testing.T, noted bool) *testLog {
	t.Helper()
	l := newTestLog(t)
	l.event(event.Event{SessionID: "s1", Event: event.Prompt}, "")
	lost, err := seal.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	if err := l.st.Rekey(store.OfferNext(l.st, lost)); err != nil {
		t.Fatal(err)
	}
	l.close()
	// The new chain's segment is gone, the key file is back on the first
	// chain at the rekey entry, as a crash before the switch leaves it, and
	// the temporary key file is gone.
	segs, err := store.ListSegments(l.dir)
	if err != nil || len(segs) != 2 {
		t.Fatalf("segments %v %v", segs, err)
	}
	if err := os.Remove(filepath.Join(l.dir, segs[1].Name)); err != nil {
		t.Fatal(err)
	}
	if err := seal.SaveState(filepath.Join(l.dir, store.KeyFileName), seal.State{Seq: 3, Key: seal.At(l.root, 3)}); err != nil {
		t.Fatal(err)
	}
	l.open()
	l.kind("daemon_start", `{"version":"test"}`)
	if noted {
		l.finding(detect.Finding{Rule: store.RuleRekeyIncomplete, Severity: detect.Critical, Message: "a rekey entry is on record at seq 3 but its key file is missing", Ref: 3})
	}
	l.event(event.Event{SessionID: "s1", Event: event.Stop}, "")
	l.close()
	return l
}

// TestVerifyPromptCountsEveryKey: every key entered counts: one that
// matches nothing fails the run even when a later one is right.
func TestVerifyPromptCountsEveryKey(t *testing.T) {
	l := newTestLog(t)
	l.event(event.Event{SessionID: "s1", Event: event.Prompt}, "")
	l.close()
	wrong, err := seal.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	asked := fakeTerminal(t, seal.EncodeRoot(wrong, 0), seal.EncodeRoot(wrong, 0), seal.EncodeRoot(l.root, 0), "")
	code, out, errs := runMain([]string{"verify", "--dir", l.dir}, nil)
	if code != 1 || *asked != 4 || !strings.Contains(out, "Signatures:  FAILED using 3 keys from prompt\n             key number 1 matches nothing in this log: ") ||
		strings.Contains(out, "do not verify") {
		t.Fatalf("right key on the third prompt: %d asked %d\n%s\n%s", code, *asked, out, errs)
	}
	// Nothing is said about a key before all of them are in.
	want := "Enter every key you hold for this log, one per line; press Enter on an empty line to finish.\n" +
		"Recovery code 1: \nRecovery code 2: \nRecovery code 3: \nRecovery code 4: \n"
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
	// A key that matches nothing may then be the one printed for that
	// rekey, and the message says so first.
	continued.UnusedRoots = []int{4}
	buf.Reset()
	if code := writeVerify(&buf, continued, "k", time.UTC, nil); code != 1 || !strings.Contains(buf.String(),
		"             key number 5 matches nothing in this log: it may be the key printed for the rekey at seq 3, which did not take effect and so seals nothing; "+
			"or the log may have been cut back to before that key's rekey, or the key belongs to another log.\n") {
		t.Fatalf("an unmatched key with a rekey that did not take effect: %d\n%s", code, buf.String())
	}

	// When the ratchet budget ran out, the keys that matched nothing were
	// not tried on all of the log, and are not called cut back or foreign.
	buf.Reset()
	short := verify.Report{
		Entries: 9, FirstSeq: 1, ChainOK: true, MACChecked: true, MACOK: true, KeyChainCount: 1, LastTS: t0,
		MACBudgetExhaustedAt: 7, MACBudgetReason: "the log claims an implausible sequence jump to seq 7", UnusedRoots: []int{1, 2},
	}
	if code := writeVerify(&buf, short, "3 keys from k", time.UTC, nil); code != 1 || strings.Contains(buf.String(), "cut back") || strings.Contains(buf.String(), "key number") ||
		!strings.Contains(buf.String(), "             2 of the keys given verified nothing up to seq 7, where checking stopped; they were not tried on the entries from there on.\n"+
			"             the log claims an implausible sequence jump to seq 7\n") {
		t.Fatalf("unmatched keys with the budget exhausted: %d\n%s", code, buf.String())
	}

	// Keys of chains that were pruned are named, and fail nothing.
	buf.Reset()
	pruned := verify.Report{
		Entries: 9, FirstSeq: 40, StartPruned: true, ChainOK: true, MACChecked: true, MACOK: true, KeyChainCount: 1, LastTS: t0,
		PrunedRoots: []verify.PrunedRoot{{Root: 0, Chain: 0}, {Root: 2, Chain: 1}},
		LastPrune:   &verify.Prune{Seq: 44, FirstSeq: 1, LastSeq: 39, Cutoff: "2026-12-12T08:00:00.000000000Z"},
	}
	if code := writeVerify(&buf, pruned, "3 keys from k", time.UTC, nil); code != 0 ||
		!strings.Contains(buf.String(), "History:     starts at seq 40 (earlier entries were pruned)\n"+
			"             the newest prune entry, seq 44, removed entries 1 to 39, older than 2026-12-12T08:00:00.000000000Z\n"+
			"Signatures:  OK (9 entries) using 3 keys from k\n"+
			"             key number 1 is the key of chain 0, which was pruned\n"+
			"             key number 3 is the key of chain 1, which was pruned\n") {
		t.Fatalf("keys of pruned chains: %d\n%s", code, buf.String())
	}
	// They are named beside a failure as well.
	pruned.UnusedRoots = []int{1}
	buf.Reset()
	if code := writeVerify(&buf, pruned, "3 keys from k", time.UTC, nil); code != 1 ||
		!strings.Contains(buf.String(), "             key number 1 is the key of chain 0, which was pruned\n") || !strings.Contains(buf.String(), "key number 2 matches nothing in this log") {
		t.Fatalf("a pruned chain's key beside a key that matches nothing: %d\n%s", code, buf.String())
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
