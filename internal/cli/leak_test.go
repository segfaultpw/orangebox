package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/segfaultpw/orangebox/internal/daemon"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/event"
	"github.com/segfaultpw/orangebox/internal/leaktest"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
	"github.com/segfaultpw/orangebox/internal/verify"
)

// assertNoLeak fails when a root key or its tag key is in a file of dir or
// in one of the texts, in any way of writing it down.
func assertNoLeak(t *testing.T, when, dir string, secrets []leaktest.Secret, texts map[string]string) {
	t.Helper()
	found, err := leaktest.InDir(dir, secrets...)
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range texts {
		found = append(found, leaktest.In(name, []byte(text), secrets...)...)
	}
	if len(found) > 0 {
		t.Fatalf("%s:\n%s", when, strings.Join(found, "\n"))
	}
}

func fileHolds(t *testing.T, path string, key seal.Key) bool {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Contains(data, key[:])
}

// TestRootKeysNeverReachTheDisk: orangebox init and orangebox rekey show
// the owner a root key and write none. What they leave for the daemon is
// the seal start state of the chain and its public tags; the root and the
// tag key derived from it are in no file and in no message, at any moment
// a file exists: after init, while a rekey's key waits for the daemon,
// and after the daemon took it.
func TestRootKeysNeverReachTheDisk(t *testing.T) {
	needsLockHolder(t)
	t.Setenv("SUDO_USER", "alice")
	dir, cfg := initDir(t)
	sys := newFakeSystem()
	code, out, errs := runAdmin(sys, initArgs(dir, cfg, "--no-systemd")...)
	if code != 0 {
		t.Fatalf("init: %d %q %q", code, out, errs)
	}
	root := printedKey(t, dir, out)
	secrets := leaktest.Of("first", root)
	assertNoLeak(t, "after init", dir, secrets, map[string]string{"init's stderr": errs})
	// What the key file does hold is the seal start state, which is how
	// the search is known to look in the right place.
	if !fileHolds(t, filepath.Join(dir, store.KeyFileName), seal.Start(root)) {
		t.Fatal("the key file does not hold the seal start state of the printed key")
	}

	// The daemon's part is played by a store on the same directory.
	l := &testLog{t: t, dir: dir, root: root, now: logStart}
	l.open()
	t.Cleanup(l.close)
	l.event(event.Event{SessionID: "s", Event: event.Prompt}, "")
	// With the first entry written the start state is consumed.
	if fileHolds(t, filepath.Join(dir, store.KeyFileName), seal.Start(root)) {
		t.Fatal("the key file still holds the seal start state after the first entry")
	}
	holdLock(t, dir)
	r := &rekeyLog{testLog: l, pending: filepath.Join(dir, daemon.RekeyPendingName)}

	var (
		offered         store.ChainOffer
		pendingAtReload []byte
	)
	onReload(sys, func() {
		// The pending key is on disk now. Its root is not known yet, so
		// the file is kept for the check below.
		offer, ok := r.readPending()
		if !ok {
			return
		}
		offered = offer
		pendingCopy, err := os.ReadFile(r.pending)
		if err != nil {
			t.Error(err)
			return
		}
		pendingAtReload = pendingCopy
		r.take()
	})
	code, out, errs = runAdmin(sys, "rekey", "--state-dir", dir, "--config", cfg, "--no-systemd")
	if code != 0 || errs != "" {
		t.Fatalf("rekey: %d %q %q", code, out, errs)
	}
	codes := recoveryCode.FindAllString(out, -1)
	if len(codes) != 1 {
		t.Fatalf("rekey printed %d keys", len(codes))
	}
	held, err := seal.DecodeRoot(codes[0])
	if err != nil || held.Chain != 1 {
		t.Fatalf("the printed key is of chain %d: %v", held.Chain, err)
	}
	next := held.Key
	secrets = append(secrets, leaktest.Of("second", next)...)
	if found := leaktest.In("the pending key file", pendingAtReload, secrets...); len(found) > 0 {
		t.Fatalf("while the key waited for the daemon:\n%s", strings.Join(found, "\n"))
	}
	// The pending file held the start state and the tag, nothing else of
	// the key.
	if offered.Start != seal.Start(next) || !bytes.Contains(pendingAtReload, offered.Start[:]) || offered.Ordinal != 1 || offered.Tag != store.ChainTag(next, 1) || len(pendingAtReload) != store.OfferSize {
		t.Fatalf("the offer the daemon read: ordinal %d, tag %s, %d bytes", offered.Ordinal, offered.Tag, len(pendingAtReload))
	}
	assertNoLeak(t, "after the rekey", dir, secrets, map[string]string{"rekey's stderr": errs})
	// The new chain's start state was consumed by the header of its
	// segment: no file holds it any more.
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, ent := range ents {
		if ent.Type().IsRegular() && fileHolds(t, filepath.Join(dir, ent.Name()), seal.Start(next)) {
			t.Fatalf("%s holds the seal start state of the new chain after the rekey", ent.Name())
		}
	}
	l.kind(entry.KindHeartbeat, "")
	l.close()
	assertNoLeak(t, "after the daemon stopped", dir, secrets, nil)
	rep, err := verify.Run(verify.Options{Dir: dir, Roots: seal.Roots(root, next)})
	if err != nil || !rep.OK() || len(rep.UnusedRoots) != 0 {
		t.Fatalf("verify with the two printed keys: %+v %v", rep, err)
	}
}
