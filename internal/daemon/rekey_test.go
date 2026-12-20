package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/leaktest"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
	"github.com/segfaultpw/orangebox/internal/verify"
)

func (e *env) pendingPath() string { return filepath.Join(e.cfg.StateDir, RekeyPendingName) }

// writePending leaves a next key chain for the daemon, as orangebox rekey
// does, and returns its root key, which is in no file.
func (e *env) writePending() seal.Key {
	e.t.Helper()
	k, err := seal.NewRoot()
	if err != nil {
		e.t.Fatal(err)
	}
	if err := os.WriteFile(e.pendingPath(), e.offer(k).Encode(), 0o600); err != nil {
		e.t.Fatal(err)
	}
	return k
}

// offer is the offer orangebox rekey makes for the root key k, from the
// log as it is now.
func (e *env) offer(k seal.Key) store.ChainOffer {
	e.t.Helper()
	chains, _, err := store.Chains(e.cfg.StateDir)
	if err != nil || len(chains) == 0 {
		e.t.Fatalf("chains of the log: %v %v", chains, err)
	}
	return store.OfferChain(k, chains[len(chains)-1].Ordinal+1)
}

func (e *env) assertNoPending() {
	e.t.Helper()
	if _, err := os.Lstat(e.pendingPath()); !errors.Is(err, fs.ErrNotExist) {
		e.t.Fatalf("%s still there after SIGHUP: %v", RekeyPendingName, err)
	}
}

func rekeyRejections(t *testing.T, recs []store.Record) []detect.Finding {
	t.Helper()
	var out []detect.Finding
	for _, f := range findings(t, recs) {
		if f.Rule == RuleRekeyRejected {
			out = append(out, f)
		}
	}
	return out
}

func TestSIGHUPTakesPendingKeyBeforeReloading(t *testing.T) {
	e := newEnv(t)
	r := e.startDetecting()
	r.sendEvent(bashHook(t, "ls"))
	next := e.writePending()
	load := r.reload()
	e.assertNoPending()

	recs := r.records()
	rk := lastOfKind(t, recs, entry.KindRekey)
	var data struct {
		NextSeq uint64 `json:"next_seq"`
	}
	if err := json.Unmarshal(rk.Body.Data, &data); err != nil {
		t.Fatal(err)
	}
	if data.NextSeq != rk.Body.Seq+1 {
		t.Fatalf("rekey %d names next_seq %d", rk.Body.Seq, data.NextSeq)
	}
	// The new chain starts at once with the header of a segment of its
	// own, sealed with the chain's seal start state, and both config_load
	// entries of the reload follow it.
	first := recs[rk.Body.Seq]
	if first.Body.Seq != data.NextSeq || first.Body.Kind != entry.KindSegmentHeader || first.Segment == rk.Segment ||
		recs[rk.Body.Seq+1].Body.Kind != entry.KindConfigLoad || load.Body.Seq != data.NextSeq+2 {
		t.Fatalf("entries after the rekey at %d: %v", rk.Body.Seq, kinds(recs[rk.Body.Seq:]))
	}
	if !first.Line.MACOK(seal.Start(next)) || first.Line.MACOK(next) {
		t.Fatal("the first entry after the rekey is not sealed with the seal start state of the pending chain")
	}
	// With that entry written the key file is past the start state, and
	// the daemon never had the root.
	if st, err := seal.LoadState(filepath.Join(e.cfg.StateDir, store.KeyFileName)); err != nil || st.Key == seal.Start(next) || st.Key == next {
		t.Fatalf("key file after the rekey: seq %d, %v", st.Seq, err)
	}

	r.sendEvent(bashHook(t, "pwd"))
	rep, err := verify.Run(verify.Options{Dir: e.cfg.StateDir, Roots: []seal.Key{e.root, next}})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK() || rep.MACUncheckedFrom != 0 || !slices.Equal(rep.Rekeys, []uint64{rk.Body.Seq}) {
		t.Fatalf("verify with both keys: %+v", rep)
	}
	if rej := rekeyRejections(t, recs); len(rej) != 0 {
		t.Fatalf("rejections after a good rekey: %+v", rej)
	}
}

func TestSIGHUPWithoutPendingKeyDoesNotRekey(t *testing.T) {
	e := newEnv(t)
	r := e.startDetecting()
	r.reload()
	for _, rec := range r.records() {
		if rec.Body.Kind == entry.KindRekey {
			t.Fatalf("rekey entry %d without a pending key", rec.Body.Seq)
		}
	}
}

func TestSIGHUPRejectsBadPendingKey(t *testing.T) {
	// victim is a valid key file outside the state directory that a link
	// in place of the pending key points at.
	var victim string
	cases := map[string]struct {
		prepare func(e *env)
		message string
	}{
		"malformed": {
			prepare: func(e *env) {
				if err := os.WriteFile(e.pendingPath(), []byte("not a key"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			message: "it is not a key file of orangebox rekey",
		},
		"wrong size": {
			prepare: func(e *env) {
				e.writePending()
				f, err := os.OpenFile(e.pendingPath(), os.O_APPEND|os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := f.Write([]byte{0}); err != nil {
					t.Fatal(err)
				}
				if err := f.Close(); err != nil {
					t.Fatal(err)
				}
			},
			message: fmt.Sprintf("it is %d bytes, more than a key file of orangebox rekey has", store.OfferSize+1),
		},
		"bad magic": {
			prepare: func(e *env) {
				if err := os.WriteFile(e.pendingPath(), make([]byte, 44), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			message: "it is not a key file of orangebox rekey",
		},
		"wrong mode": {
			prepare: func(e *env) {
				e.writePending()
				if err := os.Chmod(e.pendingPath(), 0o644); err != nil {
					t.Fatal(err)
				}
			},
			message: "it has mode 0644, not 0600",
		},
		"wrong owner": {
			prepare: func(e *env) {
				e.writePending()
			},
			message: fmt.Sprintf("it is owned by uid %d, not the daemon's uid %d", os.Geteuid(), os.Geteuid()+1),
		},
		"a key state": {
			prepare: func(e *env) {
				k, err := seal.NewRoot()
				if err != nil {
					t.Fatal(err)
				}
				if err := seal.SaveState(e.pendingPath(), seal.State{Seq: 1, Key: k}); err != nil {
					t.Fatal(err)
				}
			},
			message: "it is not a key file of orangebox rekey",
		},
		"a tag cut short": {
			prepare: func(e *env) {
				enc := e.offer(testKey(t)).Encode()
				if err := os.WriteFile(e.pendingPath(), enc[:len(enc)-1], 0o600); err != nil {
					t.Fatal(err)
				}
			},
			message: fmt.Sprintf("it is %d bytes, and a key file of orangebox rekey is %d", store.OfferSize-1, store.OfferSize),
		},
		"for another chain": {
			prepare: func(e *env) {
				o := e.offer(testKey(t))
				o.Ordinal++
				if err := os.WriteFile(e.pendingPath(), o.Encode(), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			message: "the rekey was not started: the key was prepared for chain 2, and the next chain of this log is chain 1",
		},
		"left behind": {
			prepare: func(e *env) {
				e.writePending()
				old := time.Now().Add(-2 * RekeyPendingMaxAge)
				if err := os.Chtimes(e.pendingPath(), old, old); err != nil {
					t.Fatal(err)
				}
			},
			message: "it was written 1m0s ago, longer than orangebox rekey waits, so nobody was shown its key",
		},
		"directory": {
			prepare: func(e *env) {
				if err := os.Mkdir(e.pendingPath(), 0o700); err != nil {
					t.Fatal(err)
				}
			},
			message: "it is not a regular file",
		},
		"fifo": {
			prepare: func(e *env) {
				if err := syscall.Mkfifo(e.pendingPath(), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			message: "it is not a regular file",
		},
		"symlink": {
			prepare: func(e *env) {
				victim = filepath.Join(t.TempDir(), "victim.key")
				k, err := seal.NewRoot()
				if err != nil {
					t.Fatal(err)
				}
				if err := seal.SaveState(victim, seal.State{Seq: 1, Key: k}); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(victim, e.pendingPath()); err != nil {
					t.Fatal(err)
				}
			},
			message: "it is not a regular file",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if name == "wrong owner" {
				processUID = func() int { return os.Geteuid() + 1 }
				t.Cleanup(func() { processUID = os.Geteuid })
			}
			e := newEnv(t)
			r := e.startDetecting()
			c.prepare(e)
			var before []byte
			if victim != "" {
				var err error
				if before, err = os.ReadFile(victim); err != nil {
					t.Fatal(err)
				}
			}
			r.reload()
			e.assertNoPending()
			recs := r.records()
			rej := rekeyRejections(t, recs)
			want := RekeyPendingName + " was not used: " + c.message
			if len(rej) != 1 || rej[0].Severity != detect.Critical || !strings.Contains(rej[0].Message, want) ||
				!strings.HasSuffix(rej[0].Message, "; the current key stays in force") {
				t.Fatalf("rejections: %+v, want one containing %q", rej, want)
			}
			if !strings.Contains(r.logs.String(), want) {
				t.Fatalf("daemon log does not report the rejection: %q", r.logs.String())
			}
			for _, rec := range recs {
				if rec.Body.Kind == entry.KindRekey {
					t.Fatalf("rekey entry %d from a rejected key", rec.Body.Seq)
				}
			}
			if victim != "" {
				after, err := os.ReadFile(victim)
				if err != nil || !bytes.Equal(after, before) {
					t.Fatalf("the link's target changed: %v", err)
				}
				victim = ""
			}
			rep, err := verify.Run(verify.Options{Dir: e.cfg.StateDir, Roots: []seal.Key{e.root}})
			if err != nil {
				t.Fatal(err)
			}
			if !rep.OK() {
				t.Fatalf("the old key no longer verifies the log: %+v", rep)
			}
		})
	}
}

func TestWithdrawnPendingKeyIsNotUsed(t *testing.T) {
	e := newEnv(t)
	// orangebox rekey withdraws a key it gave up on by removing the file;
	// here it does so after the daemon has read the key.
	pendingHook = func() {
		if err := os.Remove(e.pendingPath()); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { pendingHook = nil })
	r := e.startDetecting()
	e.writePending()
	r.reload()
	for _, rec := range r.records() {
		if rec.Body.Kind == entry.KindRekey {
			t.Fatalf("rekey entry %d from a withdrawn key", rec.Body.Seq)
		}
	}
	if rej := rekeyRejections(t, r.records()); len(rej) != 0 {
		t.Fatalf("a withdrawal is not a rejection: %+v", rej)
	}
	if !strings.Contains(r.logs.String(), RekeyPendingName+" was withdrawn before it could be used") {
		t.Fatalf("daemon log: %q", r.logs.String())
	}
}

func TestPendingKeyThatCannotBeRemovedIsNotUsed(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: root removes files from a read-only directory")
	}
	e := newEnv(t)
	pendingHook = func() {
		if err := os.Chmod(e.cfg.StateDir, 0o500); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() {
		pendingHook = nil
		_ = os.Chmod(e.cfg.StateDir, 0o750)
	})
	r := e.startDetecting()
	e.writePending()
	r.reload()
	if err := os.Chmod(e.cfg.StateDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(e.pendingPath()); err != nil {
		t.Fatalf("the pending key should still be there for orangebox rekey to withdraw: %v", err)
	}
	rej := rekeyRejections(t, r.records())
	if len(rej) != 1 || !strings.Contains(rej[0].Message, RekeyPendingName+" could not be removed, so its key was not used") {
		t.Fatalf("rejections: %+v", rej)
	}
	for _, rec := range r.records() {
		if rec.Body.Kind == entry.KindRekey {
			t.Fatalf("rekey entry %d from a key left on disk", rec.Body.Seq)
		}
	}
}

func TestRekeyTheStoreDidNotStartIsRejected(t *testing.T) {
	e := newEnv(t)
	r := e.startDetecting()
	// A side file left from an earlier interrupted rekey keeps the store
	// from starting another.
	if err := os.WriteFile(filepath.Join(e.cfg.StateDir, store.NextKeyFileName), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.writePending()
	r.reload()
	e.assertNoPending()
	rej := rekeyRejections(t, r.records())
	want := RekeyPendingName + " was not used: the rekey was not started: " + store.NextKeyFileName + " is left from an interrupted rekey"
	if len(rej) != 1 || !strings.Contains(rej[0].Message, want) {
		t.Fatalf("rejections %+v, want one containing %q", rej, want)
	}
	for _, rec := range r.records() {
		if rec.Body.Kind == entry.KindRekey {
			t.Fatalf("rekey entry %d although the store did not start the rekey", rec.Body.Seq)
		}
	}
}

// Rekey fails without writing anything in the mode "refuse-rekey", as a
// store does that cannot append.
func (f *faultyStore) Rekey(k store.ChainOffer) error {
	f.mu.Lock()
	mode := f.mode
	f.mu.Unlock()
	switch mode {
	case "refuse-rekey":
		return errors.New("injected: disk full")
	case "unfinished-rekey":
		if err := f.Store.Rekey(k); err != nil {
			return err
		}
		return fmt.Errorf("%w: injected: remove %s: permission denied", store.ErrRekeyUnfinished, store.NextKeyFileName)
	case "unsynced-rekey":
		if err := f.Store.Rekey(k); err != nil {
			return err
		}
		return fmt.Errorf("%w: injected: input/output error", store.ErrRekeyEntryNotSynced)
	case "unswitched-rekey":
		if err := f.Store.Rekey(k); err != nil {
			return err
		}
		return fmt.Errorf("%w: injected: input/output error", store.ErrRekeyKeyFileNotSwitched)
	}
	return f.Store.Rekey(k)
}

func TestUnfinishedRekeyIsACriticalFinding(t *testing.T) {
	e := newEnv(t)
	f := withFaultyStore(e)
	r := e.startDetecting()
	next := e.writePending()
	f.set("unfinished-rekey")
	r.reload()
	f.set("")
	recs := r.records()
	if lastOfKind(t, recs, entry.KindRekey).Body.Seq == 0 {
		t.Fatal("no rekey entry")
	}
	var got []detect.Finding
	for _, fd := range findings(t, recs) {
		if fd.Rule == store.RuleRekeyIncomplete {
			got = append(got, fd)
		}
	}
	path := filepath.Join(e.cfg.StateDir, store.NextKeyFileName)
	if len(got) != 1 || got[0].Severity != detect.Critical || !strings.Contains(got[0].Message, "delete "+path+" by hand") ||
		!strings.Contains(got[0].Message, "could not be removed") {
		t.Fatalf("findings %+v", got)
	}
	// The rekey took effect: the entries after it are under the new key.
	rep, err := verify.Run(verify.Options{Dir: e.cfg.StateDir, Roots: []seal.Key{e.root, next}})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK() || rep.MACUncheckedFrom != 0 {
		t.Fatalf("verify with both keys: %+v", rep)
	}
}

func TestRekeyFailureLeavesOldKeyInForce(t *testing.T) {
	e := newEnv(t)
	f := withFaultyStore(e)
	r := e.startDetecting()
	e.writePending()
	f.set("refuse-rekey")
	r.reload()
	e.assertNoPending()
	for _, rec := range r.records() {
		if rec.Body.Kind == entry.KindRekey {
			t.Fatalf("rekey entry %d although the store refused it", rec.Body.Seq)
		}
	}
	if !strings.Contains(r.logs.String(), "rekey: injected: disk full") {
		t.Fatalf("daemon log does not report the failed rekey: %q", r.logs.String())
	}
	rep, err := verify.Run(verify.Options{Dir: e.cfg.StateDir, Roots: []seal.Key{e.root}})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK() {
		t.Fatalf("the old key no longer verifies the log: %+v", rep)
	}
}

// TestRekeyCrashOrders arranges on disk what a crash inside Store.Rekey can
// leave, after the daemon took the pending key, and starts the daemon on
// it. Rekey syncs each of its steps before the next, so these are the only
// orders: the side file with the new chain's first state is on disk, and
// the rekey entry either is or is not. Either way the log verifies with
// the keys rekey printed, and the finding says which key is in force.
func TestRekeyCrashOrders(t *testing.T) {
	cases := map[string]struct {
		keepEntry  bool
		rule       string
		tookEffect bool
	}{
		"side file and entry on disk, key file not switched": {keepEntry: true, rule: store.RuleRekeyCompleted, tookEffect: true},
		"side file on disk, entry not":                       {keepEntry: false, rule: store.RuleRekeyAbandoned},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			r := e.startDetecting()
			r.sendEvent(bashHook(t, "ls"))
			next := e.writePending()
			r.reload()
			s := lastOfKind(t, r.records(), entry.KindRekey).Body.Seq
			r.stop()
			// The daemon was handed the seal start state and the tag, and
			// neither its files nor its log hold a root key or a tag key,
			// now or at the later steps.
			secrets := append(leaktest.Of("first", e.root), leaktest.Of("new", next)...)
			noLeak := func(when string, r *running) {
				t.Helper()
				found, err := leaktest.InDir(e.cfg.StateDir, secrets...)
				if err != nil {
					t.Fatal(err)
				}
				if found = append(found, leaktest.In("the daemon's log", []byte(r.logs.String()), secrets...)...); len(found) > 0 {
					t.Fatalf("%s:\n%s", when, strings.Join(found, "\n"))
				}
			}
			noLeak("after the rekey", r)

			last := s
			if !c.keepEntry {
				last = s - 1
			}
			keepThrough(t, e, last)
			if err := seal.SaveState(filepath.Join(e.cfg.StateDir, store.KeyFileName), seal.State{Seq: s, Key: seal.At(e.root, s)}); err != nil {
				t.Fatal(err)
			}
			if err := seal.SaveState(filepath.Join(e.cfg.StateDir, store.NextKeyFileName), seal.State{Seq: s + 1, Key: seal.Start(next)}); err != nil {
				t.Fatal(err)
			}

			noLeak("in the state the crash left", r)
			r = e.startDetecting()
			r.sendEvent(bashHook(t, "pwd"))
			r.stop()
			noLeak("after the start that followed the crash", r)
			var notes []detect.Finding
			for _, f := range findings(t, r.records()) {
				switch f.Rule {
				case store.RuleKeyRecovered, store.RuleKeyLogMismatch, store.RuleRekeyCompleted, store.RuleRekeyAbandoned, store.RuleRekeyIncomplete:
					notes = append(notes, f)
				}
			}
			if len(notes) != 1 || notes[0].Rule != c.rule || notes[0].Severity != detect.Low {
				t.Fatalf("recovery findings %+v, want one %s/low", notes, c.rule)
			}
			if _, err := os.Lstat(filepath.Join(e.cfg.StateDir, store.NextKeyFileName)); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("side file left: %v", err)
			}

			both, err := verify.Run(verify.Options{Dir: e.cfg.StateDir, Roots: []seal.Key{e.root, next}})
			if err != nil {
				t.Fatal(err)
			}
			if !both.OK() || both.MACUncheckedFrom != 0 {
				t.Fatalf("verify with both keys: %+v", both)
			}
			old, err := verify.Run(verify.Options{Dir: e.cfg.StateDir, Roots: []seal.Key{e.root}})
			if err != nil {
				t.Fatal(err)
			}
			if c.tookEffect {
				if old.MACUncheckedFrom != s+1 || old.BadMACCount != 0 {
					t.Fatalf("verify with the old key: %+v", old)
				}
			} else if !old.OK() {
				t.Fatalf("verify with the old key after an abandoned rekey: %+v", old)
			}
		})
	}
}

// keepThrough cuts the log after the entry with seq last: the lines after
// it go, and a segment that held only such lines goes whole.
func keepThrough(t *testing.T, e *env, last uint64) {
	t.Helper()
	segs, err := store.ListSegments(e.cfg.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, sg := range segs {
		path := filepath.Join(e.cfg.StateDir, sg.Name)
		if sg.First > last {
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.SplitAfter(string(data), "\n")
		keep := min(uint64(len(lines)), last-sg.First+1)
		if err := os.WriteFile(path, []byte(strings.Join(lines[:keep], "")), 0o640); err != nil {
			t.Fatal(err)
		}
	}
}

func testKey(t *testing.T) seal.Key {
	t.Helper()
	k, err := seal.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// TestStalePendingKeyIsDiscardedAtStart: a rekey that was killed leaves its
// pending file, with the seal start state of a chain nobody was shown the
// key of. The daemon removes it when it starts, without waiting for a
// reload, and uses none of it. A file young enough to belong to a rekey
// that is still waiting is left alone.
func TestStalePendingKeyIsDiscardedAtStart(t *testing.T) {
	t.Run("older than a rekey waits", func(t *testing.T) {
		e := newEnv(t)
		r := e.start()
		r.send("claude-code", fixture(t, "stop"))
		r.stop()
		e.writePending()
		old := time.Now().Add(-RekeyPendingMaxAge - 15*time.Second)
		if err := os.Chtimes(e.pendingPath(), old, old); err != nil {
			t.Fatal(err)
		}
		r = e.start()
		e.assertNoPending()
		r.send("claude-code", fixture(t, "stop"))
		r.stop()
		const said = "rekey.pending, a key offer left 45s ago by an orangebox rekey that did not finish, was discarded at start; " +
			"its key was shown to nobody and no key changed"
		if !strings.Contains(r.logs.String(), "rekey: "+said) {
			t.Fatalf("log: %s", r.logs.String())
		}
		recs := r.records()
		if n := len(ofKind(recs, entry.KindRekey)); n != 0 {
			t.Fatalf("%d rekey entries: the stale key was used", n)
		}
		if got := findingsOf(t, recs, RuleRekeyRejected); len(got) != 0 {
			t.Fatalf("findings %+v", got)
		}
		// The finding is told with the start it was found at.
		var start uint64
		for _, rec := range ofKind(recs, entry.KindDaemonStart) {
			start = rec.Body.Seq
		}
		want := detect.Finding{Rule: RuleRekeyPendingDiscarded, Severity: detect.Low, Message: said, Evidence: RekeyPendingName, Ref: start}
		if got := findingsOf(t, recs, RuleRekeyPendingDiscarded); len(got) != 1 || !reflect.DeepEqual(got[0], want) {
			t.Fatalf("findings %+v, want %+v", got, want)
		}
		rep, err := verify.Run(verify.Options{Dir: e.cfg.StateDir, Roots: []seal.Key{e.root}})
		if err != nil || !rep.OK() {
			t.Fatalf("verify: %+v %v", rep, err)
		}
	})
	t.Run("of a rekey that may still wait", func(t *testing.T) {
		e := newEnv(t)
		r := e.start()
		r.stop()
		next := e.writePending()
		r = e.startDetecting()
		if _, err := os.Lstat(e.pendingPath()); err != nil {
			t.Fatalf("the young pending file: %v", err)
		}
		r.reload()
		r.stop()
		if n := len(ofKind(r.records(), entry.KindRekey)); n != 1 {
			t.Fatalf("%d rekey entries, want the one of the reload", n)
		}
		rep, err := verify.Run(verify.Options{Dir: e.cfg.StateDir, Roots: []seal.Key{e.root, next}})
		if err != nil || !rep.OK() || len(rep.UnusedRoots) != 0 {
			t.Fatalf("verify: %+v %v", rep, err)
		}
		if got := findingsOf(t, r.records(), RuleRekeyPendingDiscarded); len(got) != 0 {
			t.Fatalf("findings %+v", got)
		}
	})
	// A rekey that removes the stale file and writes its own offer between
	// the daemon's look at the file and its removal keeps its offer: the
	// daemon removes only the file it judged stale.
	t.Run("replaced while it is judged", func(t *testing.T) {
		e := newEnv(t)
		r := e.start()
		r.stop()
		e.writePending()
		old := time.Now().Add(-RekeyPendingMaxAge - 15*time.Second)
		if err := os.Chtimes(e.pendingPath(), old, old); err != nil {
			t.Fatal(err)
		}
		fresh := e.offer(testKey(t)).Encode()
		discardHook = func() {
			tmp := e.pendingPath() + ".new"
			if err := os.WriteFile(tmp, fresh, 0o600); err != nil {
				t.Error(err)
			}
			if err := os.Rename(tmp, e.pendingPath()); err != nil {
				t.Error(err)
			}
		}
		t.Cleanup(func() { discardHook = nil })
		r = e.start()
		r.stop()
		if data, err := os.ReadFile(e.pendingPath()); err != nil || !bytes.Equal(data, fresh) {
			t.Fatalf("the offer that replaced the stale one: %v", err)
		}
		if got := findingsOf(t, r.records(), RuleRekeyPendingDiscarded); len(got) != 0 {
			t.Fatalf("findings %+v", got)
		}
	})
}

func ofKind(recs []store.Record, k entry.Kind) []store.Record {
	var out []store.Record
	for _, r := range recs {
		if r.Body.Kind == k {
			out = append(out, r)
		}
	}
	return out
}
