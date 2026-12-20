package daemon

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
	"github.com/segfaultpw/orangebox/internal/verify"
)

func (e *env) pendingPath() string { return filepath.Join(e.cfg.StateDir, RekeyPendingName) }

// writePending leaves a next root key for the daemon, as orangebox rekey
// does, and returns it.
func (e *env) writePending() seal.Key {
	e.t.Helper()
	k, err := seal.NewRoot()
	if err != nil {
		e.t.Fatal(err)
	}
	if err := seal.SaveState(e.pendingPath(), seal.State{Seq: 1, Key: k}); err != nil {
		e.t.Fatal(err)
	}
	return k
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
	// Both config_load entries of the reload follow the rekey, so the first
	// of them is the first entry under the new key.
	first := recs[rk.Body.Seq]
	if first.Body.Seq != data.NextSeq || first.Body.Kind != entry.KindConfigLoad || load.Body.Seq != data.NextSeq+1 {
		t.Fatalf("entries after the rekey at %d: %v", rk.Body.Seq, kinds(recs[rk.Body.Seq:]))
	}
	if !first.Line.MACOK(next) {
		t.Fatal("the first entry after the rekey is not sealed with the pending key")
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
			message: "it is 9 bytes, not 44",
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
			message: "it is 45 bytes, not 44",
		},
		"bad magic": {
			prepare: func(e *env) {
				if err := os.WriteFile(e.pendingPath(), make([]byte, 44), 0o600); err != nil {
					t.Fatal(err)
				}
			},
			message: "it is not a valid key file",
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
		"not a root key": {
			prepare: func(e *env) {
				k, err := seal.NewRoot()
				if err != nil {
					t.Fatal(err)
				}
				if err := seal.SaveState(e.pendingPath(), seal.State{Seq: 7, Key: k}); err != nil {
					t.Fatal(err)
				}
			},
			message: "it does not hold a root key: it is at seq 7, not 1",
		},
		"left behind": {
			prepare: func(e *env) {
				e.writePending()
				old := time.Now().Add(-2 * rekeyPendingMaxAge)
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
func (f *faultyStore) Rekey(k seal.Key) error {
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

			last := s
			if !c.keepEntry {
				last = s - 1
			}
			keepThrough(t, e, last)
			if err := seal.SaveState(filepath.Join(e.cfg.StateDir, store.KeyFileName), seal.State{Seq: s, Key: seal.At(e.root, s)}); err != nil {
				t.Fatal(err)
			}
			if err := seal.SaveState(filepath.Join(e.cfg.StateDir, store.NextKeyFileName), seal.State{Seq: s + 1, Key: next}); err != nil {
				t.Fatal(err)
			}

			r = e.startDetecting()
			r.sendEvent(bashHook(t, "pwd"))
			r.stop()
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

// keepThrough cuts the only segment after the entry with seq last.
func keepThrough(t *testing.T, e *env, last uint64) {
	t.Helper()
	seg := onlySegment(t, e.cfg.StateDir)
	data, err := os.ReadFile(seg)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(string(data), "\n")
	var keep strings.Builder
	for _, rec := range e.records() {
		if rec.Body.Seq > last {
			break
		}
		keep.WriteString(lines[rec.Body.Seq-1])
	}
	if err := os.WriteFile(seg, []byte(keep.String()), 0o640); err != nil {
		t.Fatal(err)
	}
}
