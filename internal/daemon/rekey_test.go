package daemon

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
			message: RekeyPendingName + " could not be read",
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
			message: RekeyPendingName + " does not hold a root key",
		},
		"left behind": {
			prepare: func(e *env) {
				e.writePending()
				old := time.Now().Add(-2 * rekeyPendingMaxAge)
				if err := os.Chtimes(e.pendingPath(), old, old); err != nil {
					t.Fatal(err)
				}
			},
			message: "longer than orangebox rekey waits",
		},
		"not a regular file": {
			prepare: func(e *env) {
				if err := os.Mkdir(e.pendingPath(), 0o700); err != nil {
					t.Fatal(err)
				}
			},
			message: RekeyPendingName + " is not a regular file",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			r := e.startDetecting()
			c.prepare(e)
			r.reload()
			e.assertNoPending()
			recs := r.records()
			rej := rekeyRejections(t, recs)
			if len(rej) != 1 || rej[0].Severity != detect.Critical || !strings.Contains(rej[0].Message, c.message) ||
				!strings.HasSuffix(rej[0].Message, "; the current key stays in force") {
				t.Fatalf("rejections: %+v", rej)
			}
			if !strings.Contains(r.logs.String(), c.message) {
				t.Fatalf("daemon log does not report the rejection: %q", r.logs.String())
			}
			for _, rec := range recs {
				if rec.Body.Kind == entry.KindRekey {
					t.Fatalf("rekey entry %d from a rejected key", rec.Body.Seq)
				}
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

// Rekey fails without writing anything in the mode "refuse-rekey", as a
// store does that cannot append.
func (f *faultyStore) Rekey(k seal.Key) error {
	f.mu.Lock()
	mode := f.mode
	f.mu.Unlock()
	if mode == "refuse-rekey" {
		return errors.New("injected: disk full")
	}
	return f.Store.Rekey(k)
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
