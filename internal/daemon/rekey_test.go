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

// TestRekeyCrashOrders shows what the store's recovery makes of a crash
// inside Store.Rekey, before its sync: the rekey entry on disk with the key
// file not yet switched, or the reverse. Once Rekey has returned, both are
// synced, so orangebox rekey never confirms a handover that can be lost
// this way; the cases are a crash of the daemon during Rekey itself.
func TestRekeyCrashOrders(t *testing.T) {
	cases := map[string]struct {
		damage func(t *testing.T, e *env, rekeySeq uint64, next seal.Key)
		rule   string
		sev    detect.Severity
		// oldOnly and both are what verify reports with the old key alone and
		// with both keys; newSealsAfter is whether the entries after the
		// rekey seq are sealed by a chain started from the printed key.
		oldOnlyUncheckedFrom, oldOnlyBadMAC, bothBadMAC uint64
		bothChainOK, newSealsAfter                      bool
	}{
		// The kernel wrote back the segment but not the key file.
		"entry on disk, key file not switched": {
			damage: func(t *testing.T, e *env, s uint64, _ seal.Key) {
				keepThrough(t, e, s)
				if err := seal.SaveState(filepath.Join(e.cfg.StateDir, store.KeyFileName), seal.State{Seq: s, Key: seal.At(e.root, s)}); err != nil {
					t.Fatal(err)
				}
			},
			rule: store.RuleKeyRecovered, sev: detect.Low,
			bothChainOK: true, bothBadMAC: 1, oldOnlyUncheckedFrom: 1,
		},
		// The kernel wrote back the key file but not the rekey entry.
		"key file switched, entry not on disk": {
			damage: func(t *testing.T, e *env, s uint64, next seal.Key) {
				keepThrough(t, e, s-1)
				if err := seal.SaveState(filepath.Join(e.cfg.StateDir, store.KeyFileName), seal.State{Seq: s + 1, Key: next}); err != nil {
					t.Fatal(err)
				}
			},
			rule: store.RuleKeyLogMismatch, sev: detect.Critical,
			bothChainOK: false, bothBadMAC: 1, oldOnlyBadMAC: 1, newSealsAfter: true,
		},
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

			c.damage(t, e, s, next)
			r = e.startDetecting()
			r.sendEvent(bashHook(t, "pwd"))
			r.stop()
			var notes []detect.Finding
			for _, f := range findings(t, r.records()) {
				if f.Rule == store.RuleKeyRecovered || f.Rule == store.RuleKeyLogMismatch {
					notes = append(notes, f)
				}
			}
			if len(notes) != 1 || notes[0].Rule != c.rule || notes[0].Severity != c.sev {
				t.Fatalf("recovery findings %+v, want one %s/%s", notes, c.rule, c.sev)
			}
			t.Logf("recovery: %s: %s", notes[0].Rule, notes[0].Message)

			both, err := verify.Run(verify.Options{Dir: e.cfg.StateDir, Roots: []seal.Key{e.root, next}})
			if err != nil {
				t.Fatal(err)
			}
			old, err := verify.Run(verify.Options{Dir: e.cfg.StateDir, Roots: []seal.Key{e.root}})
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("both keys: chain ok %v, first bad MAC %d, unchecked from %d", both.ChainOK, both.MACBadSeq, both.MACUncheckedFrom)
			t.Logf("old key only: chain ok %v, first bad MAC %d, unchecked from %d", old.ChainOK, old.MACBadSeq, old.MACUncheckedFrom)
			// Every case leaves entries after the rekey that no list of the
			// printed keys verifies: the concern this test pins.
			if both.OK() {
				t.Fatalf("verify with both keys passed: %+v", both)
			}
			if both.ChainOK != c.bothChainOK || both.MACBadSeq != c.bothBadMAC*(s+1) {
				t.Fatalf("both keys: %+v", both)
			}
			if old.MACUncheckedFrom != c.oldOnlyUncheckedFrom*(s+1) || old.MACBadSeq != c.oldOnlyBadMAC*(s+1) {
				t.Fatalf("old key only: %+v", old)
			}
			sealedByNew := true
			for _, rec := range r.records() {
				if rec.Body.Seq > s && !rec.Line.MACOK(seal.At(next, rec.Body.Seq-s)) {
					sealedByNew = false
				}
			}
			if sealedByNew != c.newSealsAfter {
				t.Fatalf("entries after seq %d sealed by the printed key: %v, want %v", s, sealedByNew, c.newSealsAfter)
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
