package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/daemon"
	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
	"github.com/segfaultpw/orangebox/internal/timingtest"
	"github.com/segfaultpw/orangebox/internal/verify"
)

// holdLock takes the state directory lock as a running orangeboxd does.
func holdLock(t *testing.T, dir string) {
	t.Helper()
	f, err := os.OpenFile(filepath.Join(dir, daemon.LockFileName), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
}

// rekeyLog is a log with a few entries whose lock this test process holds,
// so rekey finds a running daemon; the fake system's reload acts as the
// daemon does with reload.
type rekeyLog struct {
	*testLog
	pending string
}

func newRekeyLog(t *testing.T) *rekeyLog {
	t.Helper()
	l := newTestLog(t)
	// The first segment's header and one event, so a rekey lands at seq 3.
	l.event(bash("ls", "s"), "")
	holdLock(t, l.dir)
	return &rekeyLog{testLog: l, pending: filepath.Join(l.dir, daemon.RekeyPendingName)}
}

// take does what orangeboxd does with a pending key on SIGHUP: remove the
// file, rekey, then write the reload's config_load under the new key.
func (r *rekeyLog) take() {
	r.t.Helper()
	offer, ok := r.readPending()
	if !ok {
		return
	}
	if err := os.Remove(r.pending); err != nil {
		r.t.Error(err)
		return
	}
	if err := r.st.Rekey(offer); err != nil {
		r.t.Error(err)
		return
	}
	r.kind(entry.KindConfigLoad, `{"file":"/etc/orangebox/config.toml","missing":true}`)
}

// readPending reads the offer orangebox rekey left for the daemon.
func (r *rekeyLog) readPending() (store.ChainOffer, bool) {
	r.t.Helper()
	data, err := os.ReadFile(r.pending)
	if err != nil {
		r.t.Error(err)
		return store.ChainOffer{}, false
	}
	offer, err := store.DecodeOffer(data)
	if err != nil {
		r.t.Error(err)
		return store.ChainOffer{}, false
	}
	return offer, true
}

func (r *rekeyLog) args(extra ...string) []string {
	return append([]string{"rekey", "--state-dir", r.dir, "--config", filepath.Join(r.dir, "absent.toml")}, extra...)
}

// onReload makes the fake system run act when rekey reloads the daemon.
func onReload(sys *fakeSystem, act func()) {
	sys.onCall = func(call string) {
		if call == "systemctl reload orangeboxd.service" || strings.HasPrefix(call, "signal ") {
			act()
		}
	}
}

func shortRekeyWait(t *testing.T) {
	t.Helper()
	old := rekeyWait
	rekeyWait = 300 * time.Millisecond
	t.Cleanup(func() { rekeyWait = old })
}

func assertGone(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("%s is still there: %v", path, err)
	}
}

func wantRekeyBlock(k seal.Key, before uint64) string {
	return fmt.Sprintf("New verification key. Keep the old key too: it verifies entries before seq %d.\n", before) +
		"Give verify every key you hold for this log, in any order.\n\n" + keyBlock(k, 1)
}

func TestRekeyRefusesWithoutRoot(t *testing.T) {
	r := newRekeyLog(t)
	sys := newFakeSystem()
	sys.euid = 1000
	code, out, errs := runAdmin(sys, r.args()...)
	if code != 1 || out != "" || errs != "orangebox rekey must run as root: sudo orangebox rekey\n" {
		t.Fatalf("rekey as a user: %d %q %q", code, out, errs)
	}
	if calls := sys.recorded(); len(calls) != 0 {
		t.Fatalf("calls without root: %v", calls)
	}
}

func TestRekeyRefusesWhenNotInitialized(t *testing.T) {
	dir, cfg := initDir(t)
	code, out, errs := runAdmin(newFakeSystem(), "rekey", "--state-dir", dir, "--config", cfg)
	if code != 1 || out != "" || errs != notInitialized+"\n" {
		t.Fatalf("rekey: %d %q %q", code, out, errs)
	}
}

func TestRekeyRefusesWhenDaemonIsNotRunning(t *testing.T) {
	needsLockHolder(t)
	l := newTestLog(t)
	l.event(bash("ls", "s"), "")
	want := "orangebox: orangeboxd is not running, and a rekey needs it to seal the handover with the current key. " +
		wantStartHint + "\n"
	args := []string{"rekey", "--state-dir", l.dir, "--config", filepath.Join(l.dir, "absent.toml")}
	check := func(name string, sys *fakeSystem, args []string) {
		t.Helper()
		code, out, errs := runAdmin(sys, args...)
		if code != 1 || out != "" || errs != want {
			t.Fatalf("%s: %d %q %q", name, code, out, errs)
		}
		assertGone(t, filepath.Join(l.dir, daemon.RekeyPendingName))
		for _, c := range sys.recorded() {
			if strings.HasPrefix(c, "systemctl reload") || strings.HasPrefix(c, "signal") || strings.HasPrefix(c, "chown") {
				t.Fatalf("%s: call %q", name, c)
			}
		}
	}
	// With systemd, systemd says whether the service runs, whatever holds
	// the lock.
	holdLock(t, l.dir)
	sys := newFakeSystem()
	sys.fail["systemctl is-active"] = errors.New("inactive")
	check("systemd says inactive", sys, args)
	if calls := sys.recorded(); !slices.Equal(calls, []string{"systemctl is-active --quiet orangeboxd.service"}) {
		t.Fatalf("calls %q", calls)
	}

	l2 := newTestLog(t)
	l2.event(bash("ls", "s"), "")
	l = l2
	args = []string{"rekey", "--state-dir", l.dir, "--config", filepath.Join(l.dir, "absent.toml"), "--no-systemd"}
	check("no lock file", newFakeSystem(), args)
	if err := os.WriteFile(filepath.Join(l.dir, daemon.LockFileName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	check("lock not held", newFakeSystem(), args)
}

func TestRekeyThroughSystemd(t *testing.T) {
	r := newRekeyLog(t)
	sys := newFakeSystem()
	owner := fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid())
	onReload(sys, func() {
		fi, err := os.Lstat(r.pending)
		if err != nil || fi.Mode().Perm() != 0o600 || !fi.Mode().IsRegular() {
			t.Errorf("pending key at reload: %v %v", fi, err)
		}
		r.take()
	})
	code, out, errs := runAdmin(sys, r.args()...)
	if code != 0 || errs != "" {
		t.Fatalf("rekey: %d %q %q", code, out, errs)
	}
	codes := recoveryCode.FindAllString(out, -1)
	if len(codes) != 1 {
		t.Fatalf("stdout holds %d keys:\n%s", len(codes), out)
	}
	held, err := seal.DecodeRoot(codes[0])
	if err != nil || held.Chain != 1 {
		t.Fatalf("the printed key is of chain %d: %v", held.Chain, err)
	}
	next := held.Key
	// The header and an event, then the rekey at 3; the new chain starts
	// at 4.
	if out != wantRekeyBlock(next, 4) {
		t.Fatalf("stdout:\n%s\nwant:\n%s", out, wantRekeyBlock(next, 4))
	}
	assertGone(t, r.pending)
	want := []string{"systemctl is-active --quiet orangeboxd.service", "lookup " + wantAccount, "chown " + r.pending + " " + owner, "systemctl reload orangeboxd.service"}
	if calls := sys.recorded(); !slices.Equal(calls, want) {
		t.Fatalf("calls %q, want %q", calls, want)
	}
	r.event(bash("id", "s"), "")
	rep, err := verify.Run(verify.Options{Dir: r.dir, Roots: seal.Roots(r.root, next)})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK() || !slices.Equal(rep.Rekeys, []uint64{3}) {
		t.Fatalf("verify with both keys: %+v", rep)
	}
}

func TestRekeyWithoutSystemdSignalsTheLockHolder(t *testing.T) {
	needsLockHolder(t)
	r := newRekeyLog(t)
	sys := newFakeSystem()
	onReload(sys, r.take)
	code, out, errs := runAdmin(sys, r.args("--no-systemd")...)
	if code != 0 || errs != "" || !strings.HasPrefix(out, "New verification key.") {
		t.Fatalf("rekey: %d %q %q", code, out, errs)
	}
	calls := sys.recorded()
	if want := fmt.Sprintf("signal %d %s", os.Getpid(), syscall.SIGHUP); !slices.Contains(calls, want) {
		t.Fatalf("calls %q lack %q", calls, want)
	}
	for _, c := range calls {
		if strings.HasPrefix(c, "systemctl") {
			t.Fatalf("systemctl call %q with --no-systemd", c)
		}
	}
}

func TestRekeyKeyNotTakenIsWithdrawn(t *testing.T) {
	shortRekeyWait(t)
	r := newRekeyLog(t)
	sys := newFakeSystem()
	code, out, errs := runAdmin(sys, r.args()...)
	want := "orangebox: orangeboxd did not pick up the new key within 300ms. The old key is still in force.\n"
	if code != 1 || out != "" || errs != want {
		t.Fatalf("rekey: %d %q %q", code, out, errs)
	}
	assertGone(t, r.pending)
}

func TestRekeyInterruptWithdrawsKey(t *testing.T) {
	r := newRekeyLog(t)
	sys := newFakeSystem()
	// rekey listens for the interrupt from before it writes the key, so the
	// signal cannot reach the default handler and end the test process.
	onReload(sys, func() {
		if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
			t.Error(err)
		}
	})
	code, out, errs := runAdmin(sys, r.args()...)
	want := "orangebox: interrupted; the new key was withdrawn. The old key is still in force.\n"
	if code != 1 || out != "" || errs != want {
		t.Fatalf("rekey: %d %q %q", code, out, errs)
	}
	assertGone(t, r.pending)
}

func TestRekeyInterruptDuringConfirmEndsTheWait(t *testing.T) {
	r := newRekeyLog(t)
	sys := newFakeSystem()
	// The daemon takes the key and records nothing, so only the interrupt
	// can end the confirm phase before its five seconds.
	onReload(sys, func() {
		if err := os.Remove(r.pending); err != nil {
			t.Error(err)
		}
		if err := syscall.Kill(os.Getpid(), syscall.SIGINT); err != nil {
			t.Error(err)
		}
	})
	start := time.Now()
	code, out, errs := runAdmin(sys, r.args()...)
	// Under rekeyWait, which a rekey that did not end at the interrupt
	// waits out.
	if took, bound := time.Since(start), timingtest.Below(t, 3*time.Second, rekeyWait); took > bound {
		t.Fatalf("rekey took %v after the interrupt, bound %v", took, bound)
	}
	if code != 1 || !strings.HasPrefix(out, "New verification key. Keep the old key too.\nGive verify every key you hold for this log, in any order.\n\n") || len(recoveryCode.FindAllString(out, -1)) != 1 {
		t.Fatalf("rekey: %d %q %q", code, out, errs)
	}
	want := "orangebox: interrupted before the log showed a rekey entry, an entry sealed with the new key or a rejection of it; " +
		"orangeboxd was signalled and the key offer was removed. " + wantUnconfirmed + "\n"
	if errs != want {
		t.Fatalf("stderr %q, want %q", errs, want)
	}
}

// TestRekeyConfirmDoesNotBlockOnAFIFOSegment: the segment the follower
// reads is replaced with a FIFO, which a read that blocked would never get
// past. The follower fails instead, and the check of the segment starts,
// which does not list a FIFO, sees nothing, so the wait ends at rekeyWait
// with the follower's error.
func TestRekeyConfirmDoesNotBlockOnAFIFOSegment(t *testing.T) {
	shortRekeyWait(t)
	r := newRekeyLog(t)
	sys := newFakeSystem()
	onReload(sys, func() {
		r.take()
		// The rekey entry ends the first segment; the new chain has its own.
		segs, err := store.ListSegments(r.dir)
		if err != nil || len(segs) != 2 {
			t.Errorf("segments %v %v", segs, err)
			return
		}
		fifo := filepath.Join(r.dir, "fifo")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Error(err)
		}
		if err := os.Rename(fifo, filepath.Join(r.dir, segs[0].Name)); err != nil {
			t.Error(err)
		}
	})
	start := time.Now()
	code, out, errs := runAdmin(sys, r.args()...)
	if took, bound := time.Since(start), timingtest.Plus(t, rekeyWait, time.Second); took > bound {
		t.Fatalf("rekey took %v, bound %v", took, bound)
	}
	if code != 1 || len(recoveryCode.FindAllString(out, -1)) != 1 ||
		!strings.HasPrefix(errs, "orangebox: cannot read the log to confirm the rekey: ") || !strings.Contains(errs, "is not a regular file") {
		t.Fatalf("rekey: %d %q %q", code, out, errs)
	}
}

func TestRekeyReloadFailureWithdrawsKey(t *testing.T) {
	r := newRekeyLog(t)
	sys := newFakeSystem()
	sys.fail["systemctl reload"] = errors.New("Job for orangeboxd.service canceled.")
	code, out, errs := runAdmin(sys, r.args()...)
	want := "orangebox: reloading orangeboxd failed: Job for orangeboxd.service canceled. The old key is still in force.\n"
	if code != 1 || out != "" || errs != want {
		t.Fatalf("rekey: %d %q %q", code, out, errs)
	}
	assertGone(t, r.pending)
}

func TestRekeyReloadErrorAfterTheDaemonTookTheKey(t *testing.T) {
	r := newRekeyLog(t)
	sys := newFakeSystem()
	sys.fail["systemctl reload"] = errors.New("timed out")
	onReload(sys, r.take)
	code, out, errs := runAdmin(sys, r.args()...)
	if code != 0 || errs != "" || !strings.HasPrefix(out, "New verification key.") {
		t.Fatalf("a key the daemon took must be printed: %d %q %q", code, out, errs)
	}
}

func TestRekeyRejectedByDaemonPrintsNoKey(t *testing.T) {
	r := newRekeyLog(t)
	sys := newFakeSystem()
	onReload(sys, func() {
		if err := os.Remove(r.pending); err != nil {
			t.Error(err)
		}
		r.finding(detect.Finding{Rule: daemon.RuleRekeyRejected, Severity: detect.Critical,
			Message: "rekey.pending does not hold a root key: it is at seq 7, not 1; the current key stays in force"})
	})
	code, out, errs := runAdmin(sys, r.args()...)
	want := "orangebox: orangeboxd rejected the new key: rekey.pending does not hold a root key: it is at seq 7, not 1; the current key stays in force\n"
	if code != 1 || out != "" || errs != want {
		t.Fatalf("rekey: %d %q %q", code, out, errs)
	}
}

// wantUnconfirmed ends the message of a rekey that saw neither the handover
// nor a rejection: nothing tells whether the key printed is in force.
const wantUnconfirmed = "The key above is in force only if a later orangebox verify accepts it: " +
	"put every key you hold for this log in a file, this one included, and run \"orangebox verify --key-file <file>\"."

func TestRekeyTakenButNotRecordedStillPrintsKey(t *testing.T) {
	shortRekeyWait(t)
	r := newRekeyLog(t)
	sys := newFakeSystem()
	onReload(sys, func() {
		if err := os.Remove(r.pending); err != nil {
			t.Error(err)
		}
	})
	code, out, errs := runAdmin(sys, r.args()...)
	if code != 1 || !strings.HasPrefix(out, "New verification key. Keep the old key too.\nGive verify every key you hold for this log, in any order.\n\n") || len(recoveryCode.FindAllString(out, -1)) != 1 {
		t.Fatalf("rekey: %d %q %q", code, out, errs)
	}
	want := "orangebox: orangeboxd was signalled and the key offer was removed, but within 300ms the log showed no rekey entry, " +
		"no entry sealed with the new key and no rejection of it. " + wantUnconfirmed + "\n"
	if errs != want {
		t.Fatalf("stderr %q, want %q", errs, want)
	}
}

func TestRekeyUnconfirmedHandoverStillPrintsKey(t *testing.T) {
	shortRekeyWait(t)
	r := newRekeyLog(t)
	sys := newFakeSystem()
	onReload(sys, func() {
		offer, ok := r.readPending()
		if !ok {
			return
		}
		if err := os.Remove(r.pending); err != nil {
			t.Error(err)
		}
		if err := r.st.Rekey(offer); err != nil {
			t.Error(err)
		}
		// The daemon stops right after the rekey entry: the header of the
		// new chain's segment, which would confirm the key, is not there.
		segs, err := store.ListSegments(r.dir)
		if err != nil || len(segs) != 2 {
			t.Errorf("segments %v %v", segs, err)
			return
		}
		if err := os.Remove(filepath.Join(r.dir, segs[1].Name)); err != nil {
			t.Error(err)
		}
	})
	code, out, errs := runAdmin(sys, r.args()...)
	codes := recoveryCode.FindAllString(out, -1)
	if code != 1 || len(codes) != 1 {
		t.Fatalf("rekey: %d %q %q", code, out, errs)
	}
	held, err := seal.DecodeRoot(codes[0])
	next := held.Key
	if err != nil || held.Chain != 1 || out != wantRekeyBlock(next, 4) {
		t.Fatalf("stdout %q, %v", out, err)
	}
	want := "orangebox: warning: orangeboxd recorded the rekey at seq 3, but no entry under the new key appeared within 300ms to confirm it. " +
		"Keep the key above: it verifies the entries from seq 4 on. " +
		"After orangeboxd restarts, \"orangebox verify\" with both keys shows whether the new key took effect.\n"
	if errs != want {
		t.Fatalf("stderr %q, want %q", errs, want)
	}
}

// TestRekeyPrintsNoKeyForAChainThatIsNotItsOwn: what the daemon took is not
// what rekey left, because the file was changed on its way. The key is
// printed only for a chain the log names and seals as rekey made it, so
// each of these ends with a plain message, no key and a non-zero status,
// not with a key that fails at the next verify.
func TestRekeyPrintsNoKeyForAChainThatIsNotItsOwn(t *testing.T) {
	const misnamed = ", which is not what this rekey handed over, so the key was not printed. " +
		"The log does not verify from seq 4 on; run orangebox verify, and find out what changed rekey.pending on its way to orangeboxd\n"
	other := func(t *testing.T) seal.Key {
		t.Helper()
		k, err := seal.NewRoot()
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	for name, tc := range map[string]struct {
		change func(t *testing.T, o *store.ChainOffer)
		want   string
	}{
		"another key altogether": {
			func(t *testing.T, o *store.ChainOffer) { *o = store.OfferChain(other(t), o.Ordinal) },
			"orangebox: the rekey entry at seq 3 gives key chain 1 a tag that does not come from the new key" + misnamed,
		},
		// The reviewer's C2: the seal start state is the true one, so every
		// entry is sealed with the new key, and the chain's tag is not.
		"the tag changed": {
			func(t *testing.T, o *store.ChainOffer) { o.Tag = store.ChainTag(other(t), o.Ordinal) },
			"orangebox: the rekey entry at seq 3 gives key chain 1 a tag that does not come from the new key" + misnamed,
		},
		// C1: the tag is the true one and the seal start state is not.
		"the seal start state changed": {
			func(t *testing.T, o *store.ChainOffer) { o.Start = seal.Start(other(t)) },
			"orangebox: the chain that starts at seq 4 is not sealed with the new key, so the key was not printed; run orangebox verify\n",
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRekeyLog(t)
			sys := newFakeSystem()
			onReload(sys, func() {
				offer, ok := r.readPending()
				if !ok {
					return
				}
				if err := os.Remove(r.pending); err != nil {
					t.Error(err)
					return
				}
				tc.change(t, &offer)
				if err := r.st.Rekey(offer); err != nil {
					t.Error(err)
					return
				}
				r.kind(entry.KindConfigLoad, `{"file":"/etc/orangebox/config.toml","missing":true}`)
			})
			code, out, errs := runAdmin(sys, r.args()...)
			if code != 1 || out != "" || errs != tc.want {
				t.Fatalf("rekey: %d %q %q, want %q", code, out, errs, tc.want)
			}
		})
	}
}

// TestHandoverNamesTheChain is the check of each entry of the handover on
// its own, for the shapes a store does not write.
func TestHandoverNamesTheChain(t *testing.T) {
	next, err := seal.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	want := store.OfferChain(next, 2)
	good := store.ChainRef{Ordinal: 2, Start: 8, Tag: want.Tag}
	record := func(seq uint64, kind entry.Kind, data any, key seal.Key) store.Record {
		t.Helper()
		raw, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		body := entry.Body{Seq: seq, TS: "2026-12-19T10:00:00.000000000Z", Kind: kind, Data: raw}
		line, err := entry.Seal(body, key)
		if err != nil {
			t.Fatal(err)
		}
		return store.Record{Body: body, Line: line}
	}
	rekeyOf := func(c *store.ChainRef) store.Record {
		return record(7, entry.KindRekey, store.RekeyData{NextSeq: 8, Chain: c}, seal.Key{1})
	}
	headerOf := func(c *store.ChainRef) store.Record {
		return record(8, entry.KindSegmentHeader, store.SegmentHeader{PrevSegment: "x", Chain: c}, seal.Start(next))
	}
	for name, tc := range map[string]struct {
		rekey, first store.Record
		misnamed     string
	}{
		"as the offer made it":            {rekeyOf(&good), headerOf(&good), ""},
		"a first entry that is no header": {rekeyOf(&good), record(8, entry.KindHeartbeat, struct{}{}, seal.Start(next)), ""},
		"a rekey entry without a chain":   {rekeyOf(nil), headerOf(&good), "the rekey entry at seq 7 names no key chain"},
		"a rekey entry for another ordinal": {rekeyOf(&store.ChainRef{Ordinal: 3, Start: 8, Tag: want.Tag}), headerOf(&good),
			"the rekey entry at seq 7 names key chain 3 starting at seq 8, and the new key is that of chain 2 starting at seq 8"},
		"a rekey entry with another start": {rekeyOf(&store.ChainRef{Ordinal: 2, Start: 9, Tag: want.Tag}), headerOf(&good),
			"the rekey entry at seq 7 names key chain 2 starting at seq 9, and the new key is that of chain 2 starting at seq 8"},
		"a rekey entry with another tag": {rekeyOf(&store.ChainRef{Ordinal: 2, Start: 8, Tag: store.ChainTag(next, 3)}), headerOf(&good),
			"the rekey entry at seq 7 gives key chain 2 a tag that does not come from the new key"},
		"a header without a chain": {rekeyOf(&good), headerOf(nil), "the segment header at seq 8 names no key chain"},
		"a header for another ordinal": {rekeyOf(&good), headerOf(&store.ChainRef{Ordinal: 1, Start: 8, Tag: want.Tag}),
			"the segment header at seq 8 names key chain 1 starting at seq 8, and the new key is that of chain 2 starting at seq 8"},
		"a header with another start": {rekeyOf(&good), headerOf(&store.ChainRef{Ordinal: 2, Start: 5, Tag: want.Tag}),
			"the segment header at seq 8 names key chain 2 starting at seq 5, and the new key is that of chain 2 starting at seq 8"},
		"a header with another tag": {rekeyOf(&good), headerOf(&store.ChainRef{Ordinal: 2, Start: 8, Tag: store.ChainTag(next, 0)}),
			"the segment header at seq 8 gives key chain 2 a tag that does not come from the new key"},
	} {
		t.Run(name, func(t *testing.T) {
			var h handover
			if h.observe(tc.rekey, next, want) {
				h.observe(tc.first, next, want)
			}
			if h.misnamed != tc.misnamed {
				t.Fatalf("misnamed %q, want %q", h.misnamed, tc.misnamed)
			}
			if tc.misnamed == "" && (!h.sealed || !h.ok || h.rekeySeq != 7 || h.nextSeq != 8) {
				t.Fatalf("a handover that is in order was not taken as one: %+v", h)
			}
		})
	}
}

// TestRekeyReplacesAPendingFileLeftBehind: a rekey that was killed leaves
// its pending file. The next rekey, later than the daemon would still take
// that file, removes it, says so, and goes on; nobody was shown its key.
func TestRekeyReplacesAPendingFileLeftBehind(t *testing.T) {
	r := newRekeyLog(t)
	left := store.OfferChain(seal.Key{9}, 1).Encode()
	if err := os.WriteFile(r.pending, left, 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-daemon.RekeyPendingMaxAge - 15*time.Second)
	if err := os.Chtimes(r.pending, old, old); err != nil {
		t.Fatal(err)
	}
	sys := newFakeSystem()
	var taken store.ChainOffer
	onReload(sys, func() {
		taken, _ = r.readPending()
		r.take()
	})
	code, out, errs := runAdmin(sys, r.args()...)
	notice := "orangebox: removed " + r.pending + ", left 45s ago by a rekey that did not finish; its key was shown to nobody and was not used\n"
	if code != 0 || errs != notice {
		t.Fatalf("rekey: %d %q %q, want the notice %q", code, out, errs, notice)
	}
	codes := recoveryCode.FindAllString(out, -1)
	if len(codes) != 1 {
		t.Fatalf("rekey printed %d keys:\n%s", len(codes), out)
	}
	held, err := seal.DecodeRoot(codes[0])
	if err != nil || held.Chain != 1 {
		t.Fatalf("the printed key is of chain %d: %v", held.Chain, err)
	}
	next := held.Key
	// What the daemon took is the new offer, not the one left behind.
	if taken.Start != seal.Start(next) || taken.Start == seal.Start(seal.Key{9}) {
		t.Fatal("the daemon was handed the file that was left behind")
	}
	assertGone(t, r.pending)
}

func TestRekeyRefusesWhileAnotherIsPending(t *testing.T) {
	r := newRekeyLog(t)
	if err := os.WriteFile(r.pending, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	sys := newFakeSystem()
	code, out, errs := runAdmin(sys, r.args()...)
	want := "orangebox: another rekey is in progress: " + r.pending + " exists. If no rekey is running, run rekey again in 30s: it then replaces the file\n"
	if code != 1 || out != "" || errs != want {
		t.Fatalf("rekey: %d %q %q", code, out, errs)
	}
	if data, err := os.ReadFile(r.pending); err != nil || string(data) != "x" {
		t.Fatalf("the other pending file was changed: %q %v", data, err)
	}
}

func TestRekeyPendingFileFailurePrintsNoKey(t *testing.T) {
	r := newRekeyLog(t)
	sys := newFakeSystem()
	sys.fail["chown "+r.pending] = errors.New("operation not permitted")
	code, out, errs := runAdmin(sys, r.args()...)
	want := "orangebox: cannot write " + r.pending + ": operation not permitted; the old key is still in force\n"
	if code != 1 || out != "" || errs != want {
		t.Fatalf("rekey: %d %q %q", code, out, errs)
	}
	assertGone(t, r.pending)
	for _, c := range sys.recorded() {
		if strings.HasPrefix(c, "systemctl reload") {
			t.Fatalf("reload %q after the pending file failed", c)
		}
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

func TestRekeyPrintsToStderrWhenStdoutFails(t *testing.T) {
	r := newRekeyLog(t)
	sys := newFakeSystem()
	onReload(sys, r.take)
	var errb strings.Builder
	code := MainWith(r.args(), nil, failWriter{}, &errb, sys)
	errs := errb.String()
	if code != 1 || !strings.HasPrefix(errs, "orangebox: cannot print to standard output (broken pipe); the new key follows here:\n") ||
		len(recoveryCode.FindAllString(errs, -1)) != 1 {
		t.Fatalf("rekey: %d %q", code, errs)
	}
}

func TestInitPrintFailureRemovesKey(t *testing.T) {
	dir, cfg := initDir(t)
	var errb strings.Builder
	code := MainWith(initArgs(dir, cfg), nil, failWriter{}, &errb, newFakeSystem())
	if code != 1 || errb.String() != "orangebox: cannot print the key: broken pipe; the key file was removed, run init again\n" {
		t.Fatalf("init: %d %q", code, errb.String())
	}
	if present(filepath.Join(dir, "seal.key")) {
		t.Fatal("a key nobody saw was left in place")
	}
}

func openTestDir(t *testing.T, dir string) *stateDir {
	t.Helper()
	d, err := openStateDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

func TestDaemonPIDFindsTheLockHolder(t *testing.T) {
	needsLockHolder(t)
	dir := t.TempDir()
	d := openTestDir(t, dir)
	if pid, err := daemonPID(d); pid != 0 || err != nil {
		t.Fatalf("no lock file: %d %v", pid, err)
	}
	if err := os.WriteFile(filepath.Join(dir, daemon.LockFileName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if pid, err := daemonPID(d); pid != 0 || err != nil {
		t.Fatalf("lock not held: %d %v", pid, err)
	}
	holdLock(t, dir)
	if pid, err := daemonPID(d); pid != os.Getpid() || err != nil {
		t.Fatalf("lock held by this process: %d %v", pid, err)
	}
}

func TestRekeyUsage(t *testing.T) {
	sys := newFakeSystem()
	if code, _, errs := runAdmin(sys, "rekey", "extra"); code != 2 || errs != "orangebox rekey: unexpected argument \"extra\"\n" {
		t.Fatalf("rekey extra: %d %q", code, errs)
	}
}

// TestChainStartIsFoundWithoutReadingTheLog: the handover is found at the
// start of the segment the new chain begins, however many entries were
// written before it, so a log that grows faster than it can be followed
// does not keep a rekey from being confirmed.
func TestChainStartIsFoundWithoutReadingTheLog(t *testing.T) {
	r := newRekeyLog(t)
	_, before, err := store.Chains(r.dir)
	if err != nil {
		t.Fatal(err)
	}
	next, err := seal.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	offer := store.OfferNext(r.st, next)
	for range 3000 {
		r.kind(entry.KindHeartbeat, "")
	}
	if err := r.st.Rekey(offer); err != nil {
		t.Fatal(err)
	}
	for range 3000 {
		r.kind(entry.KindHeartbeat, "")
	}
	seen := map[string]bool{}
	pair, found, err := chainStart(r.dir, before, next, seen)
	if err != nil || !found {
		t.Fatalf("the chain's start: found %v, %v", found, err)
	}
	rekeySeq := before + 3001
	if pair[0].Body.Kind != entry.KindRekey || pair[0].Body.Seq != rekeySeq || pair[1].Body.Kind != entry.KindSegmentHeader || pair[1].Body.Seq != rekeySeq+1 {
		t.Fatalf("found %s at seq %d and %s at seq %d, want the rekey entry at seq %d and the header after it",
			pair[0].Body.Kind, pair[0].Body.Seq, pair[1].Body.Kind, pair[1].Body.Seq, rekeySeq)
	}
	var h handover
	if !h.observe(pair[0], next, offer) || h.observe(pair[1], next, offer) || !h.sealed || !h.ok || h.misnamed != "" {
		t.Fatalf("the two entries are not taken as the handover: %+v", h)
	}
	// Another key's chain does not start there, and the segment is not
	// looked at again.
	other, err := seal.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	seen = map[string]bool{}
	if _, found, err := chainStart(r.dir, before, other, seen); err != nil || found || len(seen) != 1 {
		t.Fatalf("with another key: found %v, %v, seen %v", found, err, seen)
	}
	// A chain that began before this rekey read the log is not its own.
	if _, found, err := chainStart(r.dir, rekeySeq, next, map[string]bool{}); err != nil || found {
		t.Fatalf("with the log read past the chain's start: found %v, %v", found, err)
	}
}

// TestChainStartLooksAgainAfterAFailedRead: a segment whose handover could
// not be read is looked at again on the next call, so a read error that
// passes does not hide the handover for the rest of the wait.
func TestChainStartLooksAgainAfterAFailedRead(t *testing.T) {
	r := newRekeyLog(t)
	_, before, err := store.Chains(r.dir)
	if err != nil {
		t.Fatal(err)
	}
	next, err := seal.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	if err := r.st.Rekey(store.OfferNext(r.st, next)); err != nil {
		t.Fatal(err)
	}
	segs, err := store.ListSegments(r.dir)
	if err != nil || len(segs) != 2 {
		t.Fatalf("segments %v %v", segs, err)
	}
	// The rekey entry ends the first segment. Made unreadable, as a
	// passing error does, the handover cannot be confirmed.
	first := filepath.Join(r.dir, segs[0].Name)
	if err := os.Chmod(first, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(first); err == nil {
		t.Skip("this process reads a file of mode 0, as root does")
	}
	seen := map[string]bool{}
	if _, found, err := chainStart(r.dir, before, next, seen); found || err == nil {
		t.Fatalf("with the rekey entry unreadable: found %v, %v", found, err)
	}
	if len(seen) != 0 {
		t.Fatalf("a segment that could not be read counts as seen: %v", seen)
	}
	if err := os.Chmod(first, 0o640); err != nil {
		t.Fatal(err)
	}
	pair, found, err := chainStart(r.dir, before, next, seen)
	if err != nil || !found || pair[0].Body.Kind != entry.KindRekey || pair[1].Body.Kind != entry.KindSegmentHeader {
		t.Fatalf("once readable again: found %v, %v, %+v", found, err, pair)
	}
}

// TestWatchHandoverOutlastsAFailingFollower: the follower fails at every
// poll, and the check of the segment starts still confirms the handover
// that comes later; the follower's error alone does not end the wait.
func TestWatchHandoverOutlastsAFailingFollower(t *testing.T) {
	r := newRekeyLog(t)
	_, before, err := store.Chains(r.dir)
	if err != nil {
		t.Fatal(err)
	}
	next, err := seal.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	offer := store.OfferNext(r.st, next)
	// A follower placed on a FIFO, which no listing of segments holds: each
	// poll fails, and nothing moves it on.
	if err := syscall.Mkfifo(filepath.Join(r.dir, "stuck"), 0o600); err != nil {
		t.Fatal(err)
	}
	fl := &follower{dir: r.dir, cur: store.Segment{Name: "stuck", First: math.MaxUint64}, warn: io.Discard}
	if err := fl.poll(func(store.Record, error) bool { return true }); err == nil {
		t.Fatal("test setup: the follower does not fail")
	}
	rekeyed := make(chan error, 1)
	go func() {
		time.Sleep(100 * time.Millisecond)
		rekeyed <- r.st.Rekey(offer)
	}()
	h := watchHandover(fl, before, next, offer, nil)
	if err := <-rekeyed; err != nil {
		t.Fatal(err)
	}
	if !h.sealed || !h.ok || h.readErr != nil || h.misnamed != "" || h.rejected != "" || h.interrupted {
		t.Fatalf("the handover was not confirmed past the follower's error: %+v", h)
	}
}

// TestWatchHandoverEndsWhenBothReadsFail: with the follower and the check
// of the segment starts both failing, the wait ends before its time with
// an error to report.
func TestWatchHandoverEndsWhenBothReadsFail(t *testing.T) {
	r := newRekeyLog(t)
	_, before, err := store.Chains(r.dir)
	if err != nil {
		t.Fatal(err)
	}
	next, err := seal.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	offer := store.OfferNext(r.st, next)
	if err := r.st.Rekey(offer); err != nil {
		t.Fatal(err)
	}
	segs, err := store.ListSegments(r.dir)
	if err != nil || len(segs) != 2 {
		t.Fatalf("segments %v %v", segs, err)
	}
	if err := os.Chmod(filepath.Join(r.dir, segs[0].Name), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(r.dir, segs[0].Name), 0o640) })
	if _, err := os.ReadFile(filepath.Join(r.dir, segs[0].Name)); err == nil {
		t.Skip("this process reads a file of mode 0, as root does")
	}
	// The follower reads the first segment from its start, and fails.
	fl := &follower{dir: r.dir, cur: segs[0], warn: io.Discard}
	start := time.Now()
	h := watchHandover(fl, before, next, offer, nil)
	if took, bound := time.Since(start), timingtest.Below(t, time.Second, rekeyWait); took > bound {
		t.Fatalf("the wait took %v with both reads failing, bound %v", took, bound)
	}
	if h.readErr == nil || h.sealed {
		t.Fatalf("handover %+v, want a read error", h)
	}
}
