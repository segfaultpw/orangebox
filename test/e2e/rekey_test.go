package e2e

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/cli"
	"github.com/segfaultpw/orangebox/internal/client"
	"github.com/segfaultpw/orangebox/internal/daemon"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/keytest"
	"github.com/segfaultpw/orangebox/internal/leaktest"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
	"github.com/segfaultpw/orangebox/internal/verify"
)

// rootSystem lets orangebox rekey run in this process as if it were root,
// against a daemon running as this user: the daemon's account is this
// user, and files and signals are real. Nothing here needs systemd.
type rootSystem struct{}

var errNoSystemd = errors.New("systemd is not used in these tests")

func (rootSystem) Geteuid() int                             { return 0 }
func (rootSystem) LookupUser(string) (int, int, error)      { return os.Getuid(), os.Getgid(), nil }
func (rootSystem) AddToGroup(string, string) error          { return errNoSystemd }
func (rootSystem) Systemctl(...string) error                { return errNoSystemd }
func (rootSystem) SystemctlUser(string, ...string) error    { return errNoSystemd }
func (rootSystem) Fchown(f *os.File, uid, gid int) error    { return f.Chown(uid, gid) }
func (rootSystem) Signal(pid int, sig syscall.Signal) error { return syscall.Kill(pid, sig) }

var (
	recoveryCode = regexp.MustCompile(`obx1(-[A-Z2-7]{4})+`)
	beforeSeq    = regexp.MustCompile(`^New verification key\. Keep the old key too: it verifies entries before seq (\d+)\.\nGive verify every key you hold for this log, in any order\.\n`)
)

func (i *Instance) rekey() (code int, stdout, stderr string) {
	i.t.Helper()
	var out, errb bytes.Buffer
	code = cli.MainWith([]string{"rekey", "--config", i.ConfigPath, "--no-systemd"}, nil, &out, &errb, rootSystem{})
	return code, out.String(), errb.String()
}

func writeKeys(t *testing.T, dir string, keys ...seal.Key) string {
	t.Helper()
	var sb strings.Builder
	for _, code := range keytest.Codes(dir, keys...) {
		sb.WriteString(code + "\n")
	}
	path := filepath.Join(t.TempDir(), "keys")
	if err := os.WriteFile(path, []byte(sb.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestRekeyEndToEnd(t *testing.T) {
	i := Start(t)
	hook(t, i, "userpromptsubmit")
	hook(t, i, "pretooluse_bash")

	code, out, errs := i.rekey()
	if code != 0 || errs != "" {
		t.Fatalf("rekey: exit %d\nstdout:\n%s\nstderr:\n%s\ndaemon:\n%s", code, out, errs, i.Stderr())
	}
	m := beforeSeq.FindStringSubmatch(out)
	codes := recoveryCode.FindAllString(out, -1)
	if m == nil || len(codes) != 1 {
		t.Fatalf("rekey output:\n%s", out)
	}
	held, err := seal.DecodeRoot(codes[0])
	if err != nil || held.Chain != 1 {
		t.Fatalf("the printed key is of chain %d: %v", held.Chain, err)
	}
	next := held.Key
	if _, err := os.Lstat(filepath.Join(i.StateDir, daemon.RekeyPendingName)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("%s left in the state directory: %v", daemon.RekeyPendingName, err)
	}

	hook(t, i, "pretooluse_bash")
	hook(t, i, "stop")
	i.Stop()

	// Neither root key, nor the tag key of either, is in a file of the
	// state directory or in what the daemon wrote: the daemon never had
	// them.
	secrets := append(leaktest.Of("first", i.Root), leaktest.Of("new", next)...)
	found, err := leaktest.InDir(i.StateDir, secrets...)
	if err != nil {
		t.Fatal(err)
	}
	if found = append(found, leaktest.In("the daemon's stderr", []byte(i.Stderr()), secrets...)...); len(found) > 0 {
		t.Fatalf("key material that must stay with the owner:\n%s", strings.Join(found, "\n"))
	}

	var rekeys []uint64
	for _, r := range i.Log() {
		if r.Body.Kind == entry.KindRekey {
			rekeys = append(rekeys, r.Body.Seq)
		}
	}
	if len(rekeys) != 1 || m[1] != strconv.FormatUint(rekeys[0]+1, 10) {
		t.Fatalf("rekey entries %v; rekey said the old key verifies entries before seq %s", rekeys, m[1])
	}
	newFrom := rekeys[0] + 1

	both := i.CLI("verify", "--key-file", writeKeys(t, i.StateDir, i.Root, next))
	if both.Code != 0 || !strings.Contains(both.Stdout, "Signatures:  OK (") ||
		!strings.Contains(both.Stdout, fmt.Sprintf("Rekeys:      at seq %d\n", rekeys[0])) {
		t.Fatalf("verify with both keys: exit %d\n%s%s", both.Code, both.Stdout, both.Stderr)
	}

	old := i.CLI("verify", "--key-file", writeKeys(t, i.StateDir, i.Root))
	if old.Code != 1 || !strings.Contains(old.Stdout,
		fmt.Sprintf("entries %d to %d do not verify with any key given: either their key is missing, or they were altered.", newFrom, i.Log()[len(i.Log())-1].Body.Seq)) {
		t.Fatalf("verify with only the old key: exit %d\n%s%s", old.Code, old.Stdout, old.Stderr)
	}
	rep, err := verify.Run(verify.Options{Dir: i.StateDir, Roots: seal.Roots(i.Root)})
	if err != nil {
		t.Fatal(err)
	}
	if rep.OK() || rep.MACUncheckedFrom != newFrom || rep.BadMACCount != 0 || !rep.ChainOK {
		t.Fatalf("verify with only the old key: %+v", rep)
	}

	// The keys are matched to the chains, so their order does not matter.
	swapped := i.CLI("verify", "--key-file", writeKeys(t, i.StateDir, next, i.Root))
	if swapped.Code != 0 || !strings.Contains(swapped.Stdout, "Signatures:  OK (") ||
		!strings.Contains(swapped.Stdout, fmt.Sprintf("Key chains:  seq 1 to %d: verified\n             seq %d to ", rekeys[0], newFrom)) {
		t.Fatalf("verify with the new key first: exit %d\n%s%s", swapped.Code, swapped.Stdout, swapped.Stderr)
	}

	// The new key alone leaves only the old chain unchecked.
	onlyNew := i.CLI("verify", "--key-file", writeKeys(t, i.StateDir, next))
	if onlyNew.Code != 1 ||
		!strings.Contains(onlyNew.Stdout, fmt.Sprintf("entries 1 to %d do not verify with any key given: either their key is missing, or they were altered.\n", rekeys[0])) ||
		!strings.Contains(onlyNew.Stdout, fmt.Sprintf("Key chains:  seq 1 to %d: not verified by any key given\n             seq %d to ", rekeys[0], newFrom)) ||
		strings.Contains(onlyNew.Stdout, "the first at seq") || strings.Contains(onlyNew.Stdout, "matches nothing") {
		t.Fatalf("verify with only the new key: exit %d\n%s%s", onlyNew.Code, onlyNew.Stdout, onlyNew.Stderr)
	}
	rep, err = verify.Run(verify.Options{Dir: i.StateDir, Roots: seal.Roots(next)})
	if err != nil {
		t.Fatal(err)
	}
	if rep.OK() || rep.FirstSeq != 1 || rep.MACUncheckedFrom != 1 || rep.BadMACCount != 0 || len(rep.UnusedRoots) != 0 || len(rep.KeyChains) != 2 || rep.KeyChains[1].State != verify.ChainVerified {
		t.Fatalf("verify with only the new key: %+v", rep)
	}
}

// TestRekeyWhoseKeyIsLost: the daemon starts on a log that holds a rekey
// entry whose key is gone, as a crash with a lost temporary key file leaves
// it, goes on with the old key and says so. A later rekey works. With the
// two keys that are in force, in either order, every entry verifies, and
// verify warns with status 2 about the rekey that did not take effect.
func TestRekeyWhoseKeyIsLost(t *testing.T) {
	i := Start(t)
	hook(t, i, "userpromptsubmit")
	code, out, errs := i.rekey()
	if code != 0 {
		t.Fatalf("rekey: exit %d\n%s%s", code, out, errs)
	}
	i.Stop()
	var lost uint64
	recs := i.Log()
	for _, r := range recs {
		if r.Body.Kind == entry.KindRekey {
			lost = r.Body.Seq
		}
	}
	if lost == 0 {
		t.Fatal("no rekey entry")
	}
	// The log is cut after the rekey entry and the key file put back on the
	// old chain at that entry: the switch never reached the disk.
	// The new chain's own segment goes whole; the first ends with the
	// rekey entry.
	segs, err := filepath.Glob(filepath.Join(i.StateDir, "*.jsonl"))
	if err != nil || len(segs) != 2 {
		t.Fatalf("segments %v %v", segs, err)
	}
	slices.Sort(segs)
	if err := os.Remove(segs[1]); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(segs[0])
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(string(data), "\n")
	if err := os.WriteFile(segs[0], []byte(strings.Join(lines[:lost], "")), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := seal.SaveState(filepath.Join(i.StateDir, "seal.key"), seal.State{Seq: lost, Key: seal.At(i.Root, lost)}); err != nil {
		t.Fatal(err)
	}

	i.Restart()
	hook(t, i, "pretooluse_bash")
	code, out, errs = i.rekey()
	if code != 0 || errs != "" {
		t.Fatalf("second rekey: exit %d\n%s%s\ndaemon:\n%s", code, out, errs, i.Stderr())
	}
	codes := recoveryCode.FindAllString(out, -1)
	if len(codes) != 1 {
		t.Fatalf("rekey output:\n%s", out)
	}
	held, err := seal.DecodeRoot(codes[0])
	if err != nil || held.Chain != 1 {
		t.Fatalf("the printed key is of chain %d: %v", held.Chain, err)
	}
	next := held.Key
	hook(t, i, "stop")
	i.Stop()

	var second uint64
	for _, r := range i.Log() {
		if r.Body.Kind == entry.KindRekey {
			second = r.Body.Seq
		}
	}
	// The start that found the rekey without its key first wrote a segment
	// header, which says the first chain is still the one in force; the
	// daemon's start entry and its finding follow.
	if hdr := i.Log()[lost]; hdr.Body.Kind != entry.KindSegmentHeader || !strings.Contains(string(hdr.Body.Data), `"chain":{"ordinal":0,"start":1,"tag":"`) || strings.Contains(string(hdr.Body.Data), `"earlier"`) {
		t.Fatalf("entry %d after the lost rekey: %s %s", hdr.Body.Seq, hdr.Body.Kind, hdr.Body.Data)
	}
	for _, keys := range [][]seal.Key{{i.Root, next}, {next, i.Root}} {
		r := i.CLI("verify", "--key-file", writeKeys(t, i.StateDir, keys...))
		want := fmt.Sprintf("             the rekey at seq %d did not take effect; the previous key continued\n"+
			"             the daemon recorded this at seq %d\n"+
			"Key chains:  seq 1 to %d: verified\n"+
			"             seq %d to %d: verified with the previous key, the rekey at seq %d did not take effect\n",
			lost, lost+3, lost, lost+1, second, lost)
		if r.Code != 2 || !strings.Contains(r.Stdout, "Signatures:  OK (") || !strings.Contains(r.Stdout, want) ||
			!strings.Contains(r.Stdout, fmt.Sprintf("             seq %d to ", second+1)) {
			t.Fatalf("verify with the two keys held: exit %d\n%s%s", r.Code, r.Stdout, r.Stderr)
		}
	}
	rep, err := verify.Run(verify.Options{Dir: i.StateDir, Roots: seal.Roots(i.Root, next)})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK() || rep.MACUncheckedFrom != 0 || rep.RekeyNotInEffect != lost || len(rep.UnusedRoots) != 0 || len(rep.KeyChains) != 3 ||
		rep.KeyChains[1].State != verify.ChainContinued || rep.KeyChains[2].State != verify.ChainVerified {
		t.Fatalf("verify: %+v", rep)
	}
}

// TestDaemonStartsWithAnUnremovableTemporaryKeyFile: the temporary key
// file of an interrupted rekey cannot be removed, and orangeboxd starts and
// records all the same.
func TestDaemonStartsWithAnUnremovableTemporaryKeyFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: root removes files from a read-only directory")
	}
	i := Start(t)
	hook(t, i, "pretooluse_bash")
	i.Stop()
	recs := i.Log()
	other, err := seal.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	side := filepath.Join(i.StateDir, "seal.key.next")
	if err := seal.SaveState(side, seal.State{Seq: recs[len(recs)-1].Body.Seq + 2, Key: other}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(i.StateDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(i.StateDir, 0o750) })

	i.Restart()
	hook(t, i, "pretooluse_bash")
	i.Stop()
	if err := os.Chmod(i.StateDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(i.Stderr(), "open log:") {
		t.Fatalf("daemon: %s", i.Stderr())
	}
	found := false
	events := 0
	for _, r := range i.Log() {
		if r.Body.Kind == entry.KindEvent {
			events++
		}
		if r.Body.Kind == entry.KindFinding && strings.Contains(string(r.Body.Data), `"rule":"rekey-incomplete"`) &&
			strings.Contains(string(r.Body.Data), "seal.key.next could not be removed") && strings.Contains(string(r.Body.Data), "if this persists delete seal.key.next in the state directory by hand") {
			found = true
		}
	}
	if !found || events != 2 {
		t.Fatalf("finding about the temporary key file recorded: %v; events stored: %d, want 2", found, events)
	}
	if rep := i.Verify(); !rep.OK() || rep.MACUncheckedFrom != 0 {
		t.Fatalf("verify: %+v", rep)
	}
}

func TestRekeyNeedsTheRunningDaemon(t *testing.T) {
	i := Start(t)
	hook(t, i, "pretooluse_bash")
	i.Stop()
	code, out, errs := i.rekey()
	want := "orangebox: orangeboxd is not running, and a rekey needs it to seal the handover with the current key. " +
		"Start it with \"sudo systemctl start orangeboxd.service\" and run rekey again\n"
	if code != 1 || out != "" || errs != want {
		t.Fatalf("rekey with the daemon stopped: %d %q %q", code, out, errs)
	}
	if _, err := os.Lstat(filepath.Join(i.StateDir, daemon.RekeyPendingName)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("%s left behind: %v", daemon.RekeyPendingName, err)
	}
	rep := i.Verify()
	if !rep.OK() || len(rep.Rekeys) != 0 {
		t.Fatalf("verify: %+v", rep)
	}
}

// TestRekeyDuringAFlood: 256 local senders of the hooks' own uid write as
// fast as the daemon takes their events. Between orangebox rekey reading
// the log and the daemon taking the new chain, thousands of entries are
// written. The chain's tag does not depend on where the chain starts, so
// the rekey succeeds every time, and an agent cannot hold off key rotation
// by flooding. The log verifies with every key.
func TestRekeyDuringAFlood(t *testing.T) {
	if testing.Short() {
		t.Skip("floods the daemon for seconds; skipped under -short")
	}
	i := Start(t)
	small, err := os.ReadFile(filepath.Join(FixtureDir, "pretooluse_read.json"))
	if err != nil {
		t.Fatal(err)
	}
	var stop atomic.Bool
	var sent atomic.Int64
	var senders sync.WaitGroup
	for range 256 {
		senders.Go(func() {
			for !stop.Load() {
				if client.Send(i.Socket(), "claude-code", small, 2*time.Second) == nil {
					sent.Add(1)
				}
			}
		})
	}
	i.WaitFor("the flood to be flowing", func() bool { return sent.Load() >= 10000 })
	keys := []seal.Key{i.Root}
	var between []uint64
	for n := range 3 {
		_, before, err := store.Chains(i.StateDir)
		if err != nil {
			t.Fatal(err)
		}
		code, out, errs := i.rekey()
		codes := recoveryCode.FindAllString(out, -1)
		m := beforeSeq.FindStringSubmatch(out)
		if code != 0 || errs != "" || len(codes) != 1 || m == nil {
			stop.Store(true)
			senders.Wait()
			t.Fatalf("rekey %d during the flood: exit %d\nstdout:\n%s\nstderr:\n%s\ndaemon:\n%s", n+1, code, out, errs, i.Stderr())
		}
		held, err := seal.DecodeRoot(codes[0])
		if err != nil || held.Chain != uint32(len(keys)) {
			t.Fatalf("the printed key is of chain %d: %v", held.Chain, err)
		}
		next := held.Key
		keys = append(keys, next)
		start, err := strconv.ParseUint(m[1], 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		between = append(between, start-before)
	}
	stop.Store(true)
	senders.Wait()
	i.Stop()
	recs := i.Log()
	rekeys, rejected := 0, len(findingsOfRule(t, recs, daemon.RuleRekeyRejected))
	for _, r := range recs {
		if r.Body.Kind == entry.KindRekey {
			rekeys++
		}
	}
	t.Logf("256 senders, %d events acked, %d entries in the log; entries written between rekey reading the log and each new chain's start: %v; rekey-rejected findings: %d",
		sent.Load(), len(recs), between, rejected)
	if rekeys != 3 || rejected != 0 {
		t.Fatalf("%d rekey entries and %d rekey-rejected findings, want 3 and 0", rekeys, rejected)
	}
	rep, err := verify.Run(verify.Options{Dir: i.StateDir, Roots: seal.Roots(keys...)})
	if err != nil || !rep.OK() || len(rep.UnusedRoots) != 0 || rep.MACUncheckedFrom != 0 || len(rep.KeyChains) != 4 {
		t.Fatalf("verify with the four keys: OK %v, unused %v, unchecked from %d, %d chains, break %q, %v",
			rep.OK(), rep.UnusedRoots, rep.MACUncheckedFrom, len(rep.KeyChains), rep.ChainBreak, err)
	}
	res := i.CLI("verify", "--key-file", writeKeys(t, i.StateDir, keys[3], keys[0], keys[2], keys[1]))
	if res.Code != 0 || !strings.Contains(res.Stdout, "Signatures:  OK (") {
		t.Fatalf("verify: exit %d\n%s%s", res.Code, res.Stdout, res.Stderr)
	}
}
