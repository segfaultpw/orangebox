package e2e

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/segfaultpw/orangebox/internal/cli"
	"github.com/segfaultpw/orangebox/internal/daemon"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/seal"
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
func (rootSystem) Chown(path string, uid, gid int) error    { return os.Chown(path, uid, gid) }
func (rootSystem) Signal(pid int, sig syscall.Signal) error { return syscall.Kill(pid, sig) }

var (
	recoveryCode = regexp.MustCompile(`obx1(-[A-Z2-7]{4})+`)
	beforeSeq    = regexp.MustCompile(`^New verification key\. Keep the old key too: it verifies entries before seq (\d+)\.\n`)
)

func (i *Instance) rekey() (code int, stdout, stderr string) {
	i.t.Helper()
	var out, errb bytes.Buffer
	code = cli.MainWith([]string{"rekey", "--config", i.ConfigPath, "--no-systemd"}, nil, &out, &errb, rootSystem{})
	return code, out.String(), errb.String()
}

func writeKeys(t *testing.T, keys ...seal.Key) string {
	t.Helper()
	var sb strings.Builder
	for _, k := range keys {
		sb.WriteString(seal.EncodeRoot(k) + "\n")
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
	next, err := seal.DecodeRoot(codes[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(i.StateDir, daemon.RekeyPendingName)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("%s left in the state directory: %v", daemon.RekeyPendingName, err)
	}

	hook(t, i, "pretooluse_bash")
	hook(t, i, "stop")
	i.Stop()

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

	both := i.CLI("verify", "--key-file", writeKeys(t, i.Root, next))
	if both.Code != 0 || !strings.Contains(both.Stdout, "Signatures:  OK (") ||
		!strings.Contains(both.Stdout, fmt.Sprintf("Rekeys:      at seq %d\n", rekeys[0])) {
		t.Fatalf("verify with both keys: exit %d\n%s%s", both.Code, both.Stdout, both.Stderr)
	}

	old := i.CLI("verify", "--key-file", writeKeys(t, i.Root))
	if old.Code != 1 || !strings.Contains(old.Stdout,
		fmt.Sprintf("signatures from seq %d on could not be checked: the log was rekeyed and a key is missing", newFrom)) {
		t.Fatalf("verify with only the old key: exit %d\n%s%s", old.Code, old.Stdout, old.Stderr)
	}
	rep, err := verify.Run(verify.Options{Dir: i.StateDir, Roots: []seal.Key{i.Root}})
	if err != nil {
		t.Fatal(err)
	}
	if rep.MACUncheckedFrom != newFrom || rep.BadMACCount != 0 || !rep.ChainOK {
		t.Fatalf("verify with only the old key: %+v", rep)
	}

	onlyNew := i.CLI("verify", "--key-file", writeKeys(t, next))
	if onlyNew.Code != 1 || !strings.Contains(onlyNew.Stdout, "the first at seq 1\n") {
		t.Fatalf("verify with only the new key: exit %d\n%s%s", onlyNew.Code, onlyNew.Stdout, onlyNew.Stderr)
	}
	rep, err = verify.Run(verify.Options{Dir: i.StateDir, Roots: []seal.Key{next}})
	if err != nil {
		t.Fatal(err)
	}
	if rep.FirstSeq != 1 || rep.MACBadSeq != 1 {
		t.Fatalf("verify with only the new key: %+v", rep)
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
