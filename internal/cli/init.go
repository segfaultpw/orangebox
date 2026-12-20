package cli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strings"

	"github.com/segfaultpw/orangebox/internal/config"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
)

const (
	// daemonAccount is the user and group orangeboxd runs as.
	daemonAccount = "orangebox"
	stateDirMode  = 0o750
	notifyUnit    = "orangebox-notify.service"
)

// daemonUnits are enabled and started in this order: the sockets first,
// so the service finds them when it starts.
var daemonUnits = []string{"orangeboxd.socket", "orangeboxd-alerts.socket", "orangeboxd.service"}

const keyBlockText = `orangebox verification key (shown once, never stored on this machine):

  %s

Store it somewhere off this machine: a password manager or your phone.
You need it for "orangebox verify". Without it, tampering by a process
with root cannot be detected. If you lose it, run "sudo orangebox rekey".
`

const initNextSteps = `
Log out and back in so your user picks up the "orangebox" group, then run:
  orangebox status
`

func keyBlock(k seal.Key) string {
	return fmt.Sprintf(keyBlockText, seal.EncodeRoot(k))
}

// adminFlags are the flags init and rekey take.
type adminFlags struct {
	config, stateDir string
	noSystemd        bool
}

func parseAdmin(name string, args []string, stderr io.Writer) (adminFlags, int, bool) {
	var a adminFlags
	fs := newFlagSet(name, stderr)
	fs.StringVar(&a.config, "config", config.DefaultPath, "configuration file")
	fs.StringVar(&a.stateDir, "state-dir", "", "state directory (default: state_dir from the configuration)")
	fs.BoolVar(&a.noSystemd, "no-systemd", false, "do not call systemctl, for containers and systems without systemd")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return a, usageStatus(err, 2), false
	}
	if len(pos) > 0 {
		_, _ = fmt.Fprintf(stderr, "orangebox %s: unexpected argument %q\n", name, pos[0])
		return a, 2, false
	}
	return a, 0, true
}

// dir settles the state directory.
func (a adminFlags) dir() (string, error) {
	if a.stateDir != "" {
		return filepath.Abs(a.stateDir)
	}
	c := common{config: a.config}
	_, dir, err := c.load()
	return dir, err
}

func runInit(args []string, sys System, stdout, stderr io.Writer) int {
	a, code, ok := parseAdmin("init", args, stderr)
	if !ok {
		return code
	}
	if sys.Geteuid() != 0 {
		_, _ = fmt.Fprintln(stderr, "orangebox init must run as root: sudo orangebox init")
		return 1
	}
	dir, err := a.dir()
	if err != nil {
		return fail(stderr, "%v", err)
	}
	keyPath := filepath.Join(dir, store.KeyFileName)
	switch found, err := exists(keyPath); {
	case err != nil:
		return fail(stderr, "cannot check for a key file in %s: %s", dir, rootCause(err))
	case found:
		return fail(stderr, `already initialized; use "sudo orangebox rekey" to start a new key`)
	}
	// A log whose key file is gone must not get a fresh chain: the new key
	// would leave every old entry unverifiable and hide what removed the key.
	segs, err := store.ListSegments(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return fail(stderr, "cannot read %s: %s", dir, rootCause(err))
	case len(segs) > 0:
		return fail(stderr, "the log in %s exists but its key is missing; do not run init over it", dir)
	}
	uid, gid, err := sys.LookupUser(daemonAccount)
	if err != nil {
		return fail(stderr, "%s", accountError(err))
	}
	if err := prepareStateDir(sys, dir, uid, gid); err != nil {
		return fail(stderr, "cannot prepare the state directory: %v", err)
	}
	root, err := seal.NewRoot()
	if err != nil {
		return fail(stderr, "cannot generate a key: %s", rootCause(err))
	}
	if err := writeKeyFile(sys, keyPath, seal.State{Seq: 1, Key: root}, uid, gid); err != nil {
		return fail(stderr, "cannot write the key file %s: %s; no key was created", keyPath, keyFileCause(err))
	}
	// The key is printed before any step that depends on the rest of the
	// system, so a failure there cannot lose it.
	if _, err := io.WriteString(stdout, keyBlock(root)+initNextSteps); err != nil {
		_ = os.Remove(keyPath)
		return fail(stderr, "cannot print the key: %s; the key file was removed, run init again", rootCause(err))
	}
	return finishInit(a, sys, stdout, stderr)
}

// finishInit runs the steps after the key is printed. They do not depend on
// each other, so each runs even when one before it failed.
func finishInit(a adminFlags, sys System, stdout, stderr io.Writer) int {
	failed := false
	step := func(what string, err error) {
		if err != nil {
			failed = true
			_, _ = fmt.Fprintf(stderr, "orangebox: %s failed: %s. The key printed above is still the valid key for this installation.\n", what, rootCause(err))
		}
	}
	user := os.Getenv("SUDO_USER")
	if user == "root" {
		user = ""
	}
	if user == "" {
		text := "\nNo sudo user was found, so no account was added to group \"orangebox\". Add yours with:\n" +
			"  sudo usermod -aG orangebox <user>\n"
		if !a.noSystemd {
			text += "and enable the desktop notifier as that user with:\n" +
				"  systemctl --user enable --now " + notifyUnit + "\n"
		}
		_, _ = io.WriteString(stdout, text)
	} else {
		_, _, err := sys.LookupUser(user)
		if err == nil {
			err = sys.AddToGroup(user, daemonAccount)
		}
		step(fmt.Sprintf("adding %s to group %s", user, daemonAccount), err)
	}
	if a.noSystemd {
		as := user
		if as == "" {
			as = "your user"
		}
		_, _ = fmt.Fprintf(stdout, "\nNo units were enabled (--no-systemd). Start them with:\n"+
			"  systemctl enable --now %s\n"+
			"  systemctl --user enable --now %s   (as %s)\n"+
			"or, without systemd, run orangeboxd as user %s.\n",
			strings.Join(daemonUnits, " "), notifyUnit, as, daemonAccount)
	} else {
		step("enabling and starting "+strings.Join(daemonUnits, " "),
			sys.Systemctl(append([]string{"enable", "--now"}, daemonUnits...)...))
		if user != "" {
			if err := sys.SystemctlUser(user, "enable", "--now", notifyUnit); err != nil {
				_, _ = fmt.Fprintf(stderr, "orangebox: warning: the desktop notifier was not enabled for %s: %s. "+
					"Findings are still recorded; enable it later as %s with: systemctl --user enable --now %s\n",
					user, rootCause(err), user, notifyUnit)
			}
		}
	}
	if failed {
		return 1
	}
	return 0
}

// prepareStateDir creates the state directory if needed and gives it the
// owner and mode the daemon needs, then checks both.
func prepareStateDir(sys System, dir string, uid, gid int) error {
	fi, err := os.Lstat(dir)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := os.Mkdir(dir, stateDirMode); err != nil {
			return fmt.Errorf("%s: %s", dir, rootCause(err))
		}
	case err != nil:
		return fmt.Errorf("%s: %s", dir, rootCause(err))
	case !fi.IsDir():
		return fmt.Errorf("%s is not a directory", dir)
	}
	// Mkdir's mode is narrowed by the umask, and an existing directory may
	// have any mode.
	if err := os.Chmod(dir, stateDirMode); err != nil { //nolint:gosec // members of group orangebox read the log
		return fmt.Errorf("%s: %s", dir, rootCause(err))
	}
	if err := sys.Chown(dir, uid, gid); err != nil {
		return fmt.Errorf("%s: %s", dir, rootCause(err))
	}
	return checkOwned(dir, true, uid, gid, stateDirMode)
}

// accountError is the message for a failed lookup of the daemon's account.
func accountError(err error) string {
	var unknown user.UnknownUserError
	if errors.As(err, &unknown) {
		return fmt.Sprintf("user %q does not exist; install the orangebox package (or run sudo make install) first", daemonAccount)
	}
	return fmt.Sprintf("cannot look up user %q: %s", daemonAccount, rootCause(err))
}

// keyFileCause is the message for a failed key file write: the check's own
// sentence, or the innermost cause of a system error.
func keyFileCause(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return rootCause(err)
	}
	return err.Error()
}
