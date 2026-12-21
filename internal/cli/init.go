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
	stateDirMode = 0o750
	// chainFileMode is that of the log's segments: the name of the first
	// chain is as public as the headers it goes into.
	chainFileMode = 0o640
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
Log out and back in so your user picks up the "` + daemonAccount + `" group, then run:
  orangebox status
Claude Code is recorded from its next session on. To record Codex,
Gemini CLI and OpenCode as well, run:
  sudo orangebox harness install
`

// keyBlock shows the root key k of the chain with ordinal chain.
func keyBlock(k seal.Key, chain uint32) string {
	return fmt.Sprintf(keyBlockText, seal.EncodeRoot(k, chain))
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
	var d *stateDir
	if _, err := os.Lstat(dir); !errors.Is(err, fs.ErrNotExist) {
		if d, err = openStateDir(dir); err != nil {
			return fail(stderr, "cannot prepare the state directory: %s", plainError(err))
		}
		defer func() { _ = d.Close() }()
		if code, ok := checkFresh(d, stderr); !ok {
			return code
		}
	}
	uid, gid, err := sys.LookupUser(daemonAccount)
	if err != nil {
		return fail(stderr, "%s", accountError(err))
	}
	if d == nil {
		// The parent of the state directory is root's, so creating it by
		// name is safe; everything after works on the opened directory.
		if err := os.Mkdir(dir, stateDirMode); err != nil {
			return fail(stderr, "cannot prepare the state directory: %s", plainError(err))
		}
		if d, err = openStateDir(dir); err != nil {
			return fail(stderr, "cannot prepare the state directory: %s", plainError(err))
		}
		defer func() { _ = d.Close() }()
	}
	if err := prepareStateDir(sys, d, uid, gid); err != nil {
		return fail(stderr, "cannot prepare the state directory: %s", plainError(err))
	}
	// The root key stays in this process: the owner is shown it once and
	// it is written nowhere. What goes to disk is the seal start state the
	// daemon seals the first entry with, and the public name of the first
	// chain, whose tag the daemon could not compute.
	root, err := seal.NewRoot()
	if err != nil {
		return fail(stderr, "cannot generate a key: %s", rootCause(err))
	}
	defer seal.Wipe(&root)
	chain := store.EncodeChain(store.InitialChain(root))
	named, err := writeOwned(sys, d, store.ChainFileName, func(f *os.File) error {
		_, err := f.WriteAt(chain, 0)
		return err
	}, int64(len(chain)), chainFileMode, uid, gid)
	if err != nil {
		return fail(stderr, "cannot write %s: %s; no key was created", d.join(store.ChainFileName), keyFileCause(err))
	}
	created, err := writeKeyFile(sys, d, store.KeyFileName, seal.State{Seq: 1, Key: seal.Start(root)}, uid, gid)
	if err != nil {
		_, _ = d.removeIfHeld(store.ChainFileName, named)
		return fail(stderr, "cannot write the key file %s: %s; no key was created", d.join(store.KeyFileName), keyFileCause(err))
	}
	// The key is printed before any step that depends on the rest of the
	// system, so a failure there cannot lose it. No daemon has read the key
	// file yet, so when the key cannot be printed it is withdrawn instead.
	if _, err := io.WriteString(stdout, keyBlock(root, 0)+initNextSteps); err != nil {
		_, _ = d.removeIfHeld(store.KeyFileName, created)
		_, _ = d.removeIfHeld(store.ChainFileName, named)
		return fail(stderr, "cannot print the key: %s; the key file was removed, run init again", rootCause(err))
	}
	return finishInit(a, sys, stdout, stderr)
}

// checkFresh refuses a state directory that already has a key, or a log
// whose key is missing: a fresh chain there would leave every old entry
// unverifiable and hide what removed the key.
func checkFresh(d *stateDir, stderr io.Writer) (int, bool) {
	switch found, err := d.exists(store.KeyFileName); {
	case err != nil:
		return fail(stderr, "cannot check for a key file in %s: %s", d.path, rootCause(err)), false
	case found:
		return fail(stderr, `already initialized; use "sudo orangebox rekey" to start a new key`), false
	}
	// A chain record without a key is what an init that was killed between
	// its two files leaves; it names a chain nobody holds the key of.
	if _, err := d.removeStale(store.ChainFileName); err != nil {
		return fail(stderr, "cannot remove %s, left by an earlier init: %s", d.join(store.ChainFileName), rootCause(err)), false
	}
	switch found, err := d.exists(store.NextKeyFileName); {
	case err != nil:
		return fail(stderr, "cannot check for %s: %s", d.join(store.NextKeyFileName), rootCause(err)), false
	case found:
		return fail(stderr, "%s exists, left by an interrupted rekey; do not run init over it", d.join(store.NextKeyFileName)), false
	}
	logDir, err := d.readPath()
	if err != nil {
		return fail(stderr, "cannot read %s: %s", d.path, rootCause(err)), false
	}
	segs, err := store.ListSegments(logDir)
	switch {
	case err != nil:
		return fail(stderr, "cannot read %s: %s", d.path, rootCause(err)), false
	case len(segs) > 0:
		return fail(stderr, "the log in %s exists but its key is missing; do not run init over it", d.path), false
	}
	return 0, true
}

// finishInit runs the steps after the key is printed. They do not depend on
// each other, so each runs even when one before it failed.
func finishInit(a adminFlags, sys System, stdout, stderr io.Writer) int {
	failed := false
	const keyStillValid = " The key printed above is still the valid key for this installation."
	step := func(what string, err error) {
		if err != nil {
			failed = true
			_, _ = fmt.Fprintf(stderr, "orangebox: %s failed: %s.%s\n", what, strings.TrimSuffix(rootCause(err), "."), keyStillValid)
		}
	}
	sudoUser := os.Getenv("SUDO_USER")
	if sudoUser == "root" {
		sudoUser = ""
	}
	if sudoUser == "" {
		text := "\nNo sudo user was found, so no account was added to group \"" + daemonAccount + "\". Add yours with:\n" +
			"  " + groupAddCommand("<user>") + "\n"
		if !a.noSystemd {
			text += "and enable the desktop notifier as that user with:\n" +
				"  systemctl --user enable --now " + notifyUnit + "\n"
		}
		_, _ = io.WriteString(stdout, text)
	} else {
		_, _, err := sys.LookupUser(sudoUser)
		var unknown user.UnknownUserError
		switch {
		case errors.As(err, &unknown):
			failed = true
			_, _ = fmt.Fprintf(stderr, "orangebox: the account %s does not exist, so it was not added to group %s; "+
				"add your own account with: %s.%s\n", clean(sudoUser), daemonAccount, groupAddCommand("<name>"), keyStillValid)
			// No notifier is enabled for an account that does not exist.
			sudoUser = ""
		case err != nil:
			step(fmt.Sprintf("looking up %s", clean(sudoUser)), err)
		default:
			step(fmt.Sprintf("adding %s to group %s", sudoUser, daemonAccount), sys.AddToGroup(sudoUser, daemonAccount))
		}
	}
	if a.noSystemd {
		as := sudoUser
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
		if sudoUser != "" {
			if err := sys.SystemctlUser(sudoUser, "enable", "--now", notifyUnit); err != nil {
				_, _ = fmt.Fprintf(stderr, "orangebox: warning: the desktop notifier was not enabled for %s: %s. "+
					"Findings are still recorded; enable it later as %s with: systemctl --user enable --now %s\n",
					sudoUser, strings.TrimSuffix(rootCause(err), "."), sudoUser, notifyUnit)
			}
		}
	}
	if failed {
		return 1
	}
	return 0
}

// prepareStateDir gives the opened state directory the owner and mode the
// daemon needs, through its descriptor, then checks both.
func prepareStateDir(sys System, d *stateDir, uid, gid int) error {
	if err := d.f.Chmod(stateDirMode); err != nil { //nolint:gosec // members of group orangebox read the log
		return err
	}
	if err := sys.Fchown(d.f, uid, gid); err != nil {
		return err
	}
	fi, err := d.f.Stat()
	if err != nil {
		return err
	}
	return checkInfo(d.path, fi, true, uid, gid, stateDirMode)
}

// accountError is the message for a failed lookup of the daemon's account.
func accountError(err error) string {
	var unknown user.UnknownUserError
	if errors.As(err, &unknown) {
		return fmt.Sprintf("user %q does not exist; install the orangebox package (or run sudo make install) first", daemonAccount)
	}
	return fmt.Sprintf("cannot look up user %q: %s", daemonAccount, rootCause(err))
}

// plainError is the message for err: the sentence of an error made here,
// or, for a system call error, the path and its innermost cause.
func plainError(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Path + ": " + rootCause(err)
	}
	return err.Error()
}

// keyFileCause is the message for a failed key file write whose path the
// caller already names: the check's own sentence, or the innermost cause of
// a system call error.
func keyFileCause(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return rootCause(err)
	}
	return err.Error()
}
