package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/segfaultpw/orangebox/internal/daemon"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
)

// rekeyWait is how long rekey waits for the daemon to take the new key,
// and then again for the log to show the handover. Tests shorten it.
var rekeyWait = 5 * time.Second

const rekeyPoll = 10 * time.Millisecond

func runRekey(args []string, sys System, stdout, stderr io.Writer) int {
	a, code, ok := parseAdmin("rekey", args, stderr)
	if !ok {
		return code
	}
	if sys.Geteuid() != 0 {
		_, _ = fmt.Fprintln(stderr, "orangebox rekey must run as root: sudo orangebox rekey")
		return 1
	}
	dir, err := a.dir()
	if err != nil {
		return fail(stderr, "%v", err)
	}
	switch found, err := exists(filepath.Join(dir, store.KeyFileName)); {
	case err != nil:
		return fail(stderr, "cannot check for a key file in %s: %s", dir, rootCause(err))
	case !found:
		_, _ = fmt.Fprintln(stderr, notInitialized)
		return 1
	}
	pending := filepath.Join(dir, daemon.RekeyPendingName)
	switch found, err := exists(pending); {
	case err != nil:
		return fail(stderr, "cannot check for %s: %s", pending, rootCause(err))
	case found:
		return fail(stderr, "another rekey is in progress: %s exists. If no rekey is running, remove that file and run rekey again", pending)
	}
	pid, err := daemonPID(dir)
	if err != nil {
		return fail(stderr, "cannot tell whether orangeboxd is running: %s", rootCause(err))
	}
	if pid == 0 {
		return fail(stderr, "orangeboxd is not running, and a rekey needs it to seal the handover with the current key. "+
			`Start it with "sudo systemctl start orangeboxd.service" and run rekey again`)
	}
	uid, gid, err := sys.LookupUser(daemonAccount)
	if err != nil {
		return fail(stderr, "%s", accountError(err))
	}
	// The log is read up to its end now, so the entries the handover writes
	// are the only ones read later.
	fl, err := followerAtEnd(dir)
	if err != nil {
		return failRead(stderr, dir, err)
	}
	next, err := seal.NewRoot()
	if err != nil {
		return fail(stderr, "cannot generate a key: %s", rootCause(err))
	}
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigs)
	if err := writeKeyFile(sys, pending, seal.State{Seq: 1, Key: next}, uid, gid); err != nil {
		return fail(stderr, "cannot write %s: %s; the old key is still in force", pending, keyFileCause(err))
	}

	if a.noSystemd {
		err = sys.Signal(pid, syscall.SIGHUP)
	} else {
		err = sys.Systemctl("reload", "orangeboxd.service")
	}
	if err != nil {
		// A reload that reports an error may still have reached the daemon,
		// so the key counts as withdrawn only if the file is still there.
		if code, done := withdraw(pending, stderr, fmt.Sprintf("reloading orangeboxd failed: %s.", strings.TrimSuffix(rootCause(err), "."))); done {
			return code
		}
	} else if taken, interrupted := waitTaken(pending, sigs); !taken {
		why := fmt.Sprintf("orangeboxd did not pick up the new key within %s.", rekeyWait)
		if interrupted {
			why = "interrupted; the new key was withdrawn."
		}
		if code, done := withdraw(pending, stderr, why); done {
			return code
		}
	}
	return confirmRekey(fl, next, stdout, stderr)
}

// followerAtEnd returns a follower that has read the log up to its end.
func followerAtEnd(dir string) (*follower, error) {
	segs, err := store.ListSegments(dir)
	if err != nil {
		return nil, err
	}
	fl := &follower{dir: dir, warn: io.Discard}
	if len(segs) > 0 {
		fl.cur = segs[len(segs)-1]
	}
	if err := fl.poll(func(store.Record, error) bool { return true }); err != nil {
		return nil, err
	}
	return fl, nil
}

// waitTaken waits until the daemon has removed the pending key, rekeyWait
// at most, and stops early on an interrupt.
func waitTaken(pending string, sigs <-chan os.Signal) (taken, interrupted bool) {
	deadline := time.Now().Add(rekeyWait)
	for {
		if _, err := os.Lstat(pending); errors.Is(err, fs.ErrNotExist) {
			return true, false
		}
		select {
		case <-sigs:
			return false, true
		default:
		}
		if time.Now().After(deadline) {
			return false, false
		}
		time.Sleep(rekeyPoll)
	}
}

// withdraw removes the pending key so the daemon never uses it. The daemon
// takes a key by removing the same file, so when it is already gone the
// daemon has it and done is false: the caller must go on and print it.
func withdraw(pending string, stderr io.Writer, why string) (code int, done bool) {
	err := os.Remove(pending)
	switch {
	case err == nil:
		return fail(stderr, "%s The old key is still in force.", why), true
	case errors.Is(err, fs.ErrNotExist):
		return 0, false
	}
	return fail(stderr, "%s Cannot remove %s: %s. Remove it before orangeboxd is reloaded again; the old key is still in force.",
		why, pending, rootCause(err)), true
}

// handover is what the log shows after the daemon took the key.
type handover struct {
	rekeySeq, nextSeq uint64
	// sealed is set once the entry at nextSeq is read; ok when the new key
	// seals it.
	sealed, ok bool
	rejected   string
	readErr    error
}

// confirmRekey reads the entries the daemon writes after taking the key
// and prints the key unless the log shows it was not used.
func confirmRekey(fl *follower, next seal.Key, stdout, stderr io.Writer) int {
	var h handover
	deadline := time.Now().Add(rekeyWait)
	for {
		h.readErr = fl.poll(func(rec store.Record, err error) bool {
			if err != nil {
				return true
			}
			return h.observe(rec, next)
		})
		if h.readErr != nil || h.rejected != "" || h.sealed || time.Now().After(deadline) {
			break
		}
		time.Sleep(rekeyPoll)
	}
	switch {
	case h.rejected != "":
		return fail(stderr, "orangeboxd rejected the new key: %s", h.rejected)
	case h.sealed && !h.ok:
		return fail(stderr, "the chain that starts at seq %d is not sealed with the new key, so the key was not printed; run orangebox verify", h.nextSeq)
	}
	first := "New verification key. Keep the old key too."
	if h.nextSeq != 0 {
		first = fmt.Sprintf("New verification key. Keep the old key too: it verifies entries before seq %d.", h.nextSeq)
	}
	code := printKey(first+"\n\n"+keyBlock(next), stdout, stderr)
	var warning string
	switch {
	case h.readErr != nil:
		warning = fmt.Sprintf("cannot read the log to confirm the rekey: %s. Keep the key above: if the log shows a rekey entry, it verifies the entries after it.", rootCause(h.readErr))
	case h.sealed:
		return code
	case h.nextSeq != 0:
		warning = fmt.Sprintf("warning: orangeboxd recorded the rekey at seq %d, but no entry under the new key appeared within %s to confirm it. "+
			"Keep the key above: it verifies the entries from seq %d on.", h.rekeySeq, rekeyWait, h.nextSeq)
	default:
		warning = fmt.Sprintf("orangeboxd took the new key but recorded no rekey within %s. Keep the key above anyway: "+
			"if the log later shows a rekey entry, it verifies the entries after it. Until then the old key is still in force.", rekeyWait)
	}
	return fail(stderr, "%s", warning)
}

// observe takes one new entry and reports whether to read on.
func (h *handover) observe(rec store.Record, next seal.Key) bool {
	b := rec.Body
	switch {
	case h.nextSeq != 0:
		if b.Seq != h.nextSeq {
			return true
		}
		h.sealed, h.ok = true, rec.Line.HashOK() && rec.Line.MACOK(next)
		return false
	case b.Kind == entry.KindRekey:
		var data struct {
			NextSeq uint64 `json:"next_seq"`
		}
		if json.Unmarshal(b.Data, &data) == nil && data.NextSeq == b.Seq+1 {
			h.rekeySeq, h.nextSeq = b.Seq, data.NextSeq
		}
	case b.Kind == entry.KindFinding:
		if f, err := decodeFinding(b); err == nil && f.Rule == daemon.RuleRekeyRejected {
			h.rejected = clean(f.Message)
			return false
		}
	}
	return true
}

// printKey writes a key the daemon may be using. It must not be lost, so
// when standard output fails it goes to standard error.
func printKey(text string, stdout, stderr io.Writer) int {
	_, err := io.WriteString(stdout, text)
	if err == nil {
		return 0
	}
	_, _ = fmt.Fprintf(stderr, "orangebox: cannot print to standard output (%s); the new key follows here:\n%s", rootCause(err), text)
	return 1
}
