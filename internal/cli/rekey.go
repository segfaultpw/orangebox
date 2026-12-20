package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"strings"
	"sync"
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

// verifyBothKeys ends every message of a handover rekey could not confirm.
const verifyBothKeys = `After orangeboxd restarts, "orangebox verify" with both keys shows whether the new key took effect.`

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
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		_, _ = fmt.Fprintln(stderr, notInitialized)
		return 1
	}
	d, err := openStateDir(dir)
	if err != nil {
		return fail(stderr, "cannot open the state directory: %s", plainError(err))
	}
	defer func() { _ = d.Close() }()
	switch found, err := d.exists(store.KeyFileName); {
	case err != nil:
		return fail(stderr, "cannot check for a key file in %s: %s", dir, rootCause(err))
	case !found:
		_, _ = fmt.Fprintln(stderr, notInitialized)
		return 1
	}
	pending := d.join(daemon.RekeyPendingName)
	switch found, err := d.exists(daemon.RekeyPendingName); {
	case err != nil:
		return fail(stderr, "cannot check for %s: %s", pending, rootCause(err))
	case found:
		return fail(stderr, "another rekey is in progress: %s exists. If no rekey is running, remove that file and run rekey again", pending)
	}
	pid, running, err := daemonRunning(sys, d, a.noSystemd)
	if err != nil {
		return fail(stderr, "cannot tell whether orangeboxd is running: %s", rootCause(err))
	}
	if !running {
		return fail(stderr, "orangeboxd is not running, and a rekey needs it to seal the handover with the current key. "+
			`Start it with "sudo systemctl start orangeboxd.service" and run rekey again`)
	}
	uid, gid, err := sys.LookupUser(daemonAccount)
	if err != nil {
		return fail(stderr, "%s", accountError(err))
	}
	// The log is read up to its end now, so the entries the handover writes
	// are the only ones read later.
	fl, err := followerAtEnd(d.readPath())
	if err != nil {
		return failRead(stderr, dir, err)
	}
	// The new chain's tag covers its ordinal and the seq it starts at. The
	// daemon decides the seq when it writes the rekey entry, so it is given
	// the tag for each of the next seqs the chain can start at.
	chains, lastSeq, err := store.Chains(d.readPath())
	if err != nil {
		return failRead(stderr, dir, err)
	}
	if len(chains) == 0 {
		return fail(stderr, "the log in %s does not name its key chains, so it cannot verify and a new key would not change that; "+
			"move the state directory aside and run orangebox init for a new log", dir)
	}
	// The new root key stays in this process: the daemon gets the seal
	// start state and the tags, the owner is shown the root once.
	next, err := seal.NewRoot()
	if err != nil {
		return fail(stderr, "cannot generate a key: %s", rootCause(err))
	}
	defer seal.Wipe(&next)
	offer := store.OfferChain(next, chains[len(chains)-1].Ordinal+1, lastSeq+2, store.OfferWindow).Encode()
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigs)
	created, err := writeOwned(sys, d, daemon.RekeyPendingName, func(f *os.File) error {
		_, err := f.WriteAt(offer, 0)
		return err
	}, int64(len(offer)), 0o600, uid, gid)
	clear(offer)
	if err != nil {
		return fail(stderr, "cannot write %s: %s; the old key is still in force", pending, keyFileCause(err))
	}
	p := pendingKey{d: d, created: created}

	if a.noSystemd {
		err = sys.Signal(pid, syscall.SIGHUP)
	} else {
		err = sys.Systemctl("reload", "orangeboxd.service")
	}
	if err != nil {
		// A reload that reports an error may still have reached the daemon,
		// so the key counts as withdrawn only if the file is still there.
		if code, done := p.withdraw(stderr, fmt.Sprintf("reloading orangeboxd failed: %s.", strings.TrimSuffix(rootCause(err), "."))); done {
			return code
		}
	} else if taken, interrupted := p.waitTaken(sigs); !taken {
		why := fmt.Sprintf("orangeboxd did not pick up the new key within %s.", rekeyWait)
		if interrupted {
			why = "interrupted; the new key was withdrawn."
		}
		if code, done := p.withdraw(stderr, why); done {
			return code
		}
	}
	return confirmRekey(fl, next, sigs, stdout, stderr)
}

// daemonRunning tells whether orangeboxd runs: systemd's view of the
// service, or without systemd, a process that holds the state lock, whose
// pid is then the one to signal.
func daemonRunning(sys System, d *stateDir, noSystemd bool) (pid int, running bool, err error) {
	if !noSystemd {
		return 0, sys.Systemctl("is-active", "--quiet", "orangeboxd.service") == nil, nil
	}
	pid, err = daemonPID(d)
	return pid, pid != 0, err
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

// pendingKey is the rekey.pending file this run created.
type pendingKey struct {
	d       *stateDir
	created fs.FileInfo
}

// waitTaken waits until the daemon has removed the pending key, rekeyWait
// at most, and stops early on an interrupt. The name no longer holding the
// file created here counts as taken: only the daemon's account can change
// it.
func (p pendingKey) waitTaken(sigs <-chan os.Signal) (taken, interrupted bool) {
	deadline := time.Now().Add(rekeyWait)
	for {
		if !p.d.holds(daemon.RekeyPendingName, p.created) {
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
func (p pendingKey) withdraw(stderr io.Writer, why string) (code int, done bool) {
	removed, err := p.d.removeIfHeld(daemon.RekeyPendingName, p.created)
	switch {
	case err != nil:
		return fail(stderr, "%s Cannot remove %s: %s. Remove it before orangeboxd is reloaded again; the old key is still in force.",
			why, p.d.join(daemon.RekeyPendingName), rootCause(err)), true
	case removed:
		return fail(stderr, "%s The old key is still in force.", why), true
	}
	return 0, false
}

// handover is what the log shows after the daemon took the key.
type handover struct {
	rekeySeq, nextSeq uint64
	// sealed is set once the entry at nextSeq is read; ok when the new key
	// seals it.
	sealed, ok bool
	rejected   string
	readErr    error
	// interrupted is set when a signal ended the wait before its time.
	interrupted bool
}

// confirmRekey reads the entries the daemon writes after taking the key
// and prints the key unless the log shows it was not used.
func confirmRekey(fl *follower, next seal.Key, sigs <-chan os.Signal, stdout, stderr io.Writer) int {
	h := watchHandover(fl, next, sigs)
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
	first += "\nGive verify every key you hold for this log, in any order."
	code := printKey(first+"\n\n"+keyBlock(next), stdout, stderr)
	var warning string
	switch {
	case h.readErr != nil:
		warning = fmt.Sprintf("cannot read the log to confirm the rekey: %s. Keep the key above: if the log shows a rekey entry, it verifies the entries after it.", rootCause(h.readErr))
	case h.sealed:
		return code
	case h.nextSeq != 0:
		waited := fmt.Sprintf("no entry under the new key appeared within %s to confirm it", rekeyWait)
		if h.interrupted {
			waited = "rekey was interrupted before an entry under the new key confirmed it"
		}
		warning = fmt.Sprintf("warning: orangeboxd recorded the rekey at seq %d, but %s. "+
			"Keep the key above: it verifies the entries from seq %d on.", h.rekeySeq, waited, h.nextSeq)
	default:
		waited := fmt.Sprintf("orangeboxd took the new key but recorded no rekey within %s.", rekeyWait)
		if h.interrupted {
			waited = "interrupted before the log showed whether orangeboxd recorded the rekey; it took the new key."
		}
		warning = waited + " Keep the key above anyway: " +
			"if the log later shows a rekey entry, it verifies the entries after it. Until then the old key is still in force."
	}
	warning += " " + verifyBothKeys
	return fail(stderr, "%s", warning)
}

// watchHandover reads the log for the handover, rekeyWait at most. The
// reads run on their own goroutine, so neither a read that does not return
// nor an interrupt holds the wait past that; it then returns what was seen
// so far, and the key is printed, because the daemon has taken it.
func watchHandover(fl *follower, next seal.Key, sigs <-chan os.Signal) handover {
	var (
		mu sync.Mutex
		h  handover
	)
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			err := fl.poll(func(rec store.Record, err error) bool {
				if err != nil {
					return true
				}
				mu.Lock()
				defer mu.Unlock()
				return h.observe(rec, next)
			})
			mu.Lock()
			h.readErr = err
			finished := err != nil || h.rejected != "" || h.sealed
			mu.Unlock()
			if finished {
				return
			}
			select {
			case <-stop:
				return
			case <-time.After(rekeyPoll):
			}
		}
	}()
	timer := time.NewTimer(rekeyWait)
	defer timer.Stop()
	interrupted := false
	select {
	case <-done:
	case <-timer.C:
	case <-sigs:
		interrupted = true
	}
	close(stop)
	mu.Lock()
	defer mu.Unlock()
	h.interrupted = interrupted
	return h
}

// observe takes one new entry and reports whether to read on.
func (h *handover) observe(rec store.Record, next seal.Key) bool {
	b := rec.Body
	switch {
	case h.nextSeq != 0:
		if b.Seq != h.nextSeq {
			return true
		}
		// The first entry of the new chain is sealed with the seal start
		// state of its root.
		h.sealed, h.ok = true, rec.Line.HashOK() && rec.Line.MACOK(seal.Start(next))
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
