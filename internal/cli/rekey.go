package cli

import (
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/segfaultpw/orangebox/internal/daemon"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
)

// rekeyWait is how long rekey waits for the daemon to take the new key,
// and then again for the log to show the handover. Tests shorten it.
var rekeyWait = 5 * time.Second

const rekeyPoll = 10 * time.Millisecond

// verifyBothKeys ends the message of a handover that the log shows begun
// and rekey could not confirm.
const verifyBothKeys = `After orangeboxd restarts, "orangebox verify" with both keys shows whether the new key took effect.`

// unconfirmedKey ends the message of a rekey that saw neither a handover
// nor a rejection, which leaves open whether the key printed is in force.
const unconfirmedKey = "The key above is in force only if a later orangebox verify accepts it: " +
	`put every key you hold for this log in a file, this one included, and run "orangebox verify --key-file <file>".`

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
	switch left, err := d.lstat(daemon.RekeyPendingName); {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return fail(stderr, "cannot check for %s: %s", pending, rootCause(err))
	default:
		// A rekey waits a few seconds for the daemon. A file older than the
		// daemon would still accept was left by a rekey that was killed:
		// nobody was shown its key, and it holds a seal start state that
		// should not lie on disk.
		age := time.Since(time.Unix(left.Mtim.Unix()))
		if left.Mode&unix.S_IFMT == unix.S_IFDIR || age <= daemon.RekeyPendingMaxAge {
			return fail(stderr, "another rekey is in progress: %s exists. If no rekey is running, run rekey again in %s: it then replaces the file",
				pending, daemon.RekeyPendingMaxAge)
		}
		removed, err := d.removeIfSame(daemon.RekeyPendingName, left)
		if err != nil {
			return fail(stderr, "%s was left by a rekey that did not finish, %s ago, and cannot be removed: %s", pending, age.Round(time.Second), rootCause(err))
		}
		if removed {
			_, _ = fmt.Fprintf(stderr, "orangebox: removed %s, left %s ago by a rekey that did not finish; its key was shown to nobody and was not used\n",
				pending, age.Round(time.Second))
		}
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
	logDir, err := d.readPath()
	if err != nil {
		return failRead(stderr, dir, err)
	}
	fl, err := followerAtEnd(logDir)
	if err != nil {
		return failRead(stderr, dir, err)
	}
	// The new chain's tag covers its ordinal, which is settled now: the one
	// after the chain the log is in.
	chains, lastSeq, err := store.Chains(logDir)
	if err != nil {
		return failRead(stderr, dir, err)
	}
	if len(chains) == 0 {
		return fail(stderr, "the log in %s does not name its key chains, so it cannot verify and a new key would not change that; "+
			"move the state directory aside and run orangebox init for a new log", dir)
	}
	ordinal := chains[len(chains)-1].Ordinal + 1
	if ordinal > math.MaxUint32 {
		return fail(stderr, "the log in %s is in key chain %d, and a recovery code cannot name a chain past %d; "+
			"move the state directory aside and run orangebox init for a new log", dir, ordinal-1, uint32(math.MaxUint32))
	}
	// The new root key stays in this process: the daemon gets the seal
	// start state and the tag, the owner is shown the root once.
	next, err := seal.NewRoot()
	if err != nil {
		return fail(stderr, "cannot generate a key: %s", rootCause(err))
	}
	defer seal.Wipe(&next)
	want := store.OfferChain(next, ordinal)
	offer := want.Encode()
	want.Start = seal.Key{}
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
	return confirmRekey(fl, lastSeq, next, want, sigs, stdout, stderr)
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

// followerAtEnd returns a follower placed at the end of the log, so that
// it yields only the entries written from now on. It is placed there
// without reading the log: a log that is being flooded grows while it is
// read, and a rekey that had to read up to its end first might never start.
func followerAtEnd(dir string) (*follower, error) {
	segs, err := store.ListSegments(dir)
	if err != nil {
		return nil, err
	}
	fl := &follower{dir: dir, warn: io.Discard}
	if len(segs) == 0 {
		return fl, nil
	}
	fl.cur = segs[len(segs)-1]
	if fl.pos, err = store.EndOf(dir, fl.cur.Name); err != nil {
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
	// misnamed says how the log names the new chain otherwise than the
	// new key does.
	misnamed string
	rejected string
	readErr  error
	// interrupted is set when a signal ended the wait before its time.
	interrupted bool
}

// confirmRekey reads the entries the daemon writes after taking the key
// and prints the key unless the log shows it was not used.
func confirmRekey(fl *follower, lastSeq uint64, next seal.Key, want store.ChainOffer, sigs <-chan os.Signal, stdout, stderr io.Writer) int {
	h := watchHandover(fl, lastSeq, next, want, sigs)
	switch {
	case h.rejected != "":
		return fail(stderr, "orangeboxd rejected the new key: %s", h.rejected)
	case h.misnamed != "":
		return fail(stderr, "%s, which is not what this rekey handed over, so the key was not printed. "+
			"The log does not verify from seq %d on; run orangebox verify, and find out what changed %s on its way to orangeboxd",
			h.misnamed, h.nextSeq, daemon.RekeyPendingName)
	case h.sealed && !h.ok:
		return fail(stderr, "the chain that starts at seq %d is not sealed with the new key, so the key was not printed; run orangebox verify", h.nextSeq)
	}
	first := "New verification key. Keep the old key too."
	if h.nextSeq != 0 {
		first = fmt.Sprintf("New verification key. Keep the old key too: it verifies entries before seq %d.", h.nextSeq)
	}
	first += "\nGive verify every key you hold for this log, in any order."
	chain := uint32(want.Ordinal) //nolint:gosec // runRekey refuses an ordinal past 32 bits
	code := printKey(first+"\n\n"+keyBlock(next, chain), stdout, stderr)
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
		// All that is known is that the offer left its file: the daemon may
		// have used it, rejected it, or been handed a changed one.
		warning = fmt.Sprintf("orangeboxd was signalled and the key offer was removed, but within %s the log showed no rekey entry, "+
			"no entry sealed with the new key and no rejection of it.", rekeyWait)
		if h.interrupted {
			warning = "interrupted before the log showed a rekey entry, an entry sealed with the new key or a rejection of it; " +
				"orangeboxd was signalled and the key offer was removed."
		}
		return fail(stderr, "%s %s", warning, unconfirmedKey)
	}
	warning += " " + verifyBothKeys
	return fail(stderr, "%s", warning)
}

// watchHandover reads the log for the handover, rekeyWait at most. The
// reads run on their own goroutines, so neither a read that does not return
// nor an interrupt holds the wait past that; it then returns what was seen
// so far, and the key is printed, because the daemon has taken it.
//
// The handover is looked for in two ways. One follows the log entry by
// entry, which also finds a finding that the key was rejected. The other
// looks only at where a new chain begins: the first entry of each segment
// that was started since. A log that is written faster than it can be
// followed would otherwise keep the handover out of sight, and whoever
// floods the daemon could make every rekey end without its confirmation.
// Each way retries after a read error, and the wait ends early for errors
// only while both fail: one that fails may pass again, and the other may
// still see the handover. lastSeq is the seq the log ended with when rekey
// began.
func watchHandover(fl *follower, lastSeq uint64, next seal.Key, want store.ChainOffer, sigs <-chan os.Signal) handover {
	var (
		mu sync.Mutex
		h  handover
		// errs holds the error of the last read of each way, nil once one
		// succeeds.
		errs [2]error
	)
	stop := make(chan struct{})
	done := make(chan struct{})
	var once sync.Once
	settled := func() bool { return h.rejected != "" || h.sealed || h.misnamed != "" }
	stopped := func() bool {
		select {
		case <-stop:
			return true
		default:
			return false
		}
	}
	// loop runs step every rekeyPoll until the handover is settled or both
	// ways fail.
	loop := func(way int, step func() error) {
		for {
			err := step()
			mu.Lock()
			errs[way] = err
			end := settled() || (errs[0] != nil && errs[1] != nil)
			mu.Unlock()
			if end {
				once.Do(func() { close(done) })
				return
			}
			select {
			case <-stop:
				return
			case <-time.After(rekeyPoll):
			}
		}
	}
	go loop(0, func() error {
		return fl.poll(func(rec store.Record, err error) bool {
			if stopped() {
				return false
			}
			if err != nil {
				return true
			}
			mu.Lock()
			defer mu.Unlock()
			return !settled() && h.observe(rec, next, want)
		})
	})
	seen := map[string]bool{}
	go loop(1, func() error {
		pair, found, err := chainStart(fl.dir, lastSeq, next, seen)
		if err != nil || !found {
			return err
		}
		mu.Lock()
		defer mu.Unlock()
		if !settled() && h.observe(pair[0], next, want) {
			h.observe(pair[1], next, want)
		}
		return nil
	})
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
	if !settled() {
		h.readErr = cmp.Or(errs[0], errs[1])
	}
	return h
}

// chainStart looks for the start of the chain of next among the segments
// that begin after lastSeq+1, the earliest seq a new chain can have: a new
// chain begins with the header of a segment of its own, sealed with the
// chain's seal start state, and the rekey entry is the last entry of the
// segment before it. It returns the two entries, the rekey entry first.
// seen holds the segments that were read and are not it; one that could
// not be read is not in it, and is read again on the next call.
func chainStart(dir string, lastSeq uint64, next seal.Key, seen map[string]bool) (pair [2]store.Record, found bool, err error) {
	segs, err := store.ListSegments(dir)
	if err != nil {
		return pair, false, err
	}
	for i, sg := range segs {
		if i == 0 || sg.First < lastSeq+2 || seen[sg.Name] {
			continue
		}
		var first store.Record
		got := false
		if _, err := store.ReadSegment(dir, sg.Name, store.SegmentPos{}, func(rec store.Record, rerr error) bool {
			first, got = rec, rerr == nil
			return false
		}); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return pair, false, err
		}
		if !got {
			// Still empty: its first line is being written.
			continue
		}
		if first.Body.Kind != entry.KindSegmentHeader || !first.Line.HashOK() || !first.Line.MACOK(seal.Start(next)) {
			seen[sg.Name] = true
			continue
		}
		rekey, ok, err := store.LastEntry(dir, segs[i-1].Name)
		if errors.Is(err, fs.ErrNotExist) {
			// Retention removed it since the listing; the next listing
			// shows what is before the segment now.
			continue
		}
		if err != nil {
			return pair, false, err
		}
		seen[sg.Name] = true
		if !ok || rekey.Body.Kind != entry.KindRekey || rekey.Body.Seq+1 != first.Body.Seq {
			// Not a handover as the store writes one; following the log
			// entry by entry is left to tell what it is.
			continue
		}
		return [2]store.Record{rekey, first}, true, nil
	}
	return pair, false, nil
}

// observe takes one new entry and reports whether to read on.
//
// The key is only printed for a chain the log names as this rekey made it:
// the rekey entry, and the segment header the chain begins with, must give
// it the ordinal and the tag of the offer and the seq after the rekey entry
// as its start. A handover file that was changed on its way would
// otherwise yield a printed key and a log that fails at the next verify.
func (h *handover) observe(rec store.Record, next seal.Key, want store.ChainOffer) bool {
	b := rec.Body
	named := func(what string, c *store.ChainRef) bool {
		switch {
		case c == nil:
			h.misnamed = fmt.Sprintf("the %s at seq %d names no key chain", what, b.Seq)
		case c.Ordinal != want.Ordinal || c.Start != h.nextSeq:
			h.misnamed = fmt.Sprintf("the %s at seq %d names key chain %d starting at seq %d, and the new key is that of chain %d starting at seq %d",
				what, b.Seq, c.Ordinal, c.Start, want.Ordinal, h.nextSeq)
		case c.Tag != want.Tag:
			h.misnamed = fmt.Sprintf("the %s at seq %d gives key chain %d a tag that does not come from the new key", what, b.Seq, c.Ordinal)
		}
		return h.misnamed == ""
	}
	switch {
	case h.nextSeq != 0:
		if b.Seq != h.nextSeq {
			return true
		}
		// The first entry of the new chain is sealed with the seal start
		// state of its root.
		h.sealed, h.ok = true, rec.Line.HashOK() && rec.Line.MACOK(seal.Start(next))
		if h.ok && b.Kind == entry.KindSegmentHeader {
			if hdr, err := store.ParseSegmentHeader(b.Data); err != nil {
				h.misnamed = fmt.Sprintf("the segment header at seq %d cannot be read", b.Seq)
			} else {
				named("segment header", hdr.Chain)
			}
		}
		return false
	case b.Kind == entry.KindRekey:
		if data, err := store.ParseRekey(b.Data); err == nil && data.NextSeq == b.Seq+1 && rec.Line.HashOK() {
			h.rekeySeq, h.nextSeq = b.Seq, data.NextSeq
			return named("rekey entry", data.Chain)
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
