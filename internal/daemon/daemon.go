// Package daemon is orangeboxd: it takes events from the ingest socket,
// appends them to the log and runs observers on every stored event.
package daemon

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	// The Claude Code adapter registers itself with the event package.
	_ "github.com/segfaultpw/orangebox/internal/adapter/claudecode"
	_ "github.com/segfaultpw/orangebox/internal/adapter/codex"
	_ "github.com/segfaultpw/orangebox/internal/adapter/gemini"
	_ "github.com/segfaultpw/orangebox/internal/adapter/opencode"
	"github.com/segfaultpw/orangebox/internal/config"
	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/event"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
	"github.com/segfaultpw/orangebox/internal/version"
)

// ErrNotInitialized is returned by Run when the state directory has no key
// file.
var ErrNotInitialized = errors.New("not initialized, run: sudo orangebox init")

const (
	// LockFileName is the file in the state directory that one daemon holds
	// an exclusive flock on, because two daemons appending to one log would
	// fork the chain.
	LockFileName = "lock"
	// RekeyPendingName is the file in the state directory where orangebox
	// rekey leaves the next key chain for the daemon to take on SIGHUP: a
	// store.ChainOffer, which holds the chain's seal start state and its
	// tag. The chain's root key is not in it: the daemon never has one.
	RekeyPendingName = "rekey.pending"
	// RuleRekeyRejected is the critical finding recorded when the daemon
	// does not use a pending key.
	RuleRekeyRejected = "rekey-rejected"
	// RuleRekeyPendingDiscarded is the low finding recorded when the daemon
	// removes, at start, a pending key that a rekey which died left behind.
	RuleRekeyPendingDiscarded = "rekey-pending-discarded"
	// RekeyPendingMaxAge is far beyond the few seconds orangebox rekey waits
	// for the daemon to take a key. An older file was left by a rekey that
	// died, so nobody was shown its key.
	RekeyPendingMaxAge = 30 * time.Second
	// syncDelay matches the store's sync batching, so the newest entries
	// reach the disk this soon after an append even when no more follow.
	syncDelay = 100 * time.Millisecond
	// softMemoryLimit is the heap size past which the collector works to
	// give memory back instead of letting the heap double: the queue's
	// observeQueueBytes, the texts being stored and analysed, and room.
	softMemoryLimit = 256 << 20
	// logEvery limits repeated failure messages on stderr.
	logEvery = 10 * time.Second
)

// Observer sees every stored event after the client has been acked.
type Observer interface {
	// OnEntry returns drafts to append after the triggering entry. b is
	// the entry without its norm, which ev is the whole of.
	OnEntry(b entry.Body, ev *event.Event) []store.Draft
}

// appender is the part of *store.Store the daemon uses; tests wrap it to
// inject failures.
type appender interface {
	Append(store.Draft) (entry.Body, error)
	Rekey(store.ChainOffer) error
	RecordPrune(store.PrunePlan) error
	TakeNotes() []store.RecoveryNote
	Sync() error
	Last() (seq uint64, hash string, ts time.Time)
	Close() error
}

// Daemon is one run of orangeboxd.
type Daemon struct {
	cfg        config.Config
	configPath string
	observers  []Observer
	// det, when set, is the detection engine's observer, and rules the
	// rule set in force, see EnableDetection.
	det      *detector
	rules    detect.RuleSet
	rulesSum [32]byte
	log      *log.Logger
	// wrap, when set, replaces the opened store; tests use it.
	wrap func(*store.Store) appender

	st         appender
	lastAppend time.Time
	lastBeat   time.Time
	unsynced   bool
	// noting is set while the store's notes are being recorded, whose own
	// appends must not start that again.
	noting   bool
	msgMax   atomic.Int64
	refusals throttle
	syncErrs throttle

	// reqs carries the messages of at most smallMessage bytes to the
	// pipeline and reqsLarge the larger ones; smallRun counts the small ones
	// served since a large one, and ahead says the last was served ahead of
	// the other sources, see serveAhead.
	reqs, reqsLarge chan *request
	smallRun        int
	ahead           bool
	conns           sync.WaitGroup
	// readTimeout, when set, replaces the time a connection may take to
	// send its message; tests set it. readErrs throttles the lines about
	// connections that did not.
	readTimeout time.Duration
	readErrs    lockedThrottle
	// ingest bounds the connections of each uid, whose cap is maxConns, and
	// peerOf reads a connection's credentials; tests replace it. poke tells
	// the pipeline that a connection was closed at the cap.
	ingest   *connCap
	inflight *byteBudget
	maxConns atomic.Int64
	peerOf   func(*net.UnixConn) (*entry.Peer, error)
	poke     chan struct{}
	// flood measures the event rate of each uid, and limitsDue says its
	// findings or the connection cap's are to be looked at.
	flood     *floodMeter
	limitsDue bool
	// obsQ holds the stored events waiting for the observers and obsOut
	// carries their drafts back to the pipeline. drainLimit is how long a
	// shutdown waits for them.
	obsQ       *obsQueue
	obsOut     chan []store.Draft
	drainLimit time.Duration
	// skips counts, by session, the events stored and not analysed that no
	// finding has told of yet, see skipped.
	skips map[string]*skips

	alerting
	upkeep
}

// throttle lets a repeated message through once per logEvery and counts
// the ones it held back.
type throttle struct {
	last time.Time
	held int
}

func (t *throttle) allow(now time.Time) (ok bool, held int) {
	if !t.last.IsZero() && now.Sub(t.last) < logEvery {
		t.held++
		return false, 0
	}
	held, t.held, t.last = t.held, 0, now
	return true, held
}

// lockedThrottle is a throttle for more than one goroutine.
type lockedThrottle struct {
	mu sync.Mutex
	t  throttle
}

func (l *lockedThrottle) allow(now time.Time) (ok bool, held int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.t.allow(now)
}

// New prepares a daemon; Run starts it.
func New(cfg config.Config, configPath string) *Daemon {
	d := &Daemon{
		cfg:        cfg,
		configPath: configPath,
		log:        log.New(os.Stderr, "orangeboxd: ", 0),
		reqs:       make(chan *request),
		reqsLarge:  make(chan *request),
		ingest:     newConnCap(connsEvery),
		inflight:   newByteBudget(inflightBytes),
		peerOf:     peerCred,
		poke:       make(chan struct{}, 1),
		flood:      newFloodMeter(floodEvery),
		obsQ:       newObsQueue(observeQueue, observeQueueBytes),
		obsOut:     make(chan []store.Draft),
		drainLimit: shutdownDrain,
	}
	d.msgMax.Store(int64(cfg.MessageMaxBytes))
	d.maxConns.Store(int64(cfg.Flood.MaxConnsPerUID))
	return d
}

// AddObserver registers o. It must be called before Run.
func (d *Daemon) AddObserver(o Observer) {
	d.observers = append(d.observers, o)
}

// Run runs a daemon with cfg until ctx is done or SIGTERM or SIGINT
// arrives. configPath is the file cfg was loaded from; its hash is recorded
// and SIGHUP reloads it. Every stored event is analysed by the detection
// engine, with the rules of cfg.RulesDir.
func Run(ctx context.Context, cfg config.Config, configPath string) error {
	// The collector otherwise lets the heap grow to twice what is live,
	// which with a full detection queue is twice observeQueueBytes and
	// the texts in hand. GOMEMLIMIT, when set, is the operator's choice.
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(softMemoryLimit)
	}
	d := New(cfg, configPath)
	d.EnableDetection()
	d.sleepSrc = systemSleepSource()
	d.clockSleep = systemClockSleep()
	return d.Run(ctx)
}

// Run runs d as the package-level Run describes. A Daemon runs once.
func (d *Daemon) Run(ctx context.Context) error {
	if _, err := os.Stat(filepath.Join(d.cfg.StateDir, store.KeyFileName)); errors.Is(err, fs.ErrNotExist) {
		return ErrNotInitialized
	}
	unlock, err := lockState(d.cfg.StateDir)
	if err != nil {
		return err
	}
	defer unlock()
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer signal.Stop(sigs)

	ls, err := d.listen()
	if err != nil {
		return err
	}
	st, notes, err := store.Open(store.Options{Dir: d.cfg.StateDir, SegmentMaxBytes: d.cfg.SegmentMaxBytes})
	if err != nil {
		ls.close()
		if errors.Is(err, seal.ErrNoKey) {
			return ErrNotInitialized
		}
		return fmt.Errorf("open log: %w", err)
	}
	d.st = st
	if d.wrap != nil {
		d.st = d.wrap(st)
	}
	if n, ok := d.discardStalePending(); ok {
		notes = append(notes, n)
	}
	stopAlerts := d.startAlerts()
	go d.runObservers()
	d.startEntries(notes)
	d.setMaxConns(d.cfg.Flood.MaxConnsPerUID)
	stopUpkeep := d.startUpkeep()

	d.conns.Add(2)
	go d.serveIngest(ls.ingest)
	go d.serveAlerts(ls.alerts)

	reason := d.loop(ctx, sigs)

	ls.close()
	stopUpkeep()
	d.drain()
	d.finishObservers(d.drainLimit)
	d.limits(time.Now(), true)
	stopAlerts()
	d.appendData(entry.KindDaemonStop, struct {
		Reason string `json:"reason"`
	}{reason})
	if err := d.st.Close(); err != nil {
		d.log.Printf("close log: %v", err)
	}
	return nil
}

// lockState takes the state directory lock for the daemon's lifetime.
func lockState(dir string) (func(), error) {
	f, err := os.OpenFile(filepath.Join(dir, LockFileName), os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // path is inside the configured state directory
	if err != nil {
		return nil, fmt.Errorf("open lock file: %w", err)
	}
	// O_CREATE's mode applies only to a new file; one left by an older
	// install or a careless admin keeps whatever mode it had.
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("chmod lock file: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil { //nolint:gosec // descriptors fit in an int
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("another instance is using %s", dir)
		}
		return nil, fmt.Errorf("lock %s: %w", dir, err)
	}
	return func() { _ = f.Close() }, nil
}

// pipeTimers are the timers of the pipeline's loop.
type pipeTimers struct {
	hb *time.Timer
	// sync is armed, and armed set, while appended entries wait for a sync.
	sync  *time.Timer
	armed bool
	// skip is armed, and telling set, while events that were not analysed
	// wait to be told, see skipped.
	skip    *time.Timer
	telling bool
	// lim is armed while a finding of the flood meter or the connection cap
	// is held back for its minute.
	lim *time.Timer
}

// neverWaits is closed: a receive from it returns at once.
var neverWaits = func() <-chan struct{} {
	c := make(chan struct{})
	close(c)
	return c
}()

func stopped(d time.Duration) *time.Timer {
	t := time.NewTimer(d)
	t.Stop()
	return t
}

// loop serves requests, observer drafts, heartbeats, syncs and signals
// until it is told to stop, and returns why.
//
// Each turn serves one thing. Small messages come first, see serveAhead;
// every other turn goes to what else is waiting, so that a stream of
// messages does not keep the findings of the observers, the syncs or a stop
// signal from being served. A large message is written when nothing else
// waits, or when its turn has come after smallPerLarge small ones.
func (d *Daemon) loop(ctx context.Context, sigs <-chan os.Signal) string {
	t := &pipeTimers{hb: time.NewTimer(d.untilHeartbeat()), sync: stopped(syncDelay), skip: stopped(skipEvery), lim: stopped(time.Hour)}
	defer func() {
		for _, timer := range []*time.Timer{t.hb, t.sync, t.skip, t.lim} {
			timer.Stop()
		}
	}()
	for {
		if !d.serveAhead() {
			served, reason, stop := d.serveRest(ctx, sigs, t, false)
			if !served && !stop && !d.serveSmall() {
				_, reason, stop = d.serveRest(ctx, sigs, t, true)
			}
			if stop {
				return reason
			}
		}
		t.hb.Reset(d.untilHeartbeat())
		if d.unsynced && !t.armed {
			t.sync.Reset(syncDelay)
			t.armed = true
		}
		if len(d.skips) > 0 && d.tellSkips(time.Now(), false) && !t.telling {
			t.skip.Reset(skipEvery / 4)
			t.telling = true
		}
		if d.limitsDue {
			d.limitsDue = false
			if next := d.limits(time.Now(), false); !next.IsZero() {
				t.lim.Reset(time.Until(next))
			}
		}
	}
}

// serveRest serves one of the sources other than the messages, if one is
// ready, and reports whether it did. With wait set it waits for anything,
// the messages included. stop says the daemon is to stop, for reason.
func (d *Daemon) serveRest(ctx context.Context, sigs <-chan os.Signal, t *pipeTimers, wait bool) (served bool, reason string, stop bool) {
	var (
		small, large chan *request
		idle         <-chan struct{}
	)
	if wait {
		small, large = d.reqs, d.reqsLarge
	} else {
		// Nothing waits on a closed channel, so the select below returns
		// at once when no other source is ready. When one is, the select
		// may still take this case; the source is then served a turn later.
		idle = neverWaits
	}
	select {
	case <-idle:
		return false, "", false
	case r := <-small:
		d.smallRun++
		d.process(r)
	case r := <-large:
		d.smallRun = 0
		d.process(r)
	case drafts := <-d.obsOut:
		d.appendAll(drafts)
	case sd := <-d.side:
		d.appendSide(sd)
	case r := <-d.readings:
		d.applySpace(r, 0)
	case p := <-d.prunes:
		d.recordPrune(p)
	case <-d.poke:
		d.limitsDue = true
	case <-t.lim.C:
		d.limitsDue = true
	case <-t.skip.C:
		t.telling = false
	case <-t.hb.C:
		if d.untilHeartbeat() <= 0 {
			// The attempt counts even when the store refuses it, so a
			// broken store gets one heartbeat attempt per interval and
			// the timer never fires in a tight loop.
			d.lastBeat = time.Now()
			d.append(store.Draft{Kind: entry.KindHeartbeat})
		}
	case <-t.sync.C:
		t.armed = false
		d.unsynced = false
		if err := d.st.Sync(); err != nil {
			if ok, held := d.syncErrs.allow(time.Now()); ok {
				d.log.Printf("sync log: %v%s", err, heldNote(held))
			}
		} else if seq, hash, ts := d.st.Last(); hash != "" {
			d.heads.stands(seq, hash, ts)
		}
		d.storeNotes()
	case s := <-sigs:
		if s != syscall.SIGHUP {
			return true, s.String(), true
		}
		// The pending key is taken before the reload, so the config_load
		// entries the reload writes are the first under the new key:
		// orangebox rekey confirms the handover from one of them, and a
		// configuration that fails to load cannot hold up the rekey.
		d.takePendingKey()
		d.reload()
	case <-ctx.Done():
		return true, ctx.Err().Error(), true
	}
	return true, "", false
}

// serveAhead serves one waiting message ahead of everything else the
// pipeline waits on, and reports whether it did.
//
// Every other turn it takes a small message if one waits. A hook's event
// that arrives while a large message is being written is therefore the
// next message written: it waits behind one large append, not behind a
// queue of them. Once smallPerLarge small messages have gone by, a large
// one that waits is taken first, so a steady stream of small messages
// cannot starve the large ones.
func (d *Daemon) serveAhead() bool {
	if d.smallRun >= smallPerLarge {
		d.smallRun = 0
		select {
		case r := <-d.reqsLarge:
			d.process(r)
			return true
		default:
		}
	}
	if d.ahead {
		d.ahead = false
		return false
	}
	d.ahead = d.serveSmall()
	return d.ahead
}

// serveSmall serves a small message if one waits.
func (d *Daemon) serveSmall() bool {
	select {
	case r := <-d.reqs:
		d.smallRun++
		d.process(r)
		return true
	default:
		return false
	}
}

// untilHeartbeat is the time left before a heartbeat is due: one interval
// after the later of the last append and the last heartbeat attempt.
func (d *Daemon) untilHeartbeat() time.Duration {
	from := d.lastAppend
	if d.lastBeat.After(from) {
		from = d.lastBeat
	}
	return time.Until(from.Add(time.Duration(d.cfg.HeartbeatSeconds) * time.Second))
}

// drain keeps serving requests until every connection handler has finished,
// so an event read before shutdown is still stored and acked.
func (d *Daemon) drain() {
	done := make(chan struct{})
	go func() {
		d.conns.Wait()
		close(done)
	}()
	for {
		select {
		case r := <-d.reqs:
			d.process(r)
		case r := <-d.reqsLarge:
			d.process(r)
		case drafts := <-d.obsOut:
			d.appendAll(drafts)
		case sd := <-d.side:
			d.appendSide(sd)
		case <-d.poke:
		case <-done:
			return
		}
	}
}

func (d *Daemon) startEntries(notes []store.RecoveryNote) {
	b, ok := d.appendData(entry.KindDaemonStart, struct {
		Version string `json:"version"`
	}{version.String()})
	var ref uint64
	if ok {
		ref = b.Seq
	}
	for _, n := range notes {
		d.append(recoveryFinding(n, ref))
	}
	d.configLoad(false)
	if d.det != nil {
		d.rulesLoad()
	}
}

// configLoad hashes the config file and records the result, a load error
// included. The returned config is only used by reload and is valid when ok.
// On reload a deleted file keeps the running config instead of reverting to
// the defaults.
func (d *Daemon) configLoad(reload bool) (cfg config.Config, ok bool) {
	data := struct {
		File    string `json:"file"`
		SHA256  string `json:"sha256,omitempty"`
		Missing bool   `json:"missing,omitempty"`
		Kept    bool   `json:"kept,omitempty"`
		Error   string `json:"error,omitempty"`
	}{File: d.configPath}
	cfg, sum, err := config.Load(d.configPath)
	ok = err == nil
	switch {
	case err != nil:
		data.Error = err.Error()
		d.log.Printf("load config: %v", err)
	case sum == [32]byte{}:
		data.Missing = true
		if reload {
			data.Kept, ok = true, false
		}
	default:
		data.SHA256 = hex.EncodeToString(sum[:])
	}
	d.appendData(entry.KindConfigLoad, data)
	return cfg, ok
}

// reload reads the config file and then the rules again, on SIGHUP. Each
// is recorded and applied on its own: a config file that does not load
// does not keep new rules out.
func (d *Daemon) reload() {
	d.reloadConfig()
	if d.det != nil {
		d.rulesLoad()
	}
}

// pendingHook is nil except in tests, which set it to act between the read
// of a pending key and its removal.
var pendingHook func()

// processUID is the daemon's own uid, which orangebox rekey gives the
// pending key file; tests replace it.
var processUID = os.Geteuid

// takePendingKey starts a new chain with the key orangebox rekey left in
// the state directory, if there is one. A key that is not used is recorded
// as a critical finding and the current key stays in force.
func (d *Daemon) takePendingKey() {
	path := filepath.Join(d.cfg.StateDir, RekeyPendingName)
	li, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	var fi fs.FileInfo
	var offer store.ChainOffer
	if err == nil && li.Mode().IsRegular() {
		fi, offer, err = readPending(path)
	}
	if pendingHook != nil {
		pendingHook()
	}
	// The removal is the handover. orangebox rekey withdraws a key it gave
	// up waiting for by removing the same file, so exactly one of the two
	// removals succeeds, and a key the daemon uses is always one that rekey
	// is still there to print. Removing it before use also keeps the root
	// key off the disk.
	if rerr := os.Remove(path); rerr != nil {
		if errors.Is(rerr, fs.ErrNotExist) {
			d.log.Printf("rekey: %s was withdrawn before it could be used", RekeyPendingName)
			return
		}
		d.rejectRekey(fmt.Sprintf("%s could not be removed, so its key was not used: %v", RekeyPendingName, rerr))
		return
	}
	if err == nil && !li.Mode().IsRegular() {
		err = errors.New("it is not a regular file")
	}
	if err == nil {
		err = checkPending(fi)
	}
	if err != nil {
		d.rejectRekey(fmt.Sprintf("%s was not used: %v", RekeyPendingName, err))
		return
	}
	err = d.st.Rekey(offer)
	offer.Start = seal.Key{}
	switch {
	case errors.Is(err, store.ErrRekeyNotStarted):
		d.rejectRekey(fmt.Sprintf("%s was not used: %v", RekeyPendingName, err))
		return
	case errors.Is(err, store.ErrRekeyUnfinished):
		// The new chain is in force and the store keeps retrying the step
		// that failed and those after it.
		msg := d.unfinishedRekey(err)
		d.log.Printf("rekey: %s", msg)
		d.append(findingDraft(detect.Finding{Rule: store.RuleRekeyIncomplete, Severity: detect.Critical, Message: msg, Evidence: store.NextKeyFileName}))
	case err != nil:
		d.log.Printf("rekey: %v", err)
		return
	}
	d.lastAppend = time.Now()
	d.storeNotes()
}

// unfinishedRekey says what a rekey that took effect but is not finished
// needs from the owner, which depends on the step that failed. Only once
// the key file is switched is the temporary key file of no more use.
func (d *Daemon) unfinishedRekey(err error) string {
	side := filepath.Join(d.cfg.StateDir, store.NextKeyFileName)
	switch {
	case errors.Is(err, store.ErrRekeyEntryNotSynced):
		return fmt.Sprintf("%v; orangeboxd retries on the next entries. Until the entry is on disk a power loss undoes the rekey, and the old key then stays in force; "+
			"check the disk that holds %s. Do not delete %s: a restart needs it", err, d.cfg.StateDir, side)
	case errors.Is(err, store.ErrRekeyKeyFileNotSwitched):
		return fmt.Sprintf("%v; orangeboxd retries on the next entries, and a restart finishes the switch from %s, so do not delete it; "+
			"check that %s can be written and the disk that holds it", err, side, filepath.Join(d.cfg.StateDir, store.KeyFileName))
	}
	return fmt.Sprintf("%v; the daemon keeps retrying, and if this persists delete %s by hand: until it is gone, whoever can read it can derive every key of the new chain",
		err, side)
}

// storeNotes records what the store found or finished while it worked: a
// retried rekey that is now complete, something moved out of a new
// segment's way.
func (d *Daemon) storeNotes() {
	if d.noting {
		return
	}
	d.noting = true
	defer func() { d.noting = false }()
	for {
		notes := d.st.TakeNotes()
		if len(notes) == 0 {
			return
		}
		for _, n := range notes {
			d.log.Printf("log: %s", n.Message)
			d.append(recoveryFinding(n, 0))
		}
	}
}

// pendingMax is the size of a pending key file.
const pendingMax = int64(store.OfferSize)

// discardHook is nil except in tests, which set it to act between the look
// at a stale pending key and its removal.
var discardHook func()

// discardStalePending removes, at start, a pending key file that is older
// than orangebox rekey waits: the rekey that wrote it was killed before it
// could withdraw it, nobody was shown its key, and left in place it would
// hold the new chain's seal start state on disk until the next reload and
// stand in the way of the next rekey. A younger file is left for the rekey
// that may still be waiting on it. It returns the note to record when it
// removed one.
//
// The file is looked at and removed relative to the state directory's
// descriptor, and removed only while the name still holds the file judged
// stale: a rekey removes a stale file itself and writes its own in its
// place, and that one must stay for the daemon to take.
func (d *Daemon) discardStalePending() (store.RecoveryNote, bool) {
	dir, err := unix.Open(d.cfg.StateDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		d.log.Printf("rekey: cannot open %s to look for a %s left behind: %v", d.cfg.StateDir, RekeyPendingName, err)
		return store.RecoveryNote{}, false
	}
	defer func() { _ = unix.Close(dir) }()
	var st unix.Stat_t
	if err := unix.Fstatat(dir, RekeyPendingName, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if !errors.Is(err, unix.ENOENT) {
			d.log.Printf("rekey: cannot look at %s: %v", RekeyPendingName, err)
		}
		return store.RecoveryNote{}, false
	}
	age := time.Since(time.Unix(st.Mtim.Unix()))
	if st.Mode&unix.S_IFMT == unix.S_IFDIR || age <= RekeyPendingMaxAge {
		return store.RecoveryNote{}, false
	}
	if discardHook != nil {
		discardHook()
	}
	var now unix.Stat_t
	if err := unix.Fstatat(dir, RekeyPendingName, &now, unix.AT_SYMLINK_NOFOLLOW); err != nil || now.Dev != st.Dev || now.Ino != st.Ino {
		return store.RecoveryNote{}, false
	}
	if err := unix.Unlinkat(dir, RekeyPendingName, 0); err != nil {
		if !errors.Is(err, unix.ENOENT) {
			d.log.Printf("rekey: %s is left from a rekey that did not finish and could not be removed: %v", RekeyPendingName, err)
		}
		return store.RecoveryNote{}, false
	}
	msg := fmt.Sprintf("%s, a key offer left %s ago by an orangebox rekey that did not finish, was discarded at start; its key was shown to nobody and no key changed",
		RekeyPendingName, age.Round(time.Second))
	d.log.Printf("rekey: %s", msg)
	return store.RecoveryNote{Rule: RuleRekeyPendingDiscarded, Message: msg}, true
}

// readPending reads the pending key through one descriptor, opened without
// following a link and without blocking on a FIFO, so what is checked is
// what is read.
func readPending(path string) (fs.FileInfo, store.ChainOffer, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // the pending key in the configured state directory
	if err != nil {
		return nil, store.ChainOffer{}, fmt.Errorf("it could not be opened: %w", err)
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, store.ChainOffer{}, err
	}
	if !fi.Mode().IsRegular() {
		return fi, store.ChainOffer{}, errors.New("it is not a regular file")
	}
	if fi.Size() > pendingMax {
		return fi, store.ChainOffer{}, fmt.Errorf("it is %d bytes, more than a key file of orangebox rekey has", fi.Size())
	}
	data, err := io.ReadAll(io.LimitReader(f, pendingMax+1))
	if err != nil {
		return fi, store.ChainOffer{}, errors.New("it could not be read")
	}
	offer, err := store.DecodeOffer(data)
	clear(data)
	return fi, offer, err
}

// checkPending confirms that the pending key is a file orangebox rekey
// writes: mode 0600, owned by the daemon's uid, recent.
func checkPending(fi fs.FileInfo) error {
	sys, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case fi.Mode().Perm() != 0o600:
		return fmt.Errorf("it has mode %04o, not 0600", fi.Mode().Perm())
	case !ok || int(sys.Uid) != processUID():
		owner := "unknown"
		if ok {
			owner = strconv.FormatUint(uint64(sys.Uid), 10)
		}
		return fmt.Errorf("it is owned by uid %s, not the daemon's uid %d", owner, processUID())
	case time.Since(fi.ModTime()) > RekeyPendingMaxAge:
		return fmt.Errorf("it was written %s ago, longer than orangebox rekey waits, so nobody was shown its key",
			time.Since(fi.ModTime()).Round(time.Second))
	}
	return nil
}

func (d *Daemon) rejectRekey(why string) {
	msg := why + "; the current key stays in force"
	d.log.Printf("rekey: %s", msg)
	d.append(findingDraft(detect.Finding{Rule: RuleRekeyRejected, Severity: detect.Critical, Message: msg, Evidence: RekeyPendingName}))
}

// reloadConfig applies a new config. Directories and the segment size
// stay as they were until a restart; on a load error nothing changes.
func (d *Daemon) reloadConfig() {
	next, ok := d.configLoad(true)
	if !ok {
		return
	}
	if next.StateDir != d.cfg.StateDir || next.RunDir != d.cfg.RunDir || next.RulesDir != d.cfg.RulesDir || next.SegmentMaxBytes != d.cfg.SegmentMaxBytes {
		d.log.Printf("state_dir, run_dir, rules_dir and segment_max_bytes take effect after a restart")
	}
	next.StateDir, next.RunDir, next.RulesDir, next.SegmentMaxBytes = d.cfg.StateDir, d.cfg.RunDir, d.cfg.RulesDir, d.cfg.SegmentMaxBytes
	d.cfg = next
	d.msgMax.Store(int64(next.MessageMaxBytes))
	d.heads.configure(next.HeadCopy)
	d.setMaxConns(next.Flood.MaxConnsPerUID)
	if d.retention.Swap(int64(next.RetentionDays)) != int64(next.RetentionDays) {
		select {
		case d.pruneNow <- struct{}{}:
		default:
		}
	}
}

// append stores dr. Failures are logged and never stop the daemon.
func (d *Daemon) append(dr store.Draft) (entry.Body, bool) {
	b, err := d.st.Append(dr)
	if b.Seq == 0 {
		d.refused(dr, err)
		return b, false
	}
	d.lastAppend = time.Now()
	d.unsynced = true
	d.wrote(dr)
	if dr.Kind == entry.KindFinding {
		d.alert(b, dr.Data)
	}
	if err != nil {
		if ok, held := d.refusals.allow(time.Now()); ok {
			d.log.Printf("entry %d stored, then: %v%s", b.Seq, err, heldNote(held))
		}
	}
	d.storeNotes()
	d.tellLost()
	return b, true
}

func (d *Daemon) appendAll(drafts []store.Draft) {
	for _, dr := range drafts {
		d.append(dr)
	}
}

func (d *Daemon) appendData(k entry.Kind, v any) (entry.Body, bool) {
	data, err := json.Marshal(v)
	if err != nil {
		d.log.Printf("encode %s data: %v", k, err)
		return entry.Body{}, false
	}
	return d.append(store.Draft{Kind: k, Data: data})
}

// refused handles a draft the store could not write: it is counted, and
// the count is recorded with the next entry the store takes, see tellLost.
// The refused entry that tells the count is not counted itself.
func (d *Daemon) refused(dr store.Draft, err error) {
	now := time.Now()
	if dr.Kind != entry.KindRefused {
		d.lost.add(dr.Kind, now)
	}
	if ok, held := d.refusals.allow(now); ok {
		d.log.Printf("%s entry not stored: %v%s", dr.Kind, err, heldNote(held))
	}
}

func heldNote(held int) string {
	if held == 0 {
		return ""
	}
	return fmt.Sprintf(" (%d more since the last message)", held)
}

const powerLossHint = "A power loss within the last sync window can also cause this."

// recoveryFinding turns a store note into a finding linked to the entry
// the note is about, or else to ref, the daemon_start entry for what was
// found at start. What an ordinary crash leaves behind is low; anything
// that may be tampering is critical.
func recoveryFinding(n store.RecoveryNote, ref uint64) store.Draft {
	if n.Ref != 0 {
		ref = n.Ref
	}
	f := detect.Finding{Rule: n.Rule, Severity: detect.Critical, Message: n.Message, Ref: ref}
	switch n.Rule {
	case store.RuleTornTail, store.RuleKeyRecovered, store.RuleRekeyCompleted, store.RuleRekeyAbandoned:
		f.Severity = detect.Low
	case RuleRekeyPendingDiscarded:
		f.Severity, f.Evidence = detect.Low, RekeyPendingName
	case store.RuleKeyLogMismatch:
		if n.KeyAhead {
			f.Message += ". " + powerLossHint
		}
	}
	return findingDraft(f)
}
