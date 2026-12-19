// Package daemon is orangeboxd: it takes events from the ingest socket,
// appends them to the log and runs observers on every stored event.
package daemon

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	// The Claude Code adapter registers itself with the event package.
	_ "github.com/segfaultpw/orangebox/internal/adapter/claudecode"
	"github.com/segfaultpw/orangebox/internal/config"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/event"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
	"github.com/segfaultpw/orangebox/internal/version"
)

// ErrNotInitialized is returned by Run when the state directory has no key
// file.
var ErrNotInitialized = errors.New("not initialized, run: sudo orangebox init")

// Observer sees every stored event after the client has been acked.
type Observer interface {
	// OnEntry returns drafts to append right after the triggering entry.
	OnEntry(b entry.Body, ev *event.Event) []store.Draft
}

// Daemon is one run of orangeboxd.
type Daemon struct {
	cfg        config.Config
	configPath string
	observers  []Observer
	log        *log.Logger

	st         *store.Store
	lastAppend time.Time
	msgMax     atomic.Int64

	reqs  chan *request
	conns sync.WaitGroup
}

// New prepares a daemon; Run starts it.
func New(cfg config.Config, configPath string) *Daemon {
	d := &Daemon{
		cfg:        cfg,
		configPath: configPath,
		log:        log.New(os.Stderr, "orangeboxd: ", 0),
		reqs:       make(chan *request),
	}
	d.msgMax.Store(int64(cfg.MessageMaxBytes))
	return d
}

// AddObserver registers o. It must be called before Run.
func (d *Daemon) AddObserver(o Observer) {
	d.observers = append(d.observers, o)
}

// Run runs a daemon with cfg until ctx is done or SIGTERM or SIGINT
// arrives. configPath is the file cfg was loaded from; its hash is recorded
// and SIGHUP reloads it.
func Run(ctx context.Context, cfg config.Config, configPath string) error {
	return New(cfg, configPath).Run(ctx)
}

// Run runs d as the package-level Run describes. A Daemon runs once.
func (d *Daemon) Run(ctx context.Context) error {
	if _, err := os.Stat(filepath.Join(d.cfg.StateDir, store.KeyFileName)); errors.Is(err, fs.ErrNotExist) {
		return ErrNotInitialized
	}
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	defer signal.Stop(sigs)

	// Listening first makes a second daemon on the same sockets fail before
	// it opens the log.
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
	d.startEntries(notes)

	d.conns.Add(2)
	go d.serveIngest(ls.ingest)
	go d.serveAlerts(ls.alerts)

	reason := d.loop(ctx, sigs)

	ls.close()
	d.drain()
	d.appendData(entry.KindDaemonStop, struct {
		Reason string `json:"reason"`
	}{reason})
	if err := d.st.Close(); err != nil {
		d.log.Printf("close log: %v", err)
	}
	return nil
}

// loop serves requests, heartbeats and signals until it is told to stop,
// and returns why.
func (d *Daemon) loop(ctx context.Context, sigs <-chan os.Signal) string {
	hb := time.NewTimer(d.heartbeat())
	defer hb.Stop()
	for {
		select {
		case r := <-d.reqs:
			d.process(r)
		case <-hb.C:
			if time.Since(d.lastAppend) >= d.heartbeat() {
				d.append(store.Draft{Kind: entry.KindHeartbeat})
			}
		case s := <-sigs:
			if s == syscall.SIGHUP {
				d.reload()
				break
			}
			return s.String()
		case <-ctx.Done():
			return ctx.Err().Error()
		}
		hb.Reset(time.Until(d.lastAppend.Add(d.heartbeat())))
	}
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
		case <-done:
			return
		}
	}
}

func (d *Daemon) heartbeat() time.Duration {
	return time.Duration(d.cfg.HeartbeatSeconds) * time.Second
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
	d.configLoad()
}

// configLoad hashes the config file and records the result, a load error
// included. The returned config is only used by reload and is valid when ok.
func (d *Daemon) configLoad() (cfg config.Config, ok bool) {
	data := struct {
		File    string `json:"file"`
		SHA256  string `json:"sha256,omitempty"`
		Missing bool   `json:"missing,omitempty"`
		Error   string `json:"error,omitempty"`
	}{File: d.configPath}
	cfg, sum, err := config.Load(d.configPath)
	switch {
	case err != nil:
		data.Error = err.Error()
		d.log.Printf("load config: %v", err)
	case sum == [32]byte{}:
		data.Missing = true
	default:
		data.SHA256 = hex.EncodeToString(sum[:])
	}
	d.appendData(entry.KindConfigLoad, data)
	return cfg, err == nil
}

// reload applies a new config on SIGHUP. Directories and the segment size
// stay as they were until a restart; on a load error nothing changes.
func (d *Daemon) reload() {
	next, ok := d.configLoad()
	if !ok {
		return
	}
	if next.StateDir != d.cfg.StateDir || next.RunDir != d.cfg.RunDir || next.RulesDir != d.cfg.RulesDir || next.SegmentMaxBytes != d.cfg.SegmentMaxBytes {
		d.log.Printf("state_dir, run_dir, rules_dir and segment_max_bytes take effect after a restart")
	}
	next.StateDir, next.RunDir, next.RulesDir, next.SegmentMaxBytes = d.cfg.StateDir, d.cfg.RunDir, d.cfg.RulesDir, d.cfg.SegmentMaxBytes
	d.cfg = next
	d.msgMax.Store(int64(next.MessageMaxBytes))
}

// append stores dr. Failures are logged and never stop the daemon.
func (d *Daemon) append(dr store.Draft) (entry.Body, bool) {
	b, err := d.st.Append(dr)
	if b.Seq == 0 {
		d.refused(dr, err)
		return b, false
	}
	d.lastAppend = time.Now()
	if err != nil {
		d.log.Printf("entry %d stored, then: %v", b.Seq, err)
	}
	return b, true
}

func (d *Daemon) appendData(k entry.Kind, v any) (entry.Body, bool) {
	data, err := json.Marshal(v)
	if err != nil {
		d.log.Printf("encode %s data: %v", k, err)
		return entry.Body{}, false
	}
	return d.append(store.Draft{Kind: k, Data: data})
}

// refused handles a draft the store could not write.
func (d *Daemon) refused(dr store.Draft, err error) {
	d.log.Printf("%s entry not stored: %v", dr.Kind, err)
}

// finding is the Data of a finding entry. Detection defines the same keys.
type finding struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
	Layer    int    `json:"layer"`
	Evidence string `json:"evidence"`
	Ref      uint64 `json:"ref"`
}

const powerLossHint = "A power loss within the last sync window can also cause this."

// recoveryFinding turns a store recovery note into a finding linked to the
// daemon_start entry. What an ordinary crash leaves behind is low; anything
// that may be tampering is critical.
func recoveryFinding(n store.RecoveryNote, ref uint64) store.Draft {
	f := finding{Rule: n.Rule, Severity: "critical", Message: n.Message, Ref: ref}
	switch n.Rule {
	case store.RuleTornTail, store.RuleKeyRecovered:
		f.Severity = "low"
	case store.RuleKeyLogMismatch:
		if n.KeyAhead {
			f.Message += ". " + powerLossHint
		}
	}
	data, _ := json.Marshal(f) // plain strings and numbers always encode
	return store.Draft{Kind: entry.KindFinding, Data: data}
}
