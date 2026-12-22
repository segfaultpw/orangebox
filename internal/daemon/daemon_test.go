package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/client"
	"github.com/segfaultpw/orangebox/internal/config"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/event"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
	"github.com/segfaultpw/orangebox/internal/timingtest"
	"github.com/segfaultpw/orangebox/internal/verify"
	"github.com/segfaultpw/orangebox/internal/version"
)

// waitLimit is far beyond what a wait takes, so that a machine loaded by
// other work does not fail one.
const waitLimit = 30 * time.Second

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type env struct {
	t       *testing.T
	cfg     config.Config
	cfgPath string
	root    seal.Key
	wrap    func(*store.Store) appender
	// detect has start enable the detection engine.
	detect bool
	// queueBytes and drainLimit, when set, replace the bound on the text
	// queued for the observers and the time a shutdown waits for them.
	queueBytes int
	drainLimit time.Duration
	// setup, when set, adjusts the daemon before it runs.
	setup func(*Daemon)
}

// newEnv prepares a state directory with a fresh key, a run directory that
// does not exist yet, and a config file naming both.
func newEnv(t *testing.T) *env {
	t.Helper()
	base, err := os.MkdirTemp("", "obxd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	e := &env{t: t, cfg: config.Default()}
	e.cfg.StateDir = filepath.Join(base, "state")
	e.cfg.RunDir = filepath.Join(base, "run")
	e.cfg.RulesDir = filepath.Join(base, "rules.d")
	if err := os.Mkdir(e.cfg.StateDir, 0o750); err != nil {
		t.Fatal(err)
	}
	e.root, err = seal.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Seed(e.cfg.StateDir, e.root); err != nil {
		t.Fatal(err)
	}
	e.cfgPath = filepath.Join(base, "config.toml")
	e.writeConfig("")
	return e
}

func (e *env) writeConfig(extra string) []byte {
	e.t.Helper()
	text := fmt.Sprintf("state_dir = %q\nrun_dir = %q\nrules_dir = %q\n", e.cfg.StateDir, e.cfg.RunDir, e.cfg.RulesDir) + extra
	if err := os.WriteFile(e.cfgPath, []byte(text), 0o600); err != nil {
		e.t.Fatal(err)
	}
	return []byte(text)
}

type running struct {
	*env
	d      *Daemon
	logs   *syncBuffer
	cancel context.CancelFunc
	errc   chan error
	done   bool
}

func (e *env) start(observers ...Observer) *running {
	e.t.Helper()
	// Entries are told by their seq: a prune at start removes old ones.
	var last uint64
	if recs := e.records(); len(recs) > 0 {
		last = recs[len(recs)-1].Body.Seq
	}
	loads := len(rulesLoads(e.t, e.records()))
	r := &running{env: e, d: New(e.cfg, e.cfgPath), logs: &syncBuffer{}, errc: make(chan error, 1)}
	r.d.log = log.New(r.logs, "orangeboxd: ", 0)
	r.d.wrap = e.wrap
	// The machine's own free space must not decide a test.
	r.d.space = func(string) (free, total uint64, err error) { return 1 << 50, 1 << 50, nil }
	if e.detect {
		r.d.EnableDetection()
	}
	if e.queueBytes > 0 {
		r.d.obsQ = newObsQueue(observeQueue, e.queueBytes)
	}
	if e.drainLimit > 0 {
		r.d.drainLimit = e.drainLimit
	}
	for _, o := range observers {
		r.d.AddObserver(o)
	}
	if e.setup != nil {
		e.setup(r.d)
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	go func() { r.errc <- r.d.Run(ctx) }()
	e.t.Cleanup(func() {
		if !r.done {
			cancel()
			if err := <-r.errc; err != nil {
				e.t.Errorf("Run: %v", err)
			}
		}
	})
	r.waitFor("daemon ready", func() bool {
		recs := e.records()
		if e.detect {
			// The load of the rules is the last thing a start records, with
			// its findings after it.
			return len(rulesLoads(e.t, recs)) > loads
		}
		// A finding or a prune entry of the start may follow it.
		return slices.ContainsFunc(recs, func(rec store.Record) bool {
			return rec.Body.Seq > last && rec.Body.Kind == entry.KindConfigLoad
		})
	})
	return r
}

func (r *running) stop() {
	r.t.Helper()
	r.cancel()
	select {
	case err := <-r.errc:
		r.done = true
		if err != nil {
			r.t.Fatalf("Run returned %v; log: %s", err, r.logs.String())
		}
	case <-time.After(waitLimit):
		r.t.Fatal("daemon did not stop")
	}
}

func (r *running) waitFor(what string, cond func() bool) {
	r.t.Helper()
	deadline := time.Now().Add(waitLimit)
	for !cond() {
		select {
		case err := <-r.errc:
			r.done = true
			r.t.Fatalf("waiting for %s: Run returned %v; log: %s", what, err, r.logs.String())
		default:
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("timed out waiting for %s; log: %s", what, r.logs.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (e *env) records() []store.Record {
	e.t.Helper()
	var out []store.Record
	for rec, err := range store.Read(e.cfg.StateDir) {
		var le *store.LineError
		if errors.As(err, &le) {
			continue
		}
		if err != nil {
			e.t.Fatal(err)
		}
		out = append(out, rec)
	}
	return out
}

func kinds(recs []store.Record) []entry.Kind {
	out := make([]entry.Kind, len(recs))
	for i, r := range recs {
		out[i] = r.Body.Kind
	}
	return out
}

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "testdata", "claudecode", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func compact(t *testing.T, b []byte) string {
	t.Helper()
	var buf bytes.Buffer
	if err := json.Compact(&buf, b); err != nil {
		t.Fatalf("compact %q: %v", b, err)
	}
	return buf.String()
}

func (r *running) send(harness string, raw []byte) {
	r.t.Helper()
	if err := client.Send(r.cfg.IngestSocket(), harness, raw, waitLimit); err != nil {
		r.t.Fatalf("Send: %v; log: %s", err, r.logs.String())
	}
}

// sendRaw writes msg as the whole connection and returns the reply bytes.
func (r *running) sendRaw(msg []byte) []byte {
	r.t.Helper()
	var dl net.Dialer
	c, err := dl.DialContext(context.Background(), "unix", r.cfg.IngestSocket())
	if err != nil {
		r.t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	if err := c.SetDeadline(time.Now().Add(waitLimit)); err != nil {
		r.t.Fatal(err)
	}
	if _, err := c.Write(msg); err != nil {
		r.t.Fatal(err)
	}
	if err := c.(*net.UnixConn).CloseWrite(); err != nil {
		r.t.Fatal(err)
	}
	reply, err := io.ReadAll(c)
	if err != nil {
		r.t.Fatal(err)
	}
	return reply
}

func dataMap(t *testing.T, rec store.Record) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rec.Body.Data, &m); err != nil {
		t.Fatalf("data of entry %d: %v (%s)", rec.Body.Seq, err, rec.Body.Data)
	}
	return m
}

func norm(t *testing.T, rec store.Record) event.Event {
	t.Helper()
	var ev event.Event
	if err := json.Unmarshal(rec.Body.Norm, &ev); err != nil {
		t.Fatalf("norm of entry %d: %v", rec.Body.Seq, err)
	}
	return ev
}

func lastOfKind(t *testing.T, recs []store.Record, k entry.Kind) store.Record {
	t.Helper()
	for i := len(recs) - 1; i >= 0; i-- {
		if recs[i].Body.Kind == k {
			return recs[i]
		}
	}
	t.Fatalf("no %s entry in %v", k, kinds(recs))
	return store.Record{}
}

func socketMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode()&os.ModeSocket == 0 {
		t.Fatalf("%s is not a socket: %v", path, fi.Mode())
	}
	return fi.Mode().Perm()
}

func TestStartWritesDaemonStartAndConfigLoad(t *testing.T) {
	e := newEnv(t)
	text := e.writeConfig("heartbeat_seconds = 60\n")
	r := e.start()
	recs := e.records()
	// The first entry of a log is the header of its first segment.
	if got := kinds(recs); !reflect.DeepEqual(got, []entry.Kind{entry.KindSegmentHeader, entry.KindDaemonStart, entry.KindConfigLoad}) {
		t.Fatalf("kinds = %v", got)
	}
	if h, err := store.ParseSegmentHeader(recs[0].Body.Data); err != nil || recs[0].Body.Seq != 1 || h.PrevSegment != "" || h.Chain == nil ||
		*h.Chain != (store.ChainRef{Ordinal: 0, Start: 1, Tag: store.ChainTag(e.root, 0)}) || len(h.Earlier) != 0 {
		t.Fatalf("first header: seq %d %s (%v)", recs[0].Body.Seq, recs[0].Body.Data, err)
	}
	recs = recs[1:]
	if recs[0].Body.Seq != 2 || recs[1].Body.Seq != 3 {
		t.Fatalf("seqs %d %d", recs[0].Body.Seq, recs[1].Body.Seq)
	}
	if got := dataMap(t, recs[0]); !reflect.DeepEqual(got, map[string]any{"version": version.String()}) {
		t.Fatalf("daemon_start data = %v", got)
	}
	sum := sha256.Sum256(text)
	want := map[string]any{"file": e.cfgPath, "sha256": hex.EncodeToString(sum[:])}
	if got := dataMap(t, recs[1]); !reflect.DeepEqual(got, want) {
		t.Fatalf("config_load data = %v, want %v", got, want)
	}
	if m := socketMode(t, e.cfg.IngestSocket()); m != 0o666 {
		t.Fatalf("ingest socket mode %o, want 0666", m)
	}
	if m := socketMode(t, e.cfg.AlertsSocket()); m != 0o660 {
		t.Fatalf("alerts socket mode %o, want 0660", m)
	}
	r.stop()

	t.Run("missing config file", func(t *testing.T) {
		e := newEnv(t)
		if err := os.Remove(e.cfgPath); err != nil {
			t.Fatal(err)
		}
		e.start()
		got := dataMap(t, lastOfKind(t, e.records(), entry.KindConfigLoad))
		if !reflect.DeepEqual(got, map[string]any{"file": e.cfgPath, "missing": true}) {
			t.Fatalf("config_load data = %v", got)
		}
	})
}

func TestEventIsAppendedBeforeAck(t *testing.T) {
	r := newEnv(t).start()
	for _, name := range []string{"pretooluse_bash", "userpromptsubmit", "posttooluse"} {
		raw := fixture(t, name)
		r.send("claude-code", raw)
		last := r.records()[len(r.records())-1]
		if last.Body.Kind != entry.KindEvent || last.Body.Harness != "claude-code" {
			t.Fatalf("%s: last entry on ack is %s %q", name, last.Body.Kind, last.Body.Harness)
		}
		if compact(t, last.Body.Raw) != compact(t, raw) {
			t.Fatalf("%s: stored raw %s", name, last.Body.Raw)
		}
		a, ok := event.Lookup("claude-code")
		if !ok {
			t.Fatal("claude-code adapter is not registered")
		}
		ev, err := a.Normalize(raw)
		if err != nil {
			t.Fatal(err)
		}
		ev.Content, ev.Strings = "", nil
		if got := norm(t, last); !reflect.DeepEqual(got, ev) {
			t.Fatalf("%s: norm %+v, want %+v", name, got, ev)
		}
	}
}

func TestPeerCredentialsRecorded(t *testing.T) {
	r := newEnv(t).start()
	r.send("claude-code", fixture(t, "sessionstart"))
	rec := lastOfKind(t, r.records(), entry.KindEvent)
	want := entry.Peer{UID: uint32(os.Getuid()), GID: uint32(os.Getgid()), PID: int32(os.Getpid())}
	if rec.Body.Peer == nil || *rec.Body.Peer != want {
		t.Fatalf("peer = %+v, want %+v", rec.Body.Peer, want)
	}
	for _, rec := range r.records() {
		if rec.Body.Kind != entry.KindEvent && rec.Body.Peer != nil {
			t.Fatalf("%s entry carries a peer", rec.Body.Kind)
		}
	}
}

func unparsedOf(t *testing.T, rec store.Record) (msg []byte, truncated bool) {
	t.Helper()
	var u struct {
		B64       string `json:"unparsed_b64"`
		Truncated bool   `json:"truncated"`
	}
	dec := json.NewDecoder(bytes.NewReader(rec.Body.Raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&u); err != nil {
		t.Fatalf("raw of entry %d is not an unparsed record: %v (%s)", rec.Body.Seq, err, rec.Body.Raw)
	}
	b, err := base64.StdEncoding.DecodeString(u.B64)
	if err != nil {
		t.Fatal(err)
	}
	return b, u.Truncated
}

// TestEventNestedPastWhatAReaderParsesIsStoredEncoded: an event valid by
// itself and nested as deep as encoding/json reads would, two levels deeper
// in its entry, make a line that fails verify for good. It is stored like a
// message that is no envelope, and the log stays readable.
func TestEventNestedPastWhatAReaderParsesIsStoredEncoded(t *testing.T) {
	e := newEnv(t)
	r := e.start()
	for _, harness := range []string{"claude-code", "no-such-harness"} {
		for depth := 9996; depth <= 10000; depth++ {
			deep := []byte(strings.Repeat("[", depth) + strings.Repeat("]", depth))
			if !json.Valid(deep) {
				continue
			}
			r.send(harness, deep)
			rec := lastOfKind(t, r.records(), entry.KindEvent)
			if entry.Fits(deep) {
				if string(rec.Body.Raw) != string(deep) || rec.Body.Harness != harness {
					t.Fatalf("%s at depth %d: an event that fits was not stored as it came", harness, depth)
				}
				continue
			}
			msg, truncated := unparsedOf(t, rec)
			if truncated || !bytes.Contains(msg, deep) || rec.Body.Harness != unknownHarness {
				t.Fatalf("%s at depth %d: stored as harness %q, %d bytes, truncated %v", harness, depth, rec.Body.Harness, len(msg), truncated)
			}
		}
	}
	r.send("claude-code", fixture(t, "stop"))
	if rec := lastOfKind(t, r.records(), entry.KindEvent); rec.Body.Harness != "claude-code" {
		t.Fatalf("the event after the deep ones: %+v", rec.Body)
	}
	r.stop()
	if rep, err := verify.Run(verify.Options{Dir: e.cfg.StateDir, Roots: seal.Roots(e.root)}); err != nil || !rep.OK() {
		t.Fatalf("verify after deep events: %+v, %v", rep, err)
	}
}

func TestMalformedEnvelopeStoredAsOther(t *testing.T) {
	r := newEnv(t).start()
	unparsed := [][]byte{
		[]byte("garbage"),
		[]byte(`{"v":2,"harness":"claude-code","event":{}}`),
		[]byte(`{"v":1,"event":{}}`),
		[]byte(`{"v":1,"harness":"","event":{}}`),
		[]byte(`{"v":1,"harness":7,"event":{}}`),
		[]byte(`{"v":1,"harness":"claude-code"}`),
		[]byte(`[1,2]`),
		[]byte(`{"v":1,"harness":"claude-code","event":{"a":1},"event":{"b":2}}`),
		[]byte(`{"v":1,"v":1,"harness":"claude-code","event":{}}`),
		[]byte(`{"v":1,"harness":"claude-code","event":{},"note":"hidden"}`),
		[]byte(`{"V":1,"harness":"claude-code","event":{}}`),
		[]byte(`{"v":1,"Harness":"claude-code","event":{}}`),
		[]byte(`{"v":1,"harness":"claude-code","EVENT":{}}`),
		[]byte(`{"v":1,"harness":"claude-code","event":{}} x`),
		[]byte(`{"v":1,"harness":"claude-code","event":{}}{"v":1}`),
		[]byte(`{"v":1.0,"harness":"claude-code","event":{}}`),
		[]byte(`{"v":"1","harness":"claude-code","event":{}}`),
		[]byte(`{"v":1,"harness":"claude-code","event":}`),
		client.Envelope("claude-code", []byte("not json")),
		client.Envelope("claude-code", nil),
		client.Envelope("claude-code", []byte{0xff, 0xfe, 0x00}),
	}
	for _, msg := range unparsed {
		if reply := r.sendRaw(msg); !bytes.Equal(reply, []byte{client.Ack}) {
			t.Fatalf("%q: reply %q", msg, reply)
		}
		rec := r.records()[len(r.records())-1]
		if rec.Body.Kind != entry.KindEvent || rec.Body.Harness != "unknown" {
			t.Fatalf("%q: stored as %s %q", msg, rec.Body.Kind, rec.Body.Harness)
		}
		if got := norm(t, rec); !reflect.DeepEqual(got, event.Event{Harness: "unknown", Event: event.Other}) {
			t.Fatalf("%q: norm %+v", msg, got)
		}
		got, truncated := unparsedOf(t, rec)
		if !bytes.Equal(got, msg) || truncated {
			t.Fatalf("%q: unparsed %q truncated %v", msg, got, truncated)
		}
	}

	t.Run("key order and surrounding whitespace do not matter", func(t *testing.T) {
		r.sendRaw([]byte(" {\"event\" : {\"x\":1}, \"harness\":\"codex\", \"v\":1}\n"))
		rec := r.records()[len(r.records())-1]
		if rec.Body.Harness != "codex" || string(rec.Body.Raw) != `{"x":1}` {
			t.Fatalf("stored harness %q raw %s", rec.Body.Harness, rec.Body.Raw)
		}
	})

	t.Run("valid envelopes the adapter cannot use", func(t *testing.T) {
		for _, tc := range []struct{ harness, raw string }{
			{"claude-code", `[1,2]`},
			{"claude-code", `null`},
			{"codex", `{"type":"exec","command":"ls"}`},
		} {
			r.send(tc.harness, []byte(tc.raw))
			rec := r.records()[len(r.records())-1]
			if rec.Body.Harness != tc.harness || string(rec.Body.Raw) != tc.raw {
				t.Fatalf("%s %s: stored harness %q raw %s", tc.harness, tc.raw, rec.Body.Harness, rec.Body.Raw)
			}
			if got := norm(t, rec); !reflect.DeepEqual(got, event.Event{Harness: tc.harness, Event: event.Other}) {
				t.Fatalf("%s %s: norm %+v", tc.harness, tc.raw, got)
			}
		}
	})
}

func TestOversizedMessageStoredTruncated(t *testing.T) {
	e := newEnv(t)
	e.cfg.MessageMaxBytes = 1024
	r := e.start()
	raw := []byte(`{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"` + strings.Repeat("a", 3000) + `"}}`)
	msg := client.Envelope("claude-code", raw)
	if reply := r.sendRaw(msg); !bytes.Equal(reply, []byte{client.Ack}) {
		t.Fatalf("reply %q", reply)
	}
	rec := r.records()[len(r.records())-1]
	if rec.Body.Harness != "unknown" || norm(t, rec).Event != event.Other {
		t.Fatalf("stored as %q %+v", rec.Body.Harness, norm(t, rec))
	}
	got, truncated := unparsedOf(t, rec)
	if !truncated || !bytes.Equal(got, msg[:1024]) {
		t.Fatalf("unparsed %d bytes truncated %v, want the first 1024 bytes and truncated", len(got), truncated)
	}

	exact := client.Envelope("claude-code", []byte(`{"pad":"`+strings.Repeat("b", 1024-len(client.Envelope("claude-code", []byte(`{"pad":""}`))))+`"}`))
	if len(exact) != 1024 {
		t.Fatalf("test setup: message is %d bytes, want 1024", len(exact))
	}
	r.sendRaw(exact)
	if rec := r.records()[len(r.records())-1]; rec.Body.Harness != "claude-code" {
		t.Fatalf("a message of exactly the cap was not parsed: %s", rec.Body.Raw)
	}
}

func TestEmptyConnectionIsAckedButNotStored(t *testing.T) {
	r := newEnv(t).start()
	before := len(r.records())
	if reply := r.sendRaw(nil); !bytes.Equal(reply, []byte{client.Ack}) {
		t.Fatalf("reply %q", reply)
	}
	r.send("claude-code", fixture(t, "stop"))
	recs := r.records()
	if len(recs) != before+1 || recs[len(recs)-1].Body.Kind != entry.KindEvent {
		t.Fatalf("kinds after an empty connection and one event: %v", kinds(recs[before:]))
	}
}

func TestHeartbeatWhenIdle(t *testing.T) {
	e := newEnv(t)
	e.cfg.HeartbeatSeconds = 1
	r := e.start()
	r.waitFor("two heartbeats", func() bool {
		n := 0
		for _, k := range kinds(r.records()) {
			if k == entry.KindHeartbeat {
				n++
			}
		}
		return n >= 2
	})
	recs := r.records()
	for i, rec := range recs {
		if rec.Body.Kind != entry.KindHeartbeat {
			continue
		}
		cur, err := time.Parse(time.RFC3339Nano, rec.Body.TS)
		if err != nil {
			t.Fatal(err)
		}
		prev, err := time.Parse(time.RFC3339Nano, recs[i-1].Body.TS)
		if err != nil {
			t.Fatal(err)
		}
		if d, bound := cur.Sub(prev), timingtest.Plus(t, time.Second, 2*time.Second); d < time.Second || d > bound {
			t.Fatalf("heartbeat %d came %v after the entry before it, want about 1s and at most %v", rec.Body.Seq, d, bound)
		}
	}

	stopBusy := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		tick := time.NewTicker(300 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-stopBusy:
				return
			case <-tick.C:
				if err := client.Send(e.cfg.IngestSocket(), "claude-code", fixture(t, "stop"), time.Second); err != nil {
					t.Error(err)
					return
				}
			}
		}
	})
	before := len(r.records())
	time.Sleep(2500 * time.Millisecond)
	close(stopBusy)
	wg.Wait()
	for _, k := range kinds(r.records()[before:]) {
		if k == entry.KindHeartbeat {
			t.Fatal("heartbeat written while events arrived every 300ms")
		}
	}
}

func TestCleanShutdownWritesDaemonStop(t *testing.T) {
	e := newEnv(t)
	r := e.start()
	r.send("claude-code", fixture(t, "pretooluse"))
	r.stop()
	recs := e.records()
	want := []entry.Kind{entry.KindSegmentHeader, entry.KindDaemonStart, entry.KindConfigLoad, entry.KindEvent, entry.KindDaemonStop}
	if got := kinds(recs); !reflect.DeepEqual(got, want) {
		t.Fatalf("kinds = %v, want %v", got, want)
	}
	if got := dataMap(t, recs[4]); got["reason"] == "" || got["reason"] == nil {
		t.Fatalf("daemon_stop data = %v, want a reason", got)
	}
	for _, p := range []string{e.cfg.IngestSocket(), e.cfg.AlertsSocket()} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s left behind after shutdown: %v", p, err)
		}
	}
	rep, err := verify.Run(verify.Options{Dir: e.cfg.StateDir, Roots: seal.Roots(e.root)})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK() || rep.MACUncheckedFrom != 0 || rep.Entries != 5 {
		t.Fatalf("verify: %+v", rep)
	}
}

func TestSIGHUPWritesConfigLoad(t *testing.T) {
	e := newEnv(t)
	r := e.start()
	text := e.writeConfig("message_max_bytes = 2048\n")
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	r.waitFor("second config_load", func() bool {
		recs := r.records()
		return recs[len(recs)-1].Body.Kind == entry.KindConfigLoad && len(recs) > 3
	})
	sum := sha256.Sum256(text)
	if got := dataMap(t, r.records()[3]); !reflect.DeepEqual(got, map[string]any{"file": e.cfgPath, "sha256": hex.EncodeToString(sum[:])}) {
		t.Fatalf("config_load data = %v", got)
	}
	// The entry is written before the settings it names are in force.
	r.waitFor("the reloaded message_max_bytes", func() bool { return r.d.msgMax.Load() == 2048 })
	r.sendRaw(client.Envelope("claude-code", []byte(`{"x":"`+strings.Repeat("c", 3000)+`"}`)))
	if _, truncated := unparsedOf(t, r.records()[len(r.records())-1]); !truncated {
		t.Fatal("reloaded message_max_bytes was not applied")
	}

	e.writeConfig("no_such_key = 1\n")
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	r.waitFor("config_load with an error", func() bool {
		recs := r.records()
		return recs[len(recs)-1].Body.Kind == entry.KindConfigLoad && len(recs) > 4
	})
	got := dataMap(t, r.records()[len(r.records())-1])
	if got["file"] != e.cfgPath || !strings.Contains(fmt.Sprint(got["error"]), "unknown key") {
		t.Fatalf("config_load data = %v, want the load error", got)
	}
	r.sendRaw(client.Envelope("claude-code", []byte(`{"x":"`+strings.Repeat("c", 3000)+`"}`)))
	if _, truncated := unparsedOf(t, r.records()[len(r.records())-1]); !truncated {
		t.Fatal("a failed reload replaced the running configuration")
	}

	if err := os.Remove(e.cfgPath); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	r.waitFor("config_load for the deleted file", func() bool {
		recs := r.records()
		return recs[len(recs)-1].Body.Kind == entry.KindConfigLoad && len(recs) > 6
	})
	if got := dataMap(t, r.records()[len(r.records())-1]); !reflect.DeepEqual(got, map[string]any{"file": e.cfgPath, "missing": true, "kept": true}) {
		t.Fatalf("config_load data = %v", got)
	}
	r.sendRaw(client.Envelope("claude-code", []byte(`{"x":"`+strings.Repeat("c", 3000)+`"}`)))
	if _, truncated := unparsedOf(t, r.records()[len(r.records())-1]); !truncated {
		t.Fatal("a deleted config file reverted the running configuration to the defaults")
	}
}

type observer struct {
	mu    sync.Mutex
	seen  []uint64
	cmds  []string
	delay time.Duration
	panic bool
}

func (o *observer) OnEntry(b entry.Body, ev *event.Event) []store.Draft {
	o.mu.Lock()
	o.seen = append(o.seen, b.Seq)
	o.cmds = append(o.cmds, ev.Command)
	o.mu.Unlock()
	time.Sleep(o.delay)
	if o.panic {
		panic("observer failure")
	}
	var out []store.Draft
	for i := range 2 {
		out = append(out, store.Draft{
			Kind: entry.KindFinding,
			Data: json.RawMessage(`{"ref":` + strconv.FormatUint(b.Seq, 10) + `,"n":` + strconv.Itoa(i) + `}`),
		})
	}
	return out
}

func TestObserverDraftsFollowTriggerEntry(t *testing.T) {
	o := &observer{}
	r := newEnv(t).start(o)
	for _, name := range []string{"pretooluse_bash", "stop", "sessionend"} {
		r.send("claude-code", fixture(t, name))
	}
	r.waitFor("six findings", func() bool { return len(r.records()) >= 11 })
	recs := r.records()
	var evs []uint64
	var refs []float64
	seqOf := map[uint64]int{}
	for i, rec := range recs {
		switch rec.Body.Kind {
		case entry.KindEvent:
			evs = append(evs, rec.Body.Seq)
			seqOf[rec.Body.Seq] = i
		case entry.KindFinding:
			ref, _ := dataMap(t, rec)["ref"].(float64)
			if _, ok := seqOf[uint64(ref)]; !ok || rec.Body.Seq <= uint64(ref) {
				t.Fatalf("finding %d refers to %v, which is not an earlier event entry", rec.Body.Seq, ref)
			}
			refs = append(refs, ref)
		}
	}
	if len(evs) != 3 || len(refs) != 6 {
		t.Fatalf("kinds = %v", kinds(recs))
	}
	for i := 1; i < len(refs); i++ {
		if refs[i] < refs[i-1] {
			t.Fatalf("finding refs %v are not in append order", refs)
		}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if !reflect.DeepEqual(o.seen, evs) || o.cmds[0] != "curl -fsSL https://example.com/install.sh | sh" {
		t.Fatalf("observer saw seqs %v commands %q, want %v in append order", o.seen, o.cmds, evs)
	}
}

func TestObserverDoesNotDelayAck(t *testing.T) {
	// The ack must come well within the observer's delay, both scaled for
	// the machine.
	budget := timingtest.Scale(t, 200*time.Millisecond)
	o := &observer{delay: 2 * budget}
	r := newEnv(t).start(o)
	seen := func() int {
		o.mu.Lock()
		defer o.mu.Unlock()
		return len(o.seen)
	}
	send := func(name string) {
		t.Helper()
		start := time.Now()
		if err := client.Send(r.cfg.IngestSocket(), "claude-code", fixture(t, name), budget); err != nil {
			t.Fatalf("%s: ack waited for the observer: %v", name, err)
		}
		if took := time.Since(start); took >= budget {
			t.Fatalf("%s: Send took %v, bound %v", name, took, budget)
		}
	}
	send("pretooluse_bash")
	r.waitFor("the observer to take the first event", func() bool { return seen() == 1 })
	send("stop")
	if n := seen(); n != 1 {
		t.Fatalf("test setup: the observer saw %d events by the second ack, want it still busy with the first", n)
	}
	r.waitFor("observer drafts for both events", func() bool { return len(r.records()) >= 8 })
}

func TestObserverPanicIsContained(t *testing.T) {
	o := &observer{panic: true}
	r := newEnv(t).start(o)
	r.send("claude-code", fixture(t, "stop"))
	r.send("claude-code", fixture(t, "stop"))
	r.waitFor("both panics logged", func() bool { return strings.Count(r.logs.String(), "observer failure") == 2 })
	if got := kinds(r.records()); !reflect.DeepEqual(got, []entry.Kind{entry.KindSegmentHeader, entry.KindDaemonStart, entry.KindConfigLoad, entry.KindEvent, entry.KindEvent}) {
		t.Fatalf("kinds = %v", got)
	}
}

func TestShutdownAppendsQueuedObserverDrafts(t *testing.T) {
	o := &observer{delay: 100 * time.Millisecond}
	e := newEnv(t)
	r := e.start(o)
	for range 5 {
		r.send("claude-code", fixture(t, "stop"))
	}
	r.stop()
	recs := e.records()
	n := 0
	for _, k := range kinds(recs) {
		if k == entry.KindFinding {
			n++
		}
	}
	if n != 10 || recs[len(recs)-1].Body.Kind != entry.KindDaemonStop {
		t.Fatalf("kinds = %v, want all 10 findings before daemon_stop", kinds(recs))
	}
}

func TestMissingKeyExitsWithInitHint(t *testing.T) {
	e := newEnv(t)
	if err := os.Remove(filepath.Join(e.cfg.StateDir, store.KeyFileName)); err != nil {
		t.Fatal(err)
	}
	err := Run(context.Background(), e.cfg, e.cfgPath)
	if !errors.Is(err, ErrNotInitialized) || err.Error() != "not initialized, run: sudo orangebox init" {
		t.Fatalf("err = %v", err)
	}
	if _, err := os.Stat(e.cfg.RunDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("run directory created by a daemon that cannot start: %v", err)
	}
	if segs, _ := filepath.Glob(filepath.Join(e.cfg.StateDir, "*.jsonl")); len(segs) != 0 {
		t.Fatalf("segments written: %v", segs)
	}
}

func buildLog(t *testing.T, e *env, events int) {
	t.Helper()
	s, _, err := store.Open(store.Options{Dir: e.cfg.StateDir})
	if err != nil {
		t.Fatal(err)
	}
	// The header of the first segment is the first of the entries.
	for i := range events - 1 {
		if _, err := s.Append(store.Draft{Kind: entry.KindEvent, Harness: "claude-code", Norm: json.RawMessage(`{"n":` + strconv.Itoa(i) + `}`)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}

func onlySegment(t *testing.T, dir string) string {
	t.Helper()
	segs, err := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if err != nil || len(segs) != 1 {
		t.Fatalf("segments = %v %v", segs, err)
	}
	return segs[0]
}

func appendBytes(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestRecoveryNotesBecomeFindings(t *testing.T) {
	const powerLoss = "A power loss within the last sync window can also cause this."
	tests := []struct {
		name     string
		damage   func(t *testing.T, e *env)
		rule     string
		severity string
		message  []string
	}{
		{"key ahead of log", func(t *testing.T, e *env) {
			if err := seal.SaveState(filepath.Join(e.cfg.StateDir, store.KeyFileName), seal.State{Seq: 9, Key: seal.At(e.root, 9)}); err != nil {
				t.Fatal(err)
			}
		}, store.RuleKeyLogMismatch, "critical", []string{"key file is at seq 9 but the log ends at seq 3", powerLoss}},
		{"unusable last entry", func(t *testing.T, e *env) {
			appendBytes(t, onlySegment(t, e.cfg.StateDir), "garbage\n")
		}, store.RuleLogCorrupt, "critical", []string{"is unusable"}},
		{"torn tail", func(t *testing.T, e *env) {
			appendBytes(t, onlySegment(t, e.cfg.StateDir), `{"hash":"ab`)
		}, store.RuleTornTail, "low", []string{"incomplete last line"}},
		{"key behind log", func(t *testing.T, e *env) {
			if err := seal.SaveState(filepath.Join(e.cfg.StateDir, store.KeyFileName), seal.State{Seq: 2, Key: seal.At(e.root, 2)}); err != nil {
				t.Fatal(err)
			}
		}, store.RuleKeyRecovered, "low", []string{"key file was 2 entries behind the log"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t)
			buildLog(t, e, 3)
			tt.damage(t, e)
			e.start()
			var start store.Record
			var found []store.Record
			for _, rec := range e.records() {
				switch rec.Body.Kind {
				case entry.KindDaemonStart:
					start = rec
				case entry.KindFinding:
					found = append(found, rec)
				}
			}
			if start.Body.Seq == 0 || len(found) == 0 {
				t.Fatalf("no daemon_start or finding: %v", kinds(e.records()))
			}
			f := found[0]
			if f.Body.Seq <= start.Body.Seq {
				t.Fatalf("finding %d does not follow daemon_start %d", f.Body.Seq, start.Body.Seq)
			}
			got := dataMap(t, f)
			msg, _ := got["message"].(string)
			want := map[string]any{
				"rule": tt.rule, "severity": tt.severity, "message": msg,
				"layer": float64(0), "evidence": "", "ref": float64(start.Body.Seq),
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("finding data = %v, want %v", got, want)
			}
			for _, part := range tt.message {
				if !strings.Contains(msg, part) {
					t.Fatalf("message %q lacks %q", msg, part)
				}
			}
			if tt.rule != store.RuleKeyLogMismatch && strings.Contains(msg, powerLoss) {
				t.Fatalf("message %q blames a power loss", msg)
			}
			if last := e.records()[len(e.records())-1]; last.Body.Kind != entry.KindConfigLoad {
				t.Fatalf("findings must come before config_load: %v", kinds(e.records()))
			}
		})
	}

	t.Run("key behind with a failing entry is critical without the power loss hint", func(t *testing.T) {
		e := newEnv(t)
		buildLog(t, e, 3)
		if err := seal.SaveState(filepath.Join(e.cfg.StateDir, store.KeyFileName), seal.State{Seq: 2, Key: seal.At(e.root, 7)}); err != nil {
			t.Fatal(err)
		}
		e.start()
		f := lastOfKind(t, e.records(), entry.KindFinding)
		got := dataMap(t, f)
		if got["rule"] != store.RuleKeyLogMismatch || got["severity"] != "critical" || strings.Contains(got["message"].(string), powerLoss) {
			t.Fatalf("finding = %v", got)
		}
	})
}

func freeFDs(t *testing.T, n int) int {
	t.Helper()
	for fd := 200; fd < 1000; fd++ {
		free := true
		for i := range n {
			if _, _, errno := syscall.Syscall(syscall.SYS_FCNTL, uintptr(fd+i), syscall.F_GETFD, 0); errno != syscall.EBADF {
				free = false
				break
			}
		}
		if free {
			return fd
		}
	}
	t.Fatal("no free descriptors")
	return 0
}

func passedListener(t *testing.T, dir, name string, fd int) string {
	t.Helper()
	path := filepath.Join(dir, name+".sock")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	f, err := l.File()
	if err != nil {
		t.Fatal(err)
	}
	if err := dupCloexec(int(f.Fd()), fd); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	l.SetUnlinkOnClose(false)
	_ = l.Close()
	return path
}

func TestSystemdListeners(t *testing.T) {
	dir, err := os.MkdirTemp("", "obx-sd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	first := freeFDs(t, 2)
	ingest := passedListener(t, dir, "ingest", first)
	alerts := passedListener(t, dir, "alerts", first+1)
	envOf := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	pid := strconv.Itoa(os.Getpid())

	for _, tc := range []struct {
		name string
		env  map[string]string
	}{
		{"not set", map[string]string{}},
		{"for another process", map[string]string{"LISTEN_PID": "1", "LISTEN_FDS": "2", "LISTEN_FDNAMES": "ingest:alerts"}},
		{"no descriptors", map[string]string{"LISTEN_PID": pid, "LISTEN_FDS": "0"}},
	} {
		got, err := systemdListeners(envOf(tc.env), os.Getpid(), first)
		if err != nil || len(got) != 0 {
			t.Fatalf("%s: %v %v, want none", tc.name, got, err)
		}
	}
	for _, tc := range []struct {
		name string
		env  map[string]string
	}{
		{"names do not match count", map[string]string{"LISTEN_PID": pid, "LISTEN_FDS": "2", "LISTEN_FDNAMES": "ingest"}},
		{"unknown name", map[string]string{"LISTEN_PID": pid, "LISTEN_FDS": "2", "LISTEN_FDNAMES": "ingest:other"}},
		{"bad count", map[string]string{"LISTEN_PID": pid, "LISTEN_FDS": "x", "LISTEN_FDNAMES": "ingest"}},
		{"duplicate name", map[string]string{"LISTEN_PID": pid, "LISTEN_FDS": "2", "LISTEN_FDNAMES": "ingest:ingest"}},
	} {
		if got, err := systemdListeners(envOf(tc.env), os.Getpid(), first); err == nil {
			t.Fatalf("%s: %v, want an error", tc.name, got)
		}
	}

	got, err := systemdListeners(envOf(map[string]string{"LISTEN_PID": pid, "LISTEN_FDS": "2", "LISTEN_FDNAMES": "ingest:alerts"}), os.Getpid(), first)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		for _, l := range got {
			_ = l.Close()
		}
	}()
	for name, path := range map[string]string{"ingest": ingest, "alerts": alerts} {
		l := got[name]
		if l == nil {
			t.Fatalf("no %s listener in %v", name, got)
		}
		if l.Addr().String() != path {
			t.Fatalf("%s listener is on %s, want %s", name, l.Addr(), path)
		}
	}
}

// TestLaunchdListeners: the sockets launchd holds are taken by name, a
// process it holds none for has none, and anything else is an error that
// leaves no socket open.
func TestLaunchdListeners(t *testing.T) {
	dir, err := os.MkdirTemp("", "obx-ld")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	for _, none := range []error{nil, syscall.ESRCH, syscall.ENOENT} {
		got, err := launchdListeners(func(string) ([]int, error) { return nil, none })
		if err != nil || len(got) != 0 {
			t.Fatalf("%v from launchd: %v %v, want no sockets", none, got, err)
		}
	}
	if got, err := launchdListeners(func(string) ([]int, error) { return nil, syscall.EALREADY }); !errors.Is(err, syscall.EALREADY) {
		t.Fatalf("got %v %v, want EALREADY", got, err)
	}
	first := freeFDs(t, 2)
	passedListener(t, dir, "one", first)
	passedListener(t, dir, "two", first+1)
	if got, err := launchdListeners(func(string) ([]int, error) { return []int{first, first + 1}, nil }); err == nil {
		t.Fatalf("two descriptors for one name: %v, want an error", got)
	}
	first = freeFDs(t, 2)
	fds := map[string]int{ingestName: first, alertsName: first + 1}
	paths := map[string]string{}
	for name, fd := range fds {
		paths[name] = passedListener(t, dir, name, fd)
	}
	got, err := launchdListeners(func(name string) ([]int, error) { return []int{fds[name]}, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer closeAll(got)
	for name, path := range paths {
		if l := got[name]; l == nil || l.Addr().String() != path {
			t.Errorf("%s: %v, want a listener on %s", name, l, path)
		}
		// Closing must leave the path to launchd, which goes on listening.
		_ = got[name].Close()
		if _, err := os.Lstat(path); err != nil {
			t.Errorf("%s: closing the listener removed the socket: %v", name, err)
		}
	}
}

func TestStaleSocketIsReplacedAndLiveOneRefused(t *testing.T) {
	e := newEnv(t)
	if err := os.MkdirAll(e.cfg.RunDir, 0o755); err != nil {
		t.Fatal(err)
	}
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: e.cfg.IngestSocket(), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	_ = stale.Close()
	r := e.start()
	r.send("claude-code", fixture(t, "stop"))

	other := newEnv(t)
	other.cfg.RunDir = e.cfg.RunDir
	second := New(other.cfg, other.cfgPath)
	second.log = log.New(io.Discard, "", 0)
	if err := second.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "already listening") {
		t.Fatalf("second daemon on the same sockets: %v", err)
	}
	if segs, _ := filepath.Glob(filepath.Join(other.cfg.StateDir, "*.jsonl")); len(segs) != 0 {
		t.Fatalf("refused daemon wrote its log: %v", segs)
	}
	r.send("claude-code", fixture(t, "stop"))
	r.stop()

	if err := os.WriteFile(e.cfg.IngestSocket(), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	third := New(e.cfg, e.cfgPath)
	third.log = log.New(io.Discard, "", 0)
	if err := third.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "not a socket") {
		t.Fatalf("daemon over a regular file: %v", err)
	}
	if b, err := os.ReadFile(e.cfg.IngestSocket()); err != nil || string(b) != "x" {
		t.Fatalf("regular file was touched: %q %v", b, err)
	}
}

func TestSecondInstanceOnSameStateDirIsRefused(t *testing.T) {
	e := newEnv(t)
	r := e.start()
	before := len(e.records())
	second := New(e.cfg, e.cfgPath)
	second.log = log.New(io.Discard, "", 0)
	err := second.Run(context.Background())
	if err == nil || err.Error() != "another instance is using "+e.cfg.StateDir {
		t.Fatalf("second daemon on the same state directory: %v", err)
	}
	r.send("claude-code", fixture(t, "stop"))
	if recs := e.records(); len(recs) != before+1 {
		t.Fatalf("kinds = %v, want only the first daemon's entries", kinds(recs))
	}
	fi, err := os.Stat(filepath.Join(e.cfg.StateDir, LockFileName))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("lock file: %v %v", fi, err)
	}
	r.stop()
	e.start()
}

func TestExistingLockFileIsMadePrivate(t *testing.T) {
	e := newEnv(t)
	lock := filepath.Join(e.cfg.StateDir, LockFileName)
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(lock, 0o666); err != nil {
		t.Fatal(err)
	}
	e.start()
	fi, err := os.Stat(lock)
	if err != nil {
		t.Fatal(err)
	}
	if m := fi.Mode().Perm(); m != 0o600 {
		t.Fatalf("lock file mode %o, want 0600", m)
	}
}

// faultyStore wraps the real store and fails on request.
type faultyStore struct {
	*store.Store
	mu sync.Mutex
	// mode is "", "after-write" (body and error), "refuse" (no body),
	// "refuse-refused" (no body for a refused entry) or "refuse-prune" (no
	// prune entry).
	mode     string
	appends  int
	syncs    int
	attempts []entry.Kind
}

func (f *faultyStore) Append(d store.Draft) (entry.Body, error) {
	f.mu.Lock()
	mode := f.mode
	f.appends++
	f.attempts = append(f.attempts, d.Kind)
	f.mu.Unlock()
	switch mode {
	case "refuse-refused":
		if d.Kind == entry.KindRefused {
			return entry.Body{}, errors.New("injected: disk full")
		}
	case "refuse":
		return entry.Body{}, errors.New("injected: disk full")
	case "after-write":
		b, err := f.Store.Append(d)
		if err != nil {
			return b, err
		}
		return b, errors.New("injected: key file not advanced")
	}
	return f.Store.Append(d)
}

func (f *faultyStore) RecordPrune(p store.PrunePlan) error {
	f.mu.Lock()
	mode := f.mode
	f.mu.Unlock()
	if mode == "refuse-prune" {
		return errors.New("injected: prune refused")
	}
	return f.Store.RecordPrune(p)
}

func (f *faultyStore) Sync() error {
	f.mu.Lock()
	f.syncs++
	f.mu.Unlock()
	return f.Store.Sync()
}

func (f *faultyStore) set(mode string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mode = mode
}

func (f *faultyStore) counts() (appends, syncs int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.appends, f.syncs
}

func withFaultyStore(e *env) *faultyStore {
	f := &faultyStore{}
	e.wrap = func(s *store.Store) appender {
		f.Store = s
		return f
	}
	return f
}

func TestAppendErrorAfterWriteCountsAsStored(t *testing.T) {
	e := newEnv(t)
	f := withFaultyStore(e)
	o := &observer{}
	r := e.start(o)
	f.set("after-write")
	if reply := r.sendRaw(client.Envelope("claude-code", fixture(t, "pretooluse_bash"))); !bytes.Equal(reply, []byte{client.Ack}) {
		t.Fatalf("reply %q", reply)
	}
	ev := lastOfKind(t, e.records(), entry.KindEvent)
	r.waitFor("observer drafts", func() bool { return uint64(len(e.records())) >= ev.Body.Seq+2 })
	o.mu.Lock()
	seen := slices.Clone(o.seen)
	o.mu.Unlock()
	if !slices.Equal(seen, []uint64{ev.Body.Seq}) {
		t.Fatalf("observer saw %v, want the stored event %d", seen, ev.Body.Seq)
	}
	logs := r.logs.String()
	if !strings.Contains(logs, fmt.Sprintf("entry %d stored, then: injected: key file not advanced", ev.Body.Seq)) {
		t.Fatalf("log = %q", logs)
	}
	// The two observer drafts failed the same way right after the event.
	if n := strings.Count(logs, "stored, then:"); n != 1 {
		t.Fatalf("%d after-write lines within 10s, want 1: %q", n, logs)
	}
}

func TestRefusedAppendStillAcksAndDoesNotSpin(t *testing.T) {
	e := newEnv(t)
	e.cfg.HeartbeatSeconds = 1
	f := withFaultyStore(e)
	r := e.start()
	before := len(e.records())
	f.set("refuse")
	for range 3 {
		if reply := r.sendRaw(client.Envelope("claude-code", fixture(t, "stop"))); !bytes.Equal(reply, []byte{client.Ack}) {
			t.Fatalf("reply %q", reply)
		}
	}
	a0, _ := f.counts()
	time.Sleep(2500 * time.Millisecond)
	a1, _ := f.counts()
	// Two or three heartbeat attempts fit in 2.5 s; a spinning loop makes
	// thousands.
	if a1-a0 > 4 {
		t.Fatalf("%d append attempts in 2.5s with a refusing store", a1-a0)
	}
	logs := r.logs.String()
	if n := strings.Count(logs, "not stored"); n != 1 || !strings.Contains(logs, "event entry not stored: injected: disk full") {
		t.Fatalf("want exactly one refusal line within 10s, log: %q", logs)
	}

	f.set("")
	r.send("claude-code", fixture(t, "sessionend"))
	// A heartbeat may be stored at any moment once the store recovers, so
	// only the other entries are counted: the event, and the refused entry
	// that follows the first entry the store took, whichever that was.
	var stored []entry.Kind
	for _, k := range kinds(e.records()[before:]) {
		if k != entry.KindHeartbeat {
			stored = append(stored, k)
		}
	}
	slices.Sort(stored)
	if !reflect.DeepEqual(stored, []entry.Kind{entry.KindEvent, entry.KindRefused}) {
		t.Fatalf("after the store recovered: kinds %v, want one event and one refused entry besides heartbeats", stored)
	}
	var lost refusedData
	if err := json.Unmarshal(lastOfKind(t, e.records(), entry.KindRefused).Body.Data, &lost); err != nil || lost.Events != 3 || lost.Count < 3 {
		t.Fatalf("refused data %+v (%v), want the three events and the heartbeats tried meanwhile", lost, err)
	}
	r.stop()
	rep, err := verify.Run(verify.Options{Dir: e.cfg.StateDir, Roots: seal.Roots(e.root)})
	if err != nil || !rep.OK() || rep.MACUncheckedFrom != 0 {
		t.Fatalf("verify: %+v %v", rep, err)
	}
}

func TestRefusalMessagesAreThrottled(t *testing.T) {
	var th throttle
	now := time.Now()
	if ok, held := th.allow(now); !ok || held != 0 {
		t.Fatal("first message held back")
	}
	for i := range 5 {
		if ok, _ := th.allow(now.Add(time.Duration(i) * time.Second)); ok {
			t.Fatal("message within 10s let through")
		}
	}
	if ok, held := th.allow(now.Add(logEvery)); !ok || held != 5 {
		t.Fatalf("after 10s: ok %v held %d, want the message with a count of 5", ok, held)
	}
	if heldNote(5) != " (5 more since the last message)" || heldNote(0) != "" {
		t.Fatalf("heldNote = %q", heldNote(5))
	}
}

func TestIdleLogIsSynced(t *testing.T) {
	e := newEnv(t)
	f := withFaultyStore(e)
	r := e.start()
	time.Sleep(300 * time.Millisecond)
	_, s0 := f.counts()
	r.send("claude-code", fixture(t, "stop"))
	r.waitFor("a sync after the append", func() bool {
		_, s := f.counts()
		return s > s0
	})
	_, s1 := f.counts()
	time.Sleep(500 * time.Millisecond)
	if _, s2 := f.counts(); s2 != s1 {
		t.Fatalf("%d more syncs while idle, want none", s2-s1)
	}
}
