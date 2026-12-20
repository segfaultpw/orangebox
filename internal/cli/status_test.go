package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/client"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/event"
	"github.com/segfaultpw/orangebox/internal/store"
)

// fakeDaemon listens on a socket and answers every connection with reply,
// or closes it without answering when reply is nil.
func fakeDaemon(t *testing.T, reply []byte) string {
	t.Helper()
	sock := shortSocket(t)
	var lc net.ListenConfig
	l, err := lc.Listen(context.Background(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = io.ReadAll(c)
			if reply != nil {
				_, _ = c.Write(reply)
			}
			_ = c.Close()
		}
	}()
	return sock
}

func TestCheckDaemon(t *testing.T) {
	ok := checkDaemon(fakeDaemon(t, []byte{client.Ack}))
	if !ok.ok || !strings.HasSuffix(ok.text, " accepts events") {
		t.Fatalf("acking daemon: %+v", ok)
	}
	for _, tc := range []struct {
		sock, want string
	}{
		{fakeDaemon(t, []byte{0}), "answered 0x0, not the daemon's ack"},
		{fakeDaemon(t, nil), "accepted a connection but did not answer: EOF"},
		{filepath.Join(t.TempDir(), "absent.sock"), "is not reachable: no such file or directory"},
	} {
		ch := checkDaemon(tc.sock)
		if ch.ok || !strings.Contains(ch.text, tc.want) {
			t.Errorf("%s: %+v, want a failure with %q", tc.sock, ch, tc.want)
		}
	}
}

func TestCheckHooks(t *testing.T) {
	write := func(text string) string {
		p := filepath.Join(t.TempDir(), "50-orangebox.json")
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ok := checkHooks(write(`{"hooks":{
		"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"\"/usr/bin/orangebox\" hook --harness claude-code"}]}],
		"Stop":[{"hooks":[{"type":"command","command":"other"}]},{"hooks":[{"type":"command","command":"orangebox hook"}]}],
		"SessionEnd":[{"hooks":[{"type":"command","command":"/usr/bin/orangeboxd"}]}]}}`))
	if !ok.ok || !strings.HasSuffix(ok.text, " runs orangebox on 2 hook events") {
		t.Fatalf("registered: %+v", ok)
	}
	for _, tc := range []struct {
		path, want string
	}{
		{filepath.Join(t.TempDir(), "absent.json"), " not found, so the hooks are not registered"},
		{write(`{"hooks":`), " is not a valid settings file"},
		{write(`{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"/usr/bin/orangeboxd"}]}]}}`), " does not run the orangebox binary"},
		{write(`{}`), " does not run the orangebox binary"},
		{t.TempDir(), "cannot read "},
	} {
		ch := checkHooks(tc.path)
		if ch.ok || !strings.Contains(ch.text, tc.want) {
			t.Errorf("%s: %+v, want a failure with %q", tc.path, ch, tc.want)
		}
	}
}

func TestStatusNotifier(t *testing.T) {
	scan := func(t *testing.T, kinds ...entry.Kind) check {
		t.Helper()
		l := newTestLog(t)
		l.event(event.Event{Event: event.Stop}, "")
		for _, k := range kinds {
			l.kind(k, "")
		}
		l.event(event.Event{Event: event.Stop}, "")
		l.close()
		sc, err := scanLog(l.dir)
		if err != nil {
			t.Fatal(err)
		}
		return notifierCheck(sc.notifier)
	}
	for _, tc := range []struct {
		name  string
		kinds []entry.Kind
		ok    bool
		want  string
	}{
		{"none", nil, false, "no notifier has connected"},
		{"connected", []entry.Kind{entry.KindDaemonStart, entry.KindNotifierConnect}, true, "attached since "},
		{"reconnected", []entry.Kind{entry.KindNotifierConnect, entry.KindNotifierDisconnect, entry.KindNotifierConnect}, true, "attached since "},
		{"disconnected", []entry.Kind{entry.KindNotifierConnect, entry.KindNotifierDisconnect}, false, "the notifier disconnected at "},
		{"daemon restarted", []entry.Kind{entry.KindNotifierConnect, entry.KindDaemonStart}, false, "no notifier has connected since the daemon started at "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ch := scan(t, tc.kinds...)
			if ch.ok != tc.ok || !strings.HasPrefix(ch.text, tc.want) {
				t.Fatalf("%+v, want ok %v and %q", ch, tc.ok, tc.want)
			}
		})
	}
}

// notice appends a notifier entry of uid with the data the daemon writes.
func (l *testLog) notice(k entry.Kind, uid uint32, attached, total int) uint64 {
	l.t.Helper()
	data := fmt.Sprintf(`{"attached":%d,"attached_total":%d,"folded_connects":0,"folded_disconnects":0}`, attached, total)
	return l.appendDraft(store.Draft{Kind: k, Peer: &entry.Peer{UID: uid, GID: uid, PID: 7}, Data: json.RawMessage(data)})
}

func TestStatusNotifierCountsWhatIsAttached(t *testing.T) {
	c, d := entry.KindNotifierConnect, entry.KindNotifierDisconnect
	type notice struct {
		kind            entry.Kind
		uid             uint32
		attached, total int
	}
	for _, tc := range []struct {
		name    string
		before  []notice // before the newest daemon_start, when start is set
		start   bool
		notices []notice
		ok      bool
		want    string
	}{
		{"one", nil, true, []notice{{c, 1000, 1, 1}}, true, "1 notifier attached, as of "},
		{"two of one uid", nil, true, []notice{{c, 1000, 1, 1}, {c, 1000, 2, 2}}, true,
			"2 notifiers attached, as of .*; 2 notifiers attached for uid 1000, one may be something other than orangebox notify$"},
		{"one of two gone", nil, true, []notice{{c, 1000, 1, 1}, {c, 1000, 2, 2}, {d, 1000, 1, 1}}, true, "1 notifier attached, as of [^;]*$"},
		{"all gone", nil, true, []notice{{c, 1000, 1, 1}, {c, 1000, 2, 2}, {d, 1000, 1, 1}, {d, 1000, 0, 0}}, false, "the notifier disconnected at "},
		{"other uids", nil, true, []notice{{c, 1000, 1, 1}, {c, 1000, 2, 2}, {c, 0, 1, 3}, {c, 1001, 1, 4}}, true,
			"4 notifiers attached, as of .*; 2 notifiers attached for uid 1000, one may be"},
		{"before a restart", []notice{{c, 1000, 1, 1}, {c, 1000, 2, 2}}, true, []notice{{c, 1000, 1, 1}}, true, "1 notifier attached, as of [^;]*$"},
		{"none since a restart", []notice{{c, 1000, 1, 1}}, true, nil, false, "no notifier has connected since the daemon started at "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newTestLog(t)
			l.kind(entry.KindDaemonStart, "")
			for _, n := range tc.before {
				l.notice(n.kind, n.uid, n.attached, n.total)
			}
			if tc.start {
				l.kind(entry.KindDaemonStart, "")
			}
			for _, n := range tc.notices {
				l.notice(n.kind, n.uid, n.attached, n.total)
			}
			l.event(event.Event{Event: event.Stop}, "")
			l.close()
			sc, err := scanLog(l.dir)
			if err != nil {
				t.Fatal(err)
			}
			ch := notifierCheck(sc.notifier)
			if ch.ok != tc.ok || !regexp.MustCompile("^"+tc.want).MatchString(ch.text) {
				t.Fatalf("%+v, want ok %v and %q", ch, tc.ok, tc.want)
			}
		})
	}
}

// TestStatusNotifierReadsBackToTheStart: the uids attached are found in
// older segments, as far back as the newest daemon_start and no further.
func TestStatusNotifierReadsBackToTheStart(t *testing.T) {
	l := newTestLogSized(t, 4096)
	l.kind(entry.KindDaemonStart, "")
	l.notice(entry.KindNotifierConnect, 5, 9, 9)
	l.kind(entry.KindDaemonStart, "")
	l.notice(entry.KindNotifierConnect, 1000, 1, 1)
	l.notice(entry.KindNotifierConnect, 1000, 2, 2)
	for range 200 {
		l.event(event.Event{SessionID: "s", Event: event.Stop}, "")
	}
	l.notice(entry.KindNotifierConnect, 1001, 1, 3)
	l.close()
	if segs, err := store.ListSegments(l.dir); err != nil || len(segs) < 3 {
		t.Fatalf("want several segments, got %d: %v", len(segs), err)
	}
	sc, err := scanLog(l.dir)
	if err != nil {
		t.Fatal(err)
	}
	ch := notifierCheck(sc.notifier)
	if !ch.ok || !strings.HasPrefix(ch.text, "3 notifiers attached, as of ") || !strings.Contains(ch.text, "; 2 notifiers attached for uid 1000,") || strings.Contains(ch.text, "uid 5") {
		t.Fatalf("%+v", ch)
	}
}

func TestStatusChainWindowSpansSegments(t *testing.T) {
	l := newTestLogSized(t, 4096)
	l.kind(entry.KindNotifierConnect, "")
	for range chainWindow + 100 {
		l.event(event.Event{SessionID: "s", Event: event.Stop}, "")
	}
	l.close()
	segs, err := store.ListSegments(l.dir)
	if err != nil || len(segs) < 10 {
		t.Fatalf("want many segments, got %d: %v", len(segs), err)
	}
	sc, err := scanLog(l.dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(sc.window) != chainWindow || sc.window[0].seq != sc.last.Body.Seq-chainWindow+1 {
		t.Fatalf("window of %d entries from seq %d, last %d", len(sc.window), sc.window[0].seq, sc.last.Body.Seq)
	}
	if ch := chainCheck(sc.window); !ch.ok || ch.text != "the last 1,000 entries link up" {
		t.Fatalf("chain: %+v", ch)
	}
	if ch := notifierCheck(sc.notifier); !ch.ok {
		t.Fatalf("a connect in the oldest segment must be found: %+v", ch)
	}

	tamper := func(seq uint64) check {
		t.Helper()
		for _, s := range segs {
			p := filepath.Join(l.dir, s.Name)
			data, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			needle := `"seq":` + strconv.FormatUint(seq, 10) + `,"ts":"2026-12-19T14:02:11.`
			at := strings.Index(string(data), needle)
			if at < 0 {
				continue
			}
			data[at+len(needle)] ^= 1
			if err := os.WriteFile(p, data, 0o600); err != nil {
				t.Fatal(err)
			}
			sc, err := scanLog(l.dir)
			if err != nil {
				t.Fatal(err)
			}
			return chainCheck(sc.window)
		}
		t.Fatalf("seq %d not found", seq)
		return check{}
	}
	if ch := tamper(5); !ch.ok {
		t.Fatalf("an entry older than the window must not fail status: %+v", ch)
	}
	inWindow := sc.last.Body.Seq - 10
	if ch := tamper(inWindow); ch.ok || ch.text != "entry "+thousands(inWindow)+" does not match its hash; run orangebox verify" {
		t.Fatalf("tampered entry in the window: %+v", ch)
	}
}

func TestStatusLastEntry(t *testing.T) {
	l := newTestLog(t)
	l.event(event.Event{Event: event.Stop}, "")
	l.close()
	sc, err := scanLog(l.dir)
	if err != nil {
		t.Fatal(err)
	}
	if ch := lastEntryCheck(sc.last, time.Minute, logStart.Add(2*time.Minute)); !ch.ok || !strings.HasPrefix(ch.text, "2 minutes ago (seq 1, ") {
		t.Fatalf("recent: %+v", ch)
	}
	ch := lastEntryCheck(sc.last, time.Minute, logStart.Add(time.Hour))
	if ch.ok || !strings.HasSuffix(ch.text, "; the daemon writes an entry at least every 1m0s while it runs") {
		t.Fatalf("stale: %+v", ch)
	}
	empty := t.TempDir()
	sc, err = scanLog(empty)
	if err != nil {
		t.Fatal(err)
	}
	if ch := lastEntryCheck(sc.last, time.Minute, logStart); ch.ok || ch.text != "the log has no entries" {
		t.Fatalf("empty: %+v", ch)
	}
	if ch := chainCheck(sc.window); !ch.ok || ch.text != "no entries to check" {
		t.Fatalf("empty chain: %+v", ch)
	}
}

func TestStatusCommand(t *testing.T) {
	l := newTestLog(t)
	l.kind(entry.KindDaemonStart, "")
	l.kind(entry.KindNotifierConnect, "")
	l.close()
	base := t.TempDir()
	runDir := filepath.Join(base, "run")
	settings := filepath.Join(base, "50-orangebox.json")
	cfg := filepath.Join(base, "config.toml")
	text := "state_dir = \"" + l.dir + "\"\nrun_dir = \"" + runDir + "\"\nmanaged_settings_path = \"" + settings + "\"\nheartbeat_seconds = 100000000\n"
	if err := os.WriteFile(cfg, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(settings, []byte(`{"hooks":{"Stop":[{"hooks":[{"command":"orangebox hook"}]}]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runMain([]string{"status", "--config", cfg}, nil)
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if code != 1 || errs != "" || len(lines) != 6 {
		t.Fatalf("status: %d %q\n%s", code, errs, out)
	}
	for k, prefix := range []string{
		"FAIL  daemon      " + filepath.Join(runDir, "ingest.sock") + " is not reachable",
		"ok    log         " + l.dir + " is readable",
		"ok    hooks       " + settings + " runs orangebox on 1 hook event",
		"ok    notifier    attached since ",
		"ok    last entry  ",
		"ok    chain       the last 2 entries link up",
	} {
		if !strings.HasPrefix(lines[k], prefix) {
			t.Errorf("line %d %q, want prefix %q", k, lines[k], prefix)
		}
	}
	if code, _, errs := runMain([]string{"status", "extra"}, nil); code != 2 || !strings.Contains(errs, "unexpected argument") {
		t.Fatalf("extra argument: %d %q", code, errs)
	}
}
