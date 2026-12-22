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
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/adapter/claudecode"
	"github.com/segfaultpw/orangebox/internal/client"
	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/event"
	"github.com/segfaultpw/orangebox/internal/seal"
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

// hookSettings is a settings file that runs command on every hook event
// the recorder knows.
func hookSettings(command string) string {
	hooks := map[string]any{}
	for _, name := range claudecode.HookEvents() {
		hooks[name] = []any{map[string]any{"hooks": []any{map[string]any{"type": "command", "command": command}}}}
	}
	data, err := json.Marshal(map[string]any{"hooks": hooks})
	if err != nil {
		panic(err)
	}
	return string(data)
}

func TestCheckHooks(t *testing.T) {
	write := func(text string) string {
		p := filepath.Join(t.TempDir(), "50-orangebox.json")
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ok := checkHooks(write(hookSettings(`"/usr/bin/orangebox" hook --harness claude-code`)))
	if !ok.ok || !strings.HasSuffix(ok.text, " runs orangebox on all 14 hook events") {
		t.Fatalf("registered: %+v", ok)
	}
	// The drop-in the package installs passes.
	if ch := checkHooks("../../packaging/claude-code/50-orangebox.json"); !ch.ok {
		t.Fatalf("the packaged drop-in: %+v", ch)
	}
	// One event registered beside another tool's hook still counts; an
	// event that runs only something else, or is absent, does not.
	partial := checkHooks(write(`{"hooks":{
		"PreToolUse":[{"matcher":"*","hooks":[{"type":"command","command":"\"/usr/bin/orangebox\" hook --harness claude-code"}]}],
		"Stop":[{"hooks":[{"type":"command","command":"other"}]},{"hooks":[{"type":"command","command":"orangebox hook"}]}],
		"SessionEnd":[{"hooks":[{"type":"command","command":"/usr/bin/orangeboxd"}]}]}}`))
	if partial.ok || !strings.Contains(partial.text, " runs orangebox on 2 of 14 hook events; these are not recorded: ConfigChange, ") ||
		!strings.Contains(partial.text, "PreSkillShellCommand") || !strings.Contains(partial.text, "SessionEnd") ||
		strings.Contains(partial.text, "PreToolUse") || strings.Contains(partial.text, ", Stop") {
		t.Fatalf("partly registered: %+v", partial)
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
	if ch := chainCheck(sc); !ch.ok || ch.text != "the newest 1,000 entries link up; run orangebox verify for the whole log" {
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
			return chainCheck(sc)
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
	if ch := lastEntryCheck(sc.last, time.Minute, logStart.Add(2*time.Minute)); !ch.ok || !strings.HasPrefix(ch.text, "2 minutes ago (seq 2, ") {
		t.Fatalf("recent: %+v", ch)
	}
	// An entry written under live writes can carry a time a little after
	// the clock status reads; within a second it is now.
	ts, err := time.Parse(time.RFC3339Nano, sc.last.Body.TS)
	if err != nil {
		t.Fatal(err)
	}
	for _, before := range []time.Duration{time.Nanosecond, 400 * time.Millisecond, time.Second - time.Nanosecond} {
		if ch := lastEntryCheck(sc.last, time.Minute, ts.Add(-before)); !ch.ok || !strings.HasPrefix(ch.text, "just now (seq 2, ") {
			t.Fatalf("written %v after the clock: %+v", before, ch)
		}
	}
	if ch := lastEntryCheck(sc.last, time.Minute, ts.Add(-time.Second)); !strings.HasPrefix(ch.text, "1 second in the future, ahead of this machine's clock (seq 2, ") {
		t.Fatalf("written a second after the clock: %+v", ch)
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
	if ch := chainCheck(sc); !ch.ok || ch.text != "no entries to check" {
		t.Fatalf("empty chain: %+v", ch)
	}
}

// TestPrintChecks: a note does not make status fail, a failure does.
func TestPrintChecks(t *testing.T) {
	good := []check{{name: "log", ok: true, text: "a"}, {name: "codex", note: true, text: "b"}}
	for _, c := range []struct {
		checks []check
		code   int
		want   string
	}{
		{good, 0, "ok    log         a\nnote  codex       b\n"},
		{append(slices.Clone(good), check{name: "chain", text: "c"}), 1, "ok    log         a\nnote  codex       b\nFAIL  chain       c\n"},
	} {
		var sb strings.Builder
		if code := printChecks(&sb, c.checks); code != c.code || sb.String() != c.want {
			t.Errorf("printChecks = %d\n%swant %d\n%s", code, sb.String(), c.code, c.want)
		}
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
	if err := os.WriteFile(settings, []byte(hookSettings("orangebox hook")), 0o600); err != nil {
		t.Fatal(err)
	}
	// Codex is installed here and not recorded; Gemini CLI is neither.
	found(t, t.TempDir(), "codex")
	code, out, errs := runMain([]string{"status", "--config", cfg}, nil)
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if code != 1 || errs != "" || len(lines) != 10 {
		t.Fatalf("status: %d %q\n%s", code, errs, out)
	}
	for k, prefix := range []string{
		"FAIL  daemon      " + filepath.Join(runDir, "ingest.sock") + " is not reachable",
		"ok    log         " + l.dir + " is readable",
		"ok    hooks       " + settings + " runs orangebox on all 14 hook events",
		"note  codex       Codex is installed and not recorded; to record it: sudo orangebox harness install codex",
		"ok    notifier    attached since ",
		"ok    last entry  ",
		"ok    chain       the last 3 entries link up",
		"ok    storage     raw event bodies are stored; no storage-low among the last 3 entries",
		"ok    intake      no intake flood among the last 3 entries",
		"ok    retention   the log is kept forever; the oldest segment is from 2026-12-19",
	} {
		if !strings.HasPrefix(lines[k], prefix) {
			t.Errorf("line %d %q, want prefix %q", k, lines[k], prefix)
		}
	}
	if code, _, errs := runMain([]string{"status", "extra"}, nil); code != 2 || !strings.Contains(errs, "unexpected argument") {
		t.Fatalf("extra argument: %d %q", code, errs)
	}
}

// degradedEvent appends an event stored as the daemon stores one below the
// free-space floor.
func (l *testLog) degradedEvent() uint64 {
	l.t.Helper()
	return l.event(event.Event{Event: event.Stop}, `{"degraded":true,"size":12,"sha256":"`+strings.Repeat("ab", 32)+`"}`)
}

func TestStatusStorage(t *testing.T) {
	low := detect.Finding{Rule: "storage-low", Severity: detect.Critical, Message: "free space is low", Evidence: "free=1 floor=2 total=3"}
	back := detect.Finding{Rule: "storage-recovered", Severity: detect.Info, Message: "free space is back"}
	other := detect.Finding{Rule: "pipe-to-shell", Severity: detect.High, Message: "m"}
	whole := func(l *testLog) { l.event(event.Event{Event: event.Stop}, "") }
	const withoutRaw = "event entries are stored without their raw event (free=1 floor=2 total=3)"
	for _, tc := range []struct {
		name  string
		build func(l *testLog)
		ok    bool
		want  string
		has   string
	}{
		// The header, the first event, the finding and the last event.
		{"never low", func(l *testLog) { l.finding(other); whole(l) }, true, "raw event bodies are stored; no storage-low among the last 4 entries", ""},
		{"low", func(l *testLog) { l.finding(low); l.finding(other); l.degradedEvent() }, false, "degraded since 20", withoutRaw},
		{"low, no event since", func(l *testLog) { l.finding(low) }, false, "degraded since 20", withoutRaw},
		{"recovered", func(l *testLog) { l.finding(low); l.degradedEvent(); l.finding(back); whole(l) }, true, "raw event bodies are stored again since 20", ""},
		{"recovered, no event since", func(l *testLog) { l.finding(low); l.degradedEvent(); l.finding(back) }, true, "raw event bodies are stored again since 20", ""},
		{"low again", func(l *testLog) { l.finding(low); l.finding(back); l.finding(low); l.degradedEvent() }, false, "degraded since 20", withoutRaw},
		// The daemon reads the free space when it starts and says so again
		// when it is still low.
		{"low before a restart", func(l *testLog) { l.finding(low); l.kind(entry.KindDaemonStart, ""); whole(l) }, true, "raw event bodies are stored; no storage-low since the daemon started", ""},
		{"low before a restart, no event since", func(l *testLog) { l.finding(low); l.kind(entry.KindDaemonStart, "") }, true, "raw event bodies are stored; no storage-low since the daemon started", ""},
		{"low after a restart", func(l *testLog) { l.kind(entry.KindDaemonStart, ""); l.finding(low); l.degradedEvent() }, false, "degraded since 20", withoutRaw},
		// The newest event says it outright, whatever else is found.
		{"an event without its raw and no finding", func(l *testLog) { l.degradedEvent() }, false,
			"degraded: the newest event, at 20", "is stored without its raw event; the storage-low finding for it is not among the entries of the log"},
		{"an event without its raw after a recovery", func(l *testLog) { l.finding(low); l.finding(back); l.degradedEvent() }, false,
			"degraded: the newest event, at 20", "is stored without its raw event"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newTestLog(t)
			whole(l)
			tc.build(l)
			l.close()
			sc, err := scanLog(l.dir)
			if err != nil {
				t.Fatal(err)
			}
			ch := storageCheck(sc)
			if ch.name != "storage" || ch.ok != tc.ok || !strings.HasPrefix(ch.text, tc.want) || !strings.Contains(ch.text, tc.has) {
				t.Fatalf("%+v, want ok %v, %q and %q", ch, tc.ok, tc.want, tc.has)
			}
		})
	}
}

// TestStatusStorageDegradedSinceAnEarlierSegment: the daemon has been below
// the floor since yesterday, and today's segment alone holds more entries
// than status reads for its other checks. The newest event says the daemon
// is degraded, and status reads back to the finding that says since when.
func TestStatusStorageDegradedSinceAnEarlierSegment(t *testing.T) {
	low := detect.Finding{Rule: "storage-low", Severity: detect.Critical, Message: "free space is low", Evidence: "free=1 floor=2 total=3"}
	l := newTestLog(t)
	l.kind(entry.KindDaemonStart, "")
	cause := l.finding(low)
	l.degradedEvent()
	for d := 1; d <= 3; d++ {
		l.at(time.Duration(d) * 24 * time.Hour)
		l.notice(entry.KindNotifierConnect, 1000, 1, 1)
		for range chainWindow + 100 {
			l.degradedEvent()
		}
	}
	l.close()
	sc, err := scanLog(l.dir)
	if err != nil {
		t.Fatal(err)
	}
	ch := storageCheck(sc)
	want := "degraded since " + logStart.Local().Format(time.DateTime) + " (seq " + thousands(cause) + "): free space is below the floor, so event entries are stored without their raw event (free=1 floor=2 total=3)"
	if ch.ok || ch.text != want {
		t.Fatalf("storage check: ok %v %q, want %q", ch.ok, ch.text, want)
	}
	// A log that is not degraded is not read further back for it.
	l2 := newTestLog(t)
	l2.kind(entry.KindDaemonStart, "")
	for d := 1; d <= 3; d++ {
		l2.at(time.Duration(d) * 24 * time.Hour)
		l2.notice(entry.KindNotifierConnect, 1000, 1, 1)
		for range chainWindow + 100 {
			l2.event(event.Event{Event: event.Stop}, "")
		}
	}
	l2.close()
	if sc, err = scanLog(l2.dir); err != nil {
		t.Fatal(err)
	}
	if ch := storageCheck(sc); !ch.ok || sc.entries != chainWindow+102 {
		t.Fatalf("a healthy log: %+v after %d entries, want only the newest segment read", ch, sc.entries)
	}
}

func TestStatusIntake(t *testing.T) {
	flood := detect.Finding{Rule: "intake-flood", Severity: detect.Critical, Message: "uid 1000 sent 400 events in one second", Evidence: "uid=1000 rate=400 threshold=200 seconds=5"}
	l := newTestLog(t)
	l.event(event.Event{Event: event.Stop}, "")
	l.close()
	sc, err := scanLog(l.dir)
	if err != nil {
		t.Fatal(err)
	}
	if ch := intakeCheck(sc, logStart); ch.name != "intake" || !ch.ok || ch.text != "no intake flood among the last 2 entries" {
		t.Fatalf("no flood: %+v", ch)
	}

	l = newTestLog(t)
	l.finding(flood)
	l.at(30 * time.Second)
	seq := l.finding(flood)
	l.event(event.Event{Event: event.Stop}, "")
	l.close()
	if sc, err = scanLog(l.dir); err != nil {
		t.Fatal(err)
	}
	// A flood that goes on is told every minute, so one told within the
	// last two is taken to go on.
	ch := intakeCheck(sc, logStart.Add(90*time.Second))
	if ch.ok || !strings.HasPrefix(ch.text, "flood reported 1 minute ago (seq "+strconv.FormatUint(seq, 10)+"): uid=1000 rate=400 threshold=200 seconds=5") {
		t.Fatalf("recent flood: %+v", ch)
	}
	ch = intakeCheck(sc, logStart.Add(10*time.Minute))
	if !ch.ok || !strings.HasPrefix(ch.text, "no flood now; the last was reported at ") || !strings.Contains(ch.text, "(seq "+strconv.FormatUint(seq, 10)+")") {
		t.Fatalf("old flood: %+v", ch)
	}

	// The daemon's last finding of a flood says that it ended, and that is
	// not a flood going on, however recent.
	l = newTestLog(t)
	l.finding(flood)
	l.at(70 * time.Second)
	ended := flood
	ended.Evidence = "uid=1000 rate=400 threshold=200 seconds=10 ended"
	seq = l.finding(ended)
	l.close()
	if sc, err = scanLog(l.dir); err != nil {
		t.Fatal(err)
	}
	ch = intakeCheck(sc, logStart.Add(75*time.Second))
	if !ch.ok || !strings.HasPrefix(ch.text, "no flood now; the last ended by ") || !strings.Contains(ch.text, "(seq "+strconv.FormatUint(seq, 10)+")") {
		t.Fatalf("a flood that ended a moment ago: %+v", ch)
	}
}

func TestStatusRetention(t *testing.T) {
	l := newTestLog(t)
	l.event(event.Event{Event: event.Stop}, "")
	l.at(3 * 24 * time.Hour)
	l.event(event.Event{Event: event.Stop}, "")
	l.close()
	if ch := retentionCheck(l.dir, 0); ch.name != "retention" || !ch.ok || ch.text != "the log is kept forever; the oldest segment is from 2026-12-19" {
		t.Fatalf("no retention: %+v", ch)
	}
	if ch := retentionCheck(l.dir, 30); !ch.ok || ch.text != "segments older than 30 days are pruned; the oldest segment is from 2026-12-19" {
		t.Fatalf("30 days: %+v", ch)
	}
	if ch := retentionCheck(l.dir, 1); !ch.ok || ch.text != "segments older than 1 day are pruned; the oldest segment is from 2026-12-19" {
		t.Fatalf("1 day: %+v", ch)
	}
	if ch := retentionCheck(t.TempDir(), 7); !ch.ok || ch.text != "segments older than 7 days are pruned; the log has no segments" {
		t.Fatalf("empty log: %+v", ch)
	}
	if ch := retentionCheck(filepath.Join(t.TempDir(), "absent"), 7); ch.ok || !strings.HasPrefix(ch.text, "segments older than 7 days are pruned; the segments cannot be listed") {
		t.Fatalf("missing directory: %+v", ch)
	}
}

func TestStatusListsStorageIntakeAndRetention(t *testing.T) {
	l := newTestLog(t)
	l.event(event.Event{Event: event.Stop}, "")
	l.close()
	checks := checkLog(l.dir, time.Minute, 14, logStart)
	var names []string
	for _, ch := range checks {
		names = append(names, ch.name)
	}
	if strings.Join(names, ",") != "log,notifier,last entry,chain,storage,intake,retention" {
		t.Fatalf("checks %v", names)
	}
	// An unreadable log leaves the retention setting to tell.
	checks = checkLog(filepath.Join(t.TempDir(), "absent"), time.Minute, 14, logStart)
	if len(checks) != 7 || checks[4].text != "not checked, the log cannot be read" || checks[5].text != "not checked, the log cannot be read" ||
		!strings.HasPrefix(checks[6].text, "segments older than 14 days are pruned; ") {
		t.Fatalf("checks of an unreadable log: %+v", checks)
	}
}

// TestStatusChainOfALogThatLostItsChains: a log whose headers name no key
// chain links up entry by entry and still cannot verify. status says so in
// verify's words, with the way out.
func TestStatusChainOfALogThatLostItsChains(t *testing.T) {
	dir := t.TempDir()
	root, err := seal.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	// The key file is past seq 1 and the log is empty: every segment was
	// deleted.
	if err := seal.SaveState(filepath.Join(dir, store.KeyFileName), seal.State{Seq: 40, Key: seal.At(root, 40)}); err != nil {
		t.Fatal(err)
	}
	st, notes, err := store.Open(store.Options{Dir: dir, Now: func() time.Time { return logStart }})
	if err != nil {
		t.Fatal(err)
	}
	if len(notes) == 0 || notes[0].Rule != store.RuleChainsLost {
		t.Fatalf("notes %+v", notes)
	}
	for range 3 {
		if _, err := st.Append(store.Draft{Kind: entry.KindHeartbeat}); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	sc, err := scanLog(dir)
	if err != nil {
		t.Fatal(err)
	}
	ch := chainCheck(sc)
	want := "the segment header at seq 40 in 20261219-000000000040.jsonl does not name its key chain: the log has lost its key chains and orangebox verify fails on it; " +
		"the way out is a new log: move the state directory aside and run orangebox init"
	if ch.ok || ch.text != want {
		t.Fatalf("chain check: ok %v %q, want %q", ch.ok, ch.text, want)
	}
	// verify says the same of the same header.
	code, out, _ := runMain([]string{"verify", "--dir", dir, "--no-key"}, nil)
	if code != 1 || !strings.Contains(out, "the segment header at seq 40 in 20261219-000000000040.jsonl, the first entry of the log, does not name its key chain") {
		t.Fatalf("verify: %d\n%s", code, out)
	}

	// A log that names its chains is fine.
	l := newTestLog(t)
	l.event(event.Event{Event: event.Stop}, "")
	l.close()
	if sc, err = scanLog(l.dir); err != nil {
		t.Fatal(err)
	}
	if ch := chainCheck(sc); !ch.ok || ch.text != "the last 2 entries link up" {
		t.Fatalf("chain check of a healthy log: %+v", ch)
	}
}
