package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/event"
	"github.com/segfaultpw/orangebox/internal/store"
	"github.com/segfaultpw/orangebox/internal/timingtest"
)

// hookBudget is the time orangebox hook gives the daemon before it gives up
// and exits, see internal/cli/hook.go.
const hookBudget = 400 * time.Millisecond

// hookLimit is how long one hook may take: its budget, and the rest of
// the 500ms the design allows it for starting and exiting, which is what
// depends on the machine.
func hookLimit(t testing.TB) time.Duration {
	t.Helper()
	return timingtest.Plus(t, hookBudget, 100*time.Millisecond)
}

func assertSilentZero(t *testing.T, what string, r HookResult, limit time.Duration) {
	t.Helper()
	if r.Code != 0 || r.Stdout != "" || r.Stderr != "" {
		t.Fatalf("%s: exit %d stdout %q stderr %q, want exit 0 and no output", what, r.Code, r.Stdout, r.Stderr)
	}
	if r.Took >= limit {
		t.Fatalf("%s: hook took %v, want under %v", what, r.Took, limit)
	}
}

func fixtureNames(t *testing.T) []string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(FixtureDir, "*.json"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("fixtures: %v %v", paths, err)
	}
	slices.Sort(paths)
	names := make([]string, len(paths))
	for i, p := range paths {
		names[i] = strings.TrimSuffix(filepath.Base(p), ".json")
	}
	return names
}

func compact(t *testing.T, b []byte) string {
	t.Helper()
	var buf bytes.Buffer
	if err := json.Compact(&buf, b); err != nil {
		t.Fatalf("compact %q: %v", b, err)
	}
	return buf.String()
}

func events(recs []store.Record) []store.Record {
	var out []store.Record
	for _, r := range recs {
		if r.Body.Kind == entry.KindEvent {
			out = append(out, r)
		}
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

func normOf(t *testing.T, r store.Record) event.Event {
	t.Helper()
	var ev event.Event
	if err := json.Unmarshal(r.Body.Norm, &ev); err != nil {
		t.Fatalf("norm of %d: %v", r.Body.Seq, err)
	}
	return ev
}

func assertSeqsContinuous(t *testing.T, recs []store.Record) {
	t.Helper()
	for k, r := range recs {
		if r.Body.Seq != uint64(k+1) {
			t.Fatalf("entry %d has seq %d; seqs must run 1..n without duplicates", k, r.Body.Seq)
		}
		if k > 0 && r.Body.Prev != recs[k-1].Line.Hash {
			t.Fatalf("entry %d does not link to entry %d", r.Body.Seq, recs[k-1].Body.Seq)
		}
	}
}

func assertVerified(t *testing.T, i *Instance, entries int) {
	t.Helper()
	rep := i.Verify()
	if !rep.OK() || !rep.MACChecked || rep.Entries != uint64(entries) || rep.MACUncheckedFrom != 0 {
		t.Fatalf("verify: ok %v macs checked %v entries %d (want %d) break %q bad MAC %d",
			rep.OK(), rep.MACChecked, rep.Entries, entries, rep.ChainBreak, rep.MACBadSeq)
	}
	if len(rep.Gaps) != 0 || rep.ClockStepCount != 0 {
		t.Fatalf("verify: gaps %+v clock steps %d", rep.Gaps, rep.ClockStepCount)
	}
}

func TestHookRecordsEveryFixture(t *testing.T) {
	i := Start(t)
	names := fixtureNames(t)
	for _, name := range names {
		assertSilentZero(t, name, i.Hook(name), hookLimit(t))
	}
	i.Stop()

	recs := i.Log()
	evs := events(recs)
	if len(evs) != len(names) {
		t.Fatalf("%d event entries for %d fixtures", len(evs), len(names))
	}
	for k, name := range names {
		raw, err := os.ReadFile(filepath.Join(FixtureDir, name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		r := evs[k]
		if r.Body.Harness != "claude-code" || compact(t, r.Body.Raw) != compact(t, raw) {
			t.Fatalf("%s: stored harness %q raw %s", name, r.Body.Harness, r.Body.Raw)
		}
		ev := normOf(t, r)
		if ev.Harness != "claude-code" || ev.Event == event.Other || ev.SessionID == "" {
			t.Fatalf("%s: norm %+v", name, ev)
		}
		if r.Body.Peer == nil || r.Body.Peer.UID != uint32(os.Getuid()) || r.Body.Peer.PID <= 0 {
			t.Fatalf("%s: peer %+v", name, r.Body.Peer)
		}
	}
	got := kinds(recs)
	if !slices.Equal(got[:3], []entry.Kind{entry.KindSegmentHeader, entry.KindDaemonStart, entry.KindConfigLoad}) || got[len(got)-1] != entry.KindDaemonStop {
		t.Fatalf("kinds = %v", got)
	}
	assertSeqsContinuous(t, recs)
	assertVerified(t, i, len(recs))
}

func TestHookSilentAndZeroOnEveryFailure(t *testing.T) {
	i := Start(t)
	stored := []struct {
		name  string
		stdin []byte
	}{
		{"empty stdin", nil},
		{"non-JSON", []byte("this is not json at all")},
		{"invalid UTF-8", []byte{0xff, 0xfe, 0xfd, '{', '"', 0xc3}},
		{"5 MiB stdin", bytes.Repeat([]byte("A"), 5<<20)},
	}
	for _, tc := range stored {
		assertSilentZero(t, tc.name, RunHook(t, tc.stdin, "--harness", "claude-code", "--socket", i.Socket()), hookLimit(t))
	}
	evs := events(i.Log())
	if len(evs) != len(stored) {
		t.Fatalf("%d event entries for %d hooks that reached the daemon", len(evs), len(stored))
	}
	for k, r := range evs {
		// Input that is no JSON makes no envelope and is stored as a
		// message of no harness. Input over the hook's cap is sent as the
		// marked head of what was read, which is an envelope.
		harness := "unknown"
		if stored[k].name == "5 MiB stdin" {
			harness = "claude-code"
		}
		if ev := normOf(t, r); r.Body.Harness != harness || ev.Event != event.Other {
			t.Fatalf("%s: stored as harness %q event %q", stored[k].name, r.Body.Harness, ev.Event)
		}
	}
	var last map[string]struct {
		Reason     string `json:"reason"`
		EventBytes int    `json:"event_bytes"`
		Unparsed   bool   `json:"unparsed"`
		Head       string `json:"head"`
	}
	if err := json.Unmarshal(evs[3].Body.Raw, &last); err != nil {
		t.Fatalf("5 MiB stdin: raw is no object: %v", err)
	}
	if m := last[event.ReducedKey]; !m.Unparsed || m.EventBytes != 4<<20 || !strings.HasPrefix(m.Head, "AAAA") ||
		!strings.Contains(m.Reason, "the event is longer than the 4194304 bytes the hook reads") {
		t.Fatalf("5 MiB stdin stored without the mark of an event cut at the hook's cap: reason %q, %d bytes, unparsed %v", m.Reason, m.EventBytes, m.Unparsed)
	}

	base, err := os.MkdirTemp("", "obx-down")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })
	stale := filepath.Join(base, "stale.sock")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: stale, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	l.SetUnlinkOnClose(false)
	_ = l.Close()
	fixture, err := os.ReadFile(filepath.Join(FixtureDir, "pretooluse_bash.json"))
	if err != nil {
		t.Fatal(err)
	}
	i.Stop()
	for _, tc := range []struct {
		name string
		args []string
	}{
		{"daemon stopped", []string{"--harness", "claude-code", "--socket", i.Socket()}},
		{"daemon down with a stale socket", []string{"--harness", "claude-code", "--socket", stale}},
		{"socket missing", []string{"--harness", "claude-code", "--socket", filepath.Join(base, "absent.sock")}},
		{"socket is a directory", []string{"--harness", "claude-code", "--socket", base}},
		{"unknown flag", []string{"--bogus", "--socket", stale}},
		{"stray argument", []string{"--socket", stale, "extra"}},
	} {
		assertSilentZero(t, tc.name, RunHook(t, fixture, tc.args...), hookLimit(t))
	}

	t.Run("daemon hung", func(t *testing.T) {
		hung := filepath.Join(base, "hung.sock")
		l, err := net.ListenUnix("unix", &net.UnixAddr{Name: hung, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = l.Close() }()
		assertSilentZero(t, "daemon hung", RunHook(t, fixture, "--harness", "claude-code", "--socket", hung), hookLimit(t))
	})
}

func TestFiftyConcurrentHooksKeepSeqUnique(t *testing.T) {
	i := Start(t)
	const n = 50
	results := make([]HookResult, n)
	var wg sync.WaitGroup
	for k := range n {
		wg.Go(func() { results[k] = i.Hook("pretooluse_bash") })
	}
	wg.Wait()
	for _, r := range results {
		assertSilentZero(t, "concurrent hook", r, timingtest.Scale(t, 5*time.Second))
	}
	i.Stop()
	recs := i.Log()
	if got := len(events(recs)); got != n {
		t.Fatalf("%d event entries for %d hooks", got, n)
	}
	seen := map[uint64]bool{}
	for k, r := range recs {
		if seen[r.Body.Seq] || (k > 0 && r.Body.Seq <= recs[k-1].Body.Seq) {
			t.Fatalf("seq %d repeats or does not increase", r.Body.Seq)
		}
		seen[r.Body.Seq] = true
	}
	assertSeqsContinuous(t, recs)
	assertVerified(t, i, len(recs))
}

func TestHookOverheadUnderTenMillisP95(t *testing.T) {
	if testing.Short() {
		t.Skip("timing test; skipped under -short")
	}
	i := Start(t)
	const n = 200
	took := make([]time.Duration, n)
	for k := range n {
		r := i.Hook("pretooluse_bash")
		assertSilentZero(t, "hook", r, hookLimit(t))
		took[k] = r.Took
	}
	slices.Sort(took)
	p50, p95 := took[n/2], took[n*95/100-1]
	t.Logf("hook wall time over %d runs: p50 %v, p95 %v, max %v", n, p50, p95, took[n-1])
	// The design's target is 10ms on the reference machine; a slower or
	// busier one starts and runs the hook more slowly.
	if bound := timingtest.Scale(t, 10*time.Millisecond); p95 >= bound {
		t.Fatalf("p95 hook time %v, want under %v", p95, bound)
	}
	if got := len(events(i.Log())); got != n {
		t.Fatalf("%d event entries for %d hooks", got, n)
	}
}

func TestRestartContinuesChain(t *testing.T) {
	i := Start(t)
	for range 3 {
		assertSilentZero(t, "hook", i.Hook("pretooluse_bash"), hookLimit(t))
	}
	i.Stop()
	i.Restart()
	for range 3 {
		assertSilentZero(t, "hook", i.Hook("posttooluse"), hookLimit(t))
	}
	i.Stop()

	recs := i.Log()
	// Each start records the config file and then the rules. The findings
	// are those of the three commands, one each; a clean restart has no
	// recovery finding, which would refer to its daemon_start entry.
	want := []entry.Kind{
		entry.KindSegmentHeader,
		entry.KindDaemonStart, entry.KindConfigLoad, entry.KindConfigLoad, entry.KindEvent, entry.KindEvent, entry.KindEvent, entry.KindDaemonStop,
		entry.KindDaemonStart, entry.KindConfigLoad, entry.KindConfigLoad, entry.KindEvent, entry.KindEvent, entry.KindEvent, entry.KindDaemonStop,
	}
	var got []entry.Kind
	found := 0
	isEvent := map[uint64]bool{}
	for _, r := range recs {
		if r.Body.Kind != entry.KindFinding {
			got = append(got, r.Body.Kind)
			isEvent[r.Body.Seq] = r.Body.Kind == entry.KindEvent
			continue
		}
		found++
		var f struct {
			Rule string `json:"rule"`
			Ref  uint64 `json:"ref"`
		}
		if err := json.Unmarshal(r.Body.Data, &f); err != nil {
			t.Fatal(err)
		}
		if f.Rule != "pipe-to-shell" || !isEvent[f.Ref] {
			t.Fatalf("finding %s refers to entry %d, want only those of the three commands (a clean restart has no recovery findings)", f.Rule, f.Ref)
		}
	}
	if !reflect.DeepEqual(got, want) || found != 3 {
		t.Fatalf("kinds without the %d findings = %v, want %v", found, got, want)
	}
	assertSeqsContinuous(t, recs)
	assertVerified(t, i, len(recs))
}

func TestDaemonWithoutKeyExitsWithInitHint(t *testing.T) {
	i := Prepare(t, "")
	if err := os.Remove(filepath.Join(i.StateDir, store.KeyFileName)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, OrangeboxdBin, "--config", i.ConfigPath)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 1 {
		t.Fatalf("exit: %v, want status 1", err)
	}
	if stderr.String() != "orangeboxd: not initialized, run: sudo orangebox init\n" || stdout.Len() != 0 {
		t.Fatalf("stdout %q stderr %q", stdout.String(), stderr.String())
	}
}

func TestSecondDaemonOnSameStateDirExits(t *testing.T) {
	i := Start(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, OrangeboxdBin, "--config", i.ConfigPath)
	cmd.Stderr = &stderr
	err := cmd.Run()
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 1 {
		t.Fatalf("exit: %v, want status 1", err)
	}
	if want := "orangeboxd: another instance is using " + i.StateDir + "\n"; stderr.String() != want {
		t.Fatalf("stderr %q, want %q", stderr.String(), want)
	}
	assertSilentZero(t, "hook to the first daemon", i.Hook("stop"), hookLimit(t))
	i.Stop()
	assertVerified(t, i, len(i.Log()))
}

func TestSocketActivationUsesPassedSockets(t *testing.T) {
	i := Prepare(t, "")
	dir, err := os.MkdirTemp("", "obx-sd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	var files []*os.File
	for _, name := range []string{"ingest", "alerts"} {
		l, err := net.ListenUnix("unix", &net.UnixAddr{Name: filepath.Join(dir, name+".sock"), Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		f, err := l.File()
		if err != nil {
			t.Fatal(err)
		}
		l.SetUnlinkOnClose(false)
		_ = l.Close()
		t.Cleanup(func() { _ = f.Close() })
		files = append(files, f)
	}
	// systemd sets LISTEN_PID to the service's pid; exec keeps the shell's.
	script := `export LISTEN_PID=$$ LISTEN_FDS=2 LISTEN_FDNAMES=ingest:alerts; exec "$0" --config "$1"`
	cmd := exec.CommandContext(context.Background(), "/bin/sh", "-c", script, OrangeboxdBin, i.ConfigPath)
	cmd.ExtraFiles = files
	i.Launch(cmd)
	i.SetSocket(filepath.Join(dir, "ingest.sock"))
	assertSilentZero(t, "hook to the passed socket", i.Hook("pretooluse_bash"), hookLimit(t))
	for _, name := range []string{"ingest.sock", "alerts.sock"} {
		if _, err := os.Lstat(filepath.Join(i.RunDir, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("daemon created %s although systemd passed it: %v", name, err)
		}
	}
	i.Stop()
	if got := len(events(i.Log())); got != 1 {
		t.Fatalf("%d event entries, want 1", got)
	}
	if _, err := os.Lstat(filepath.Join(dir, "ingest.sock")); err != nil {
		t.Fatalf("daemon removed a socket that systemd owns: %v", err)
	}
	assertVerified(t, i, len(i.Log()))
}
