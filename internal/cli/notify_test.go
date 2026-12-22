package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/notify"
)

type notified struct {
	title    string
	critical bool
}

type recordingSender struct {
	mu  sync.Mutex
	got []notified
}

func (s *recordingSender) Notify(title, _ string, critical bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.got = append(s.got, notified{title, critical})
	return nil
}

func (s *recordingSender) titles() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, n := range s.got {
		out = append(out, n.title)
	}
	return out
}

// alertsListener stands in for the daemon's alerts socket.
func alertsListener(t *testing.T, path string) <-chan net.Conn {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	conns := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			conns <- c
		}
	}()
	return conns
}

func acceptOne(t *testing.T, conns <-chan net.Conn) net.Conn {
	t.Helper()
	select {
	case c := <-conns:
		t.Cleanup(func() { _ = c.Close() })
		return c
	case <-time.After(5 * time.Second):
		t.Fatal("orangebox notify did not connect")
		return nil
	}
}

func writeAlerts(t *testing.T, c net.Conn, sevs ...detect.Severity) {
	t.Helper()
	for i, sev := range sevs {
		b, err := json.Marshal(notify.Alert{Seq: uint64(i + 1), SessionID: "s", Count: 1, Finding: detect.Finding{Rule: "rule-" + sev.String(), Severity: sev}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write(append(b, '\n')); err != nil {
			t.Fatal(err)
		}
	}
}

type notifyRun struct {
	cancel context.CancelFunc
	code   chan int
	stderr *safeBuffer
}

type safeBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func startNotify(t *testing.T, connect func() (notify.Sender, error), args ...string) *notifyRun {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	r := &notifyRun{cancel: cancel, code: make(chan int, 1), stderr: &safeBuffer{}}
	go func() { r.code <- notifyMain(ctx, args, io.Discard, r.stderr, connect) }()
	t.Cleanup(cancel)
	return r
}

func (r *notifyRun) stop(t *testing.T) int {
	t.Helper()
	r.cancel()
	select {
	case code := <-r.code:
		return code
	case <-time.After(5 * time.Second):
		t.Fatal("orangebox notify did not stop")
		return -1
	}
}

func waitTitles(t *testing.T, s *recordingSender, n int) []string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for len(s.titles()) < n {
		if time.Now().After(deadline) {
			t.Fatalf("notifications %q, want %d", s.titles(), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	return s.titles()
}

func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "obxc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func TestNotifyCommandTakesItsDefaultsFromTheConfig(t *testing.T) {
	dir := shortTempDir(t)
	cfgPath := filepath.Join(dir, "config.toml")
	runDir := filepath.Join(dir, "run")
	if err := os.WriteFile(cfgPath, []byte("run_dir = \""+runDir+"\"\ndedup_seconds = 0\n[desktop]\nmin_severity = \"critical\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	conns := alertsListener(t, filepath.Join(runDir, "alerts.sock"))
	s := &recordingSender{}
	r := startNotify(t, func() (notify.Sender, error) { return s, nil }, "--config", cfgPath)
	c := acceptOne(t, conns)
	writeAlerts(t, c, detect.High, detect.Critical, detect.Critical)
	if got := waitTitles(t, s, 2); strings.Join(got, ",") != "orangebox: critical rule-critical,orangebox: critical rule-critical" {
		t.Fatalf("notifications %q, want the two critical ones, not collapsed", got)
	}
	if code := r.stop(t); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, r.stderr.String())
	}
}

func TestNotifyCommandFlagsOverrideTheConfig(t *testing.T) {
	dir := shortTempDir(t)
	sock := filepath.Join(dir, "elsewhere.sock")
	conns := alertsListener(t, sock)
	s := &recordingSender{}
	r := startNotify(t, func() (notify.Sender, error) { return s, nil },
		"--config", filepath.Join(dir, "missing.toml"), "--socket", sock, "--min-severity", "medium")
	c := acceptOne(t, conns)
	writeAlerts(t, c, detect.Low, detect.Medium)
	if got := waitTitles(t, s, 1); len(got) != 1 || got[0] != "orangebox: medium rule-medium" {
		t.Fatalf("notifications %q", got)
	}
	if code := r.stop(t); code != 0 {
		t.Fatalf("exit %d", code)
	}
}

func TestNotifyCommandWithAnUnreadableConfigUsesHigh(t *testing.T) {
	dir := shortTempDir(t)
	sock := filepath.Join(dir, "alerts.sock")
	conns := alertsListener(t, sock)
	s := &recordingSender{}
	// A directory where the file should be cannot be read as one.
	r := startNotify(t, func() (notify.Sender, error) { return s, nil }, "--config", dir, "--socket", sock)
	c := acceptOne(t, conns)
	writeAlerts(t, c, detect.Medium, detect.High)
	if got := waitTitles(t, s, 1); len(got) != 1 || got[0] != "orangebox: high rule-high" {
		t.Fatalf("notifications %q", got)
	}
	if code := r.stop(t); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(r.stderr.String(), "using the defaults") {
		t.Fatalf("stderr = %q", r.stderr.String())
	}
}

func TestNotifyCommandWithoutABusKeepsTheDaemonConnection(t *testing.T) {
	dir := shortTempDir(t)
	sock := filepath.Join(dir, "alerts.sock")
	conns := alertsListener(t, sock)
	s := &recordingSender{}
	tries := 0
	var mu sync.Mutex
	connect := func() (notify.Sender, error) {
		mu.Lock()
		defer mu.Unlock()
		tries++
		if tries < 3 {
			return nil, errors.New("no session bus")
		}
		return s, nil
	}
	r := startNotify(t, connect, "--config", filepath.Join(dir, "missing.toml"), "--socket", sock)
	c := acceptOne(t, conns)
	// The first alert finds no bus either; the second does.
	writeAlerts(t, c, detect.High)
	time.Sleep(200 * time.Millisecond)
	writeAlerts(t, c, detect.Critical)
	if got := waitTitles(t, s, 1); len(got) != 1 || got[0] != "orangebox: critical rule-critical" {
		t.Fatalf("notifications %q", got)
	}
	select {
	case extra := <-conns:
		_ = extra.Close()
		t.Fatal("orangebox notify connected again")
	default:
	}
	if code := r.stop(t); code != 0 {
		t.Fatalf("exit %d", code)
	}
	errs := r.stderr.String()
	if strings.Count(errs, "no session bus") != 2 {
		t.Fatalf("stderr = %q, want the start and the failed notification told once each", errs)
	}
}

func TestNotifyCommandRejectsBadArguments(t *testing.T) {
	for _, args := range [][]string{
		{"--min-severity", "urgent"},
		{"extra"},
		{"--no-such-flag"},
	} {
		var stderr safeBuffer
		code := notifyMain(context.Background(), args, io.Discard, &stderr, func() (notify.Sender, error) { return &recordingSender{}, nil })
		if code != 2 || stderr.String() == "" {
			t.Errorf("%q: exit %d, stderr %q", args, code, stderr.String())
		}
	}
	var stderr safeBuffer
	if code := notifyMain(context.Background(), []string{"-h"}, io.Discard, &stderr, nil); code != 0 || !strings.Contains(stderr.String(), "-min-severity") {
		t.Errorf("help: exit %d, stderr %q", code, stderr.String())
	}
}

// TestNotifyTest: --test shows one notification without a daemon, and says
// why when it cannot.
func TestNotifyTest(t *testing.T) {
	var out, errs safeBuffer
	s := &recordingSender{}
	args := []string{"--test", "--config", filepath.Join(t.TempDir(), "none.toml")}
	code := notifyMain(context.Background(), args, &out, &errs, func() (notify.Sender, error) { return s, nil })
	if code != 0 || errs.String() != "" || len(s.titles()) != 1 || s.titles()[0] != "orangebox test" || !strings.Contains(out.String(), notifyUnseen) {
		t.Fatalf("exit %d, sent %q, stdout %q, stderr %q", code, s.titles(), out.String(), errs.String())
	}
	var out2, errs2 safeBuffer
	code = notifyMain(context.Background(), args, &out2, &errs2, func() (notify.Sender, error) { return nil, errors.New("no bus") })
	if code != 1 || out2.String() != "" || !strings.Contains(errs2.String(), "no bus") {
		t.Fatalf("no desktop: exit %d, stdout %q, stderr %q", code, out2.String(), errs2.String())
	}
}

func TestNotifyIsListedInTheUsage(t *testing.T) {
	if !strings.Contains(usage, "  notify ") || !strings.Contains(usage, "--min-severity <level>") {
		t.Fatalf("usage lacks notify:\n%s", usage)
	}
}
