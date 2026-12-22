package daemon

import (
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/config"
)

// headServer keeps the bodies it is sent, and answers with status.
type headServer struct {
	*httptest.Server
	mu     sync.Mutex
	got    []string
	status int
}

func newHeadServer(t *testing.T) *headServer {
	t.Helper()
	s := &headServer{status: http.StatusOK}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		defer s.mu.Unlock()
		if ct := r.Header.Get("Content-Type"); r.Method != http.MethodPost || !strings.HasPrefix(ct, "text/plain") {
			t.Errorf("%s with content type %q", r.Method, ct)
		}
		s.got = append(s.got, string(body))
		w.WriteHeader(s.status)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *headServer) answer(status int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status = status
}

func (s *headServer) bodies() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.got...)
}

// TestHeadCopyNamesAnEntryOfTheLog: a copy is sent soon after the start,
// and to a new URL soon after a reload, and names an entry with its hash.
func TestHeadCopyNamesAnEntryOfTheLog(t *testing.T) {
	first, second := newHeadServer(t), newHeadServer(t)
	e := newEnv(t)
	e.cfg.HeadCopy.URL = first.URL + "/t?token=hush"
	r := e.start()
	r.waitFor("a copy", func() bool { return len(first.bodies()) > 0 })
	e.writeConfig(fmt.Sprintf("[head_copy]\nurl = %q\n", second.URL))
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	r.waitFor("a copy at the new URL", func() bool { return len(second.bodies()) > 0 })
	r.stop()
	lines := map[string]bool{}
	for _, rec := range e.records() {
		lines[fmt.Sprintf("seq=%d ts=%s hash=%s\n", rec.Body.Seq, rec.Body.TS, rec.Line.Hash)] = true
	}
	for _, b := range append(first.bodies(), second.bodies()...) {
		if !lines[b] {
			t.Errorf("copy %q names no entry of the log", b)
		}
	}
	if n := len(first.bodies()); n != 1 {
		t.Errorf("%d copies within one interval", n)
	}
	if e.logHolds("hush") || strings.Contains(r.logs.String(), "hush") {
		t.Error("the token of the URL was written down")
	}
}

// TestHeadCopyIsTriedAgain: a server that is down is told once, tried
// until it answers, and gets the newest line then.
func TestHeadCopyIsTriedAgain(t *testing.T) {
	srv := newHeadServer(t)
	srv.answer(http.StatusInternalServerError)
	logs := &syncBuffer{}
	h := newHeadCopier(log.New(logs, "", 0), http.ProxyFromEnvironment)
	h.retry = 10 * time.Millisecond
	h.configure(config.HeadCopy{URL: srv.URL + "/?token=hush", EveryMinutes: 10})
	go h.run()
	t.Cleanup(h.stop)
	at := time.Date(2026, 12, 20, 10, 0, 0, 500, time.UTC)
	h.stands(1, "aa", at)
	waitUntil(t, "three attempts", func() bool { return len(srv.bodies()) >= 3 })
	h.stands(2, "bb", at)
	srv.answer(http.StatusNoContent)
	waitUntil(t, "the recovery", func() bool { return strings.Contains(logs.String(), "delivered again") })
	n := len(srv.bodies())
	if last := srv.bodies()[n-1]; last != "seq=2 ts=2026-12-20T10:00:00.000000500Z hash=bb\n" {
		t.Errorf("last copy %q", last)
	}
	if out := logs.String(); strings.Count(out, "not delivered") != 1 || strings.Contains(out, "hush") {
		t.Errorf("logs %q", out)
	}
	h.stands(3, "cc", at)
	time.Sleep(50 * time.Millisecond)
	if len(srv.bodies()) != n {
		t.Error("a copy was sent before the interval was over")
	}
}

// TestHeadCopyIsOffWithoutAURL also covers a stop with nothing to do.
func TestHeadCopyIsOffWithoutAURL(t *testing.T) {
	srv := newHeadServer(t)
	h := newHeadCopier(log.New(io.Discard, "", 0), http.ProxyFromEnvironment)
	h.configure(config.HeadCopy{EveryMinutes: 10})
	go h.run()
	h.stands(1, "aa", time.Now())
	h.configure(config.HeadCopy{URL: srv.URL, EveryMinutes: 10})
	waitUntil(t, "the copy once a URL is set", func() bool { return len(srv.bodies()) == 1 })
	h.configure(config.HeadCopy{EveryMinutes: 10})
	h.stop()
	if n := len(srv.bodies()); n != 1 {
		t.Fatalf("%d copies", n)
	}
}
