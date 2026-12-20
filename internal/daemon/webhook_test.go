package daemon

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/timingtest"
)

// hookServer records the requests a webhook receives and answers each
// with what reply returns.
type hookServer struct {
	*httptest.Server
	mu    sync.Mutex
	reqs  []hookRequest
	reply func(n int, w http.ResponseWriter)
}

type hookRequest struct {
	method, contentType, path string
	alert                     Alert
}

func newHookServer(t *testing.T, reply func(n int, w http.ResponseWriter)) *hookServer {
	t.Helper()
	s := &hookServer{reply: reply}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		var a Alert
		if err := json.Unmarshal(body, &a); err != nil {
			t.Errorf("webhook body %q: %v", body, err)
		}
		s.mu.Lock()
		s.reqs = append(s.reqs, hookRequest{r.Method, r.Header.Get("Content-Type"), r.URL.Path, a})
		n := len(s.reqs)
		s.mu.Unlock()
		if s.reply != nil {
			s.reply(n, w)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *hookServer) requests() []hookRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]hookRequest(nil), s.reqs...)
}

type webhookUnderTest struct {
	*webhook
	logs *syncBuffer
}

func startWebhook(t *testing.T) *webhookUnderTest {
	t.Helper()
	logs := &syncBuffer{}
	w := newWebhook(log.New(logs, "", 0), http.ProxyFromEnvironment)
	w.waits = []time.Duration{10 * time.Millisecond, 20 * time.Millisecond}
	w.pause = 10 * time.Millisecond
	go w.run()
	t.Cleanup(func() { w.stop(alertsStopLimit) })
	return &webhookUnderTest{webhook: w, logs: logs}
}

func waitUntil(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(waitLimit)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func hookAlert(seq uint64, rule, session string, sev detect.Severity) Alert {
	return Alert{
		Seq: seq, TS: "2026-12-20T10:00:00Z", SessionID: session, CWD: "/w", ToolName: "Bash", Summary: "cmd", Count: 1,
		Finding: detect.Finding{Rule: rule, Severity: sev, Message: "m", Ref: seq - 1},
	}
}

func TestWebhookPostsAtOrAboveMinSeverity(t *testing.T) {
	srv := newHookServer(t, nil)
	w := startWebhook(t)
	for i, sev := range []detect.Severity{detect.Info, detect.Low, detect.Medium, detect.High, detect.Critical} {
		w.offer(hookAlert(uint64(10+i), "r"+sev.String(), "s", sev), srv.URL+"/hook", detect.High, 0)
	}
	// With no URL the webhook is off.
	w.offer(hookAlert(99, "r", "s", detect.Critical), "", detect.Info, 0)
	waitUntil(t, "two requests", func() bool { return len(srv.requests()) == 2 })
	time.Sleep(100 * time.Millisecond)
	got := srv.requests()
	want := []hookRequest{
		{"POST", "application/json", "/hook", hookAlert(13, "rhigh", "s", detect.High)},
		{"POST", "application/json", "/hook", hookAlert(14, "rcritical", "s", detect.Critical)},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("requests = %+v\nwant %+v", got, want)
	}
}

func TestWebhookDedupCollapsesWithCount(t *testing.T) {
	srv := newHookServer(t, nil)
	w := startWebhook(t)
	window := 300 * time.Millisecond
	for i := range 3 {
		w.offer(hookAlert(uint64(10+i), "r", "s1", detect.High), srv.URL, detect.High, window)
	}
	w.offer(hookAlert(20, "r", "s2", detect.High), srv.URL, detect.High, window)
	w.offer(hookAlert(21, "r", "s1", detect.Critical), srv.URL, detect.High, window)
	waitUntil(t, "three immediate requests", func() bool { return len(srv.requests()) == 3 })
	got := srv.requests()
	if got[0].alert.Seq != 10 || got[1].alert.Seq != 20 || got[2].alert.Seq != 21 {
		t.Fatalf("immediate requests = %+v", got)
	}
	for _, r := range got {
		if r.alert.Count != 1 {
			t.Fatalf("immediate request with count %d", r.alert.Count)
		}
	}
	waitUntil(t, "the summary", func() bool { return len(srv.requests()) == 4 })
	time.Sleep(window + 100*time.Millisecond)
	got = srv.requests()
	if len(got) != 4 || got[3].alert.Seq != 21 || got[3].alert.Finding.Severity != detect.Critical || got[3].alert.Count != 4 {
		t.Fatalf("requests = %+v, want one summary of the session s1: its newest alert with count 4", got)
	}
}

func TestWebhookRetriesThenGivesUpWithoutBlocking(t *testing.T) {
	srv := newHookServer(t, func(_ int, w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) })
	w := startWebhook(t)
	secretURL := strings.Replace(srv.URL, "http://", "http://user:hunter2@", 1) + "/services/T0/B0/XYZ?token=hunter3"
	w.offer(hookAlert(10, "r", "s", detect.High), secretURL, detect.High, 0)
	waitUntil(t, "three attempts", func() bool { return len(srv.requests()) == 3 })
	waitUntil(t, "the failure line", func() bool { return strings.Contains(w.logs.String(), "not delivered") })
	time.Sleep(100 * time.Millisecond)
	if n := len(srv.requests()); n != 3 {
		t.Fatalf("%d attempts, want 3", n)
	}
	logs := w.logs.String()
	host := strings.TrimPrefix(srv.URL, "http://")
	if !strings.Contains(logs, "webhook to http://"+host+": alert 10 not delivered after 3 attempts: the server answered HTTP 503") {
		t.Fatalf("log = %q", logs)
	}
	for _, secret := range []string{"hunter2", "hunter3", "user", "services", "XYZ"} {
		if strings.Contains(logs, secret) {
			t.Fatalf("log holds %q: %q", secret, logs)
		}
	}

	// Offering never waits for the delivery, whatever is queued.
	start := time.Now()
	for i := range 3000 {
		w.offer(hookAlert(uint64(100+i), "r", "s", detect.High), srv.URL, detect.High, 0)
	}
	if took, bound := time.Since(start), timingtest.Scale(t, 500*time.Millisecond); took > bound {
		t.Fatalf("offering 3000 alerts took %v, bound %v", took, bound)
	}
	waitUntil(t, "the drop line", func() bool { return strings.Contains(w.logs.String(), "webhook queue is full") })
	// Failures within 10 s share one line.
	if n := strings.Count(w.logs.String(), "not delivered"); n != 1 {
		t.Fatalf("%d failure lines: %q", n, w.logs.String())
	}
}

func TestWebhookDoesNotRetryAClientErrorOrFollowRedirects(t *testing.T) {
	var target sync.Mutex
	targetHit := false
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		target.Lock()
		targetHit = true
		target.Unlock()
	}))
	t.Cleanup(other.Close)
	srv := newHookServer(t, func(n int, w http.ResponseWriter) {
		if n == 1 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Location", other.URL)
		w.WriteHeader(http.StatusFound)
	})
	w := startWebhook(t)
	w.offer(hookAlert(10, "a", "s", detect.High), srv.URL, detect.High, 0)
	waitUntil(t, "the first failure", func() bool { return strings.Contains(w.logs.String(), "HTTP 400") })
	w.offer(hookAlert(11, "b", "s", detect.High), srv.URL, detect.High, 0)
	waitUntil(t, "the second request", func() bool { return len(srv.requests()) == 2 })
	time.Sleep(200 * time.Millisecond)
	if n := len(srv.requests()); n != 2 {
		t.Fatalf("%d requests, want one for each alert", n)
	}
	target.Lock()
	defer target.Unlock()
	if targetHit {
		t.Fatal("the webhook followed a redirect")
	}
}

func TestWebhookTimeoutCoversTheWholeRequest(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		// Headers at once, then a body that never ends.
		for {
			select {
			case <-release:
				return
			case <-r.Context().Done():
				return
			case <-time.After(10 * time.Millisecond):
				if _, err := w.Write([]byte("x")); err != nil {
					return
				}
				w.(http.Flusher).Flush()
			}
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	good := newHookServer(t, nil)
	w := startWebhook(t)
	w.client.Timeout = 200 * time.Millisecond
	start := time.Now()
	w.offer(hookAlert(10, "r", "s", detect.High), srv.URL, detect.High, 0)
	w.offer(hookAlert(11, "r", "s", detect.High), good.URL, detect.High, 0)
	waitUntil(t, "the next alert", func() bool { return len(good.requests()) == 1 })
	// The body would take minutes to reach the read limit; the client
	// gives up on it at its timeout.
	if took, bound := time.Since(start), timingtest.Plus(t, w.client.Timeout, 1800*time.Millisecond); took > bound {
		t.Fatalf("the next alert was sent after %v, bound %v", took, bound)
	}
}

func TestWebhookReadsAtMostALimitOfTheResponse(t *testing.T) {
	written := make(chan int, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		chunk := make([]byte, 64<<10)
		n := 0
		for n < 256<<20 {
			k, err := w.Write(chunk)
			n += k
			if err != nil {
				break
			}
		}
		written <- n
	}))
	t.Cleanup(srv.Close)
	w := startWebhook(t)
	w.offer(hookAlert(10, "r", "s", detect.High), srv.URL, detect.High, 0)
	select {
	case n := <-written:
		if n >= 256<<20 {
			t.Fatalf("the webhook read the whole %d byte response", n)
		}
	case <-time.After(waitLimit):
		t.Fatal("the response was still being read")
	}
	if strings.Contains(w.logs.String(), "not delivered") {
		t.Fatalf("a 200 answer counted as a failure: %q", w.logs.String())
	}
}

func TestWebhookStopIsBounded(t *testing.T) {
	release := make(chan struct{})
	var mu sync.Mutex
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	logs := &syncBuffer{}
	w := newWebhook(log.New(logs, "", 0), http.ProxyFromEnvironment)
	go w.run()
	for i := range 3 {
		w.offer(hookAlert(uint64(10+i), "r", "s", detect.High), srv.URL, detect.High, 0)
	}
	// Two repeats held for a summary count among those not sent.
	w.offer(hookAlert(20, "q", "s", detect.High), srv.URL, detect.High, time.Hour)
	w.offer(hookAlert(21, "q", "s", detect.High), srv.URL, detect.High, time.Hour)
	waitUntil(t, "the first request", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return hits == 1
	})
	start := time.Now()
	w.stop(alertsStopLimit)
	if took := time.Since(start); took > alertsStopLimit {
		t.Fatalf("stop took %v", took)
	}
	if got := logs.String(); !strings.Contains(got, "webhook: 4 alerts, queued or held as summaries of repeats, were not sent because the daemon is stopping") || strings.Contains(got, "not delivered") {
		t.Fatalf("log = %q", got)
	}
}

func TestSeverityQueueDropsTheOldestOfTheLowest(t *testing.T) {
	q := sevQueue{max: 4}
	push := func(seq uint64, sev detect.Severity) bool {
		return q.push(Alert{Seq: seq, Finding: detect.Finding{Severity: sev}})
	}
	for i, sev := range []detect.Severity{detect.High, detect.Low, detect.Critical, detect.Low} {
		if push(uint64(i+1), sev) {
			t.Fatalf("alert %d dropped before the queue was full", i+1)
		}
	}
	// Full: a medium alert takes the place of the oldest low one.
	if !push(5, detect.Medium) {
		t.Fatal("no drop reported")
	}
	// An info alert is the lowest of all and is the one dropped.
	if !push(6, detect.Info) {
		t.Fatal("no drop reported")
	}
	// Critical alerts push out everything below them first.
	for i := uint64(7); i <= 9; i++ {
		push(i, detect.Critical)
	}
	var got []uint64
	for {
		a, ok := q.pop()
		if !ok {
			break
		}
		got = append(got, a.Seq)
	}
	if want := []uint64{3, 7, 8, 9}; !reflect.DeepEqual(got, want) {
		t.Fatalf("queue order %v, want %v", got, want)
	}
	if q.len() != 0 {
		t.Fatalf("len %d after draining", q.len())
	}
	// With the queue all critical, a critical alert pushes out the oldest.
	for i := uint64(1); i <= 5; i++ {
		push(i, detect.Critical)
	}
	if a, _ := q.pop(); a.Seq != 2 {
		t.Fatalf("first alert %d, want 2", a.Seq)
	}
}

func TestRedactURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://user:pw@hooks.example:8443/services/a/b?token=x#f": "https://hooks.example:8443",
		"http://127.0.0.1:9/x": "http://127.0.0.1:9",
		"::not a url":          "the configured URL",
	} {
		if got := redactURL(in); got != want {
			t.Errorf("redactURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWebhookTellsTheProxyOnce(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.URL.String())
		mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(proxy.Close)
	proxyURL, err := url.Parse(strings.Replace(proxy.URL, "http://", "http://ops:hunter4@", 1))
	if err != nil {
		t.Fatal(err)
	}
	logs := &syncBuffer{}
	w := newWebhook(log.New(logs, "", 0), http.ProxyURL(proxyURL))
	w.tellProxy("http://hooks.invalid/x?token=t")
	go w.run()
	t.Cleanup(func() { w.stop(alertsStopLimit) })
	for i := range 2 {
		w.offer(hookAlert(uint64(10+i), "r"+strconv.Itoa(i), "s", detect.High), "http://hooks.invalid/x?token=t", detect.High, 0)
	}
	waitUntil(t, "both alerts at the proxy", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(seen) == 2
	})
	mu.Lock()
	first := seen[0]
	mu.Unlock()
	if first != "POST http://hooks.invalid/x?token=t" {
		t.Fatalf("the proxy saw %q", first)
	}
	got := logs.String()
	want := "webhook: requests to http://hooks.invalid go through the proxy " + proxy.URL + ", set in the environment\n"
	if got != want {
		t.Fatalf("log = %q, want %q", got, want)
	}
}
