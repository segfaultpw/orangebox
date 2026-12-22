package daemon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/notify"
	"github.com/segfaultpw/orangebox/internal/version"
)

const (
	// webhookQueue bounds the alerts waiting to be posted.
	webhookQueue = 1024
	// webhookTimeout covers one whole request: connecting, sending, the
	// answer and reading its body.
	webhookTimeout  = 5 * time.Second
	webhookAttempts = 3
	// webhookPause follows an alert that could not be delivered, so an
	// endpoint that is down is not hammered by the queue behind it.
	webhookPause = 4 * time.Second
	// responseMax is how much of an answer is read before the connection
	// is dropped; the body is never used.
	responseMax    = 64 << 10
	dedupGroups    = 4096
	severityLevels = int(detect.Critical) + 1
)

// webhookWaits are the pauses before the second and the third attempt.
var webhookWaits = []time.Duration{time.Second, 2 * time.Second}

// webhook posts alerts from its own goroutine. offer, called on the
// pipeline goroutine, only filters, deduplicates and queues, under a lock
// the worker never holds across a request. Failures are told on stderr,
// rate limited, and never in the audit log; the URL is told by scheme and
// host only, because webhook URLs carry their token in the userinfo, the
// path or the query.
type webhook struct {
	log    *log.Logger
	client *http.Client
	waits  []time.Duration
	pause  time.Duration
	// proxy is the client's choice of proxy; proxyTold is the scheme and
	// host it was last told for.
	proxy     func(*http.Request) (*url.URL, error)
	proxyTold string

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	wake   chan struct{}

	mu sync.Mutex
	// url is the URL of the newest offer, which summaries go to.
	url     string
	queue   sevQueue
	dedup   *notify.Dedup
	dropped int

	// The worker's own.
	lost             int
	failLog, dropLog throttle
}

// queuedAlert is an alert and the URL it is for: the one configured when
// it was raised.
type queuedAlert struct {
	order uint64
	url   string
	a     Alert
}

// newWebhook returns a webhook whose requests go through the proxy that
// proxy picks, as http.ProxyFromEnvironment does for an operator behind a
// proxy.
func newWebhook(logger *log.Logger, proxy func(*http.Request) (*url.URL, error)) *webhook {
	ctx, cancel := context.WithCancel(context.Background())
	return &webhook{
		log:    logger,
		proxy:  proxy,
		client: postClient(proxy),
		waits:  webhookWaits,
		pause:  webhookPause,
		ctx:    ctx,
		cancel: cancel,
		done:   make(chan struct{}),
		wake:   make(chan struct{}, 1),
		queue:  sevQueue{max: webhookQueue},
		dedup:  notify.NewDedup(dedupGroups),
	}
}

// postClient is the client of the daemon's own posts.
func postClient(proxy func(*http.Request) (*url.URL, error)) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.MaxResponseHeaderBytes = responseMax
	tr.Proxy = proxy
	return &http.Client{
		Transport: tr,
		Timeout:   webhookTimeout,
		// A redirect could send what is posted, and the token in the URL,
		// somewhere the configuration did not name.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// offer queues a for rawURL if it is at least minSeverity, after
// deduplication within window. An empty URL turns the webhook off.
func (w *webhook) offer(a Alert, rawURL string, minSeverity detect.Severity, window time.Duration) {
	w.mu.Lock()
	w.url = rawURL
	if rawURL == "" || a.Finding.Severity < minSeverity {
		w.mu.Unlock()
		return
	}
	for _, out := range w.dedup.Add(a, window, time.Now()) {
		w.enqueue(rawURL, out)
	}
	w.mu.Unlock()
	select {
	case w.wake <- struct{}{}:
	default:
	}
}

// enqueue must be called with mu held.
func (w *webhook) enqueue(rawURL string, a Alert) {
	if w.queue.pushTo(rawURL, a) {
		w.dropped++
	}
}

func (w *webhook) run() {
	defer close(w.done)
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	for w.ctx.Err() == nil {
		w.mu.Lock()
		due, next := w.dedup.Due(time.Now())
		if w.url != "" {
			for _, a := range due {
				w.enqueue(w.url, a)
			}
		}
		q, ok := w.queue.popItem()
		w.lost += w.dropped
		w.dropped = 0
		w.mu.Unlock()
		w.reportDrops()
		if ok {
			w.tellProxy(q.url)
			w.deliver(q.url, q.a)
			continue
		}
		if !next.IsZero() {
			timer.Reset(time.Until(next))
		}
		select {
		case <-w.wake:
		case <-timer.C:
		case <-w.ctx.Done():
		}
	}
}

// stop ends the worker within limit, giving up a request in flight, and
// tells how many queued alerts were not sent.
func (w *webhook) stop(limit time.Duration) {
	w.cancel()
	t := time.NewTimer(limit)
	defer t.Stop()
	select {
	case <-w.done:
	case <-t.C:
		w.log.Printf("webhook: the sender did not stop within %v", limit)
	}
	w.mu.Lock()
	n := w.queue.len() + w.dedup.Pending()
	w.mu.Unlock()
	if n > 0 {
		w.log.Printf("webhook: %d alerts, queued or held as summaries of repeats, were not sent because the daemon is stopping", n)
	}
}

// tellProxy says once for each webhook host which proxy its requests go
// through, if any, so that a proxy set in the environment is no surprise.
// It is called before the worker runs and then by the worker only.
func (w *webhook) tellProxy(rawURL string) {
	u, err := url.Parse(rawURL)
	if rawURL == "" || err != nil || u.Host == "" {
		return
	}
	host := u.Scheme + "://" + u.Host
	if host == w.proxyTold {
		return
	}
	w.proxyTold = host
	p, err := w.proxy(&http.Request{URL: u})
	switch {
	case err != nil:
		w.log.Printf("webhook: the proxy settings of the environment do not apply to %s: %v", host, err)
	case p != nil:
		w.log.Printf("webhook: requests to %s go through the proxy %s, set in the environment", host, redactURL(p.String()))
	}
}

func (w *webhook) reportDrops() {
	if w.lost == 0 {
		return
	}
	if ok, _ := w.dropLog.allow(time.Now()); ok {
		w.log.Printf("webhook queue is full: %d alerts were dropped, the oldest of the lowest severity first; they are in the log", w.lost)
		w.lost = 0
	}
}

// deliver posts a, trying again after each pause in waits on a failure
// that may pass.
func (w *webhook) deliver(rawURL string, a Alert) {
	body, err := json.Marshal(a)
	if err != nil {
		w.log.Printf("webhook: encode alert %d: %v", a.Seq, err)
		return
	}
	var last error
	attempts := 0
	for attempts < webhookAttempts {
		if attempts > 0 && !w.sleep(w.waits[min(attempts-1, len(w.waits)-1)]) {
			return
		}
		attempts++
		retry, err := post(w.ctx, w.client, rawURL, "application/json", body)
		if err == nil {
			return
		}
		last = err
		if !retry {
			break
		}
	}
	if w.ctx.Err() != nil {
		return
	}
	if ok, held := w.failLog.allow(time.Now()); ok {
		w.log.Printf("webhook to %s: alert %d not delivered after %d %s: %v%s",
			redactURL(rawURL), a.Seq, attempts, plural(attempts, "attempt", "attempts"), last, heldNote(held))
	}
	w.sleep(w.pause)
}

// post sends one request. It reports whether a failure may pass on its
// own: no answer, a server error or too many requests.
func post(ctx context.Context, client *http.Client, rawURL, contentType string, body []byte) (retry bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, rawURL, bytes.NewReader(body))
	if err != nil {
		return false, errors.New("the request cannot be built from the configured URL")
	}
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("User-Agent", "orangebox/"+version.String())
	resp, err := client.Do(req)
	if err != nil {
		// A url.Error repeats the whole URL, token included.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return true, err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, responseMax))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return false, nil
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return true, fmt.Errorf("the server answered HTTP %d", resp.StatusCode)
	}
	return false, fmt.Errorf("the server answered HTTP %d", resp.StatusCode)
}

// sleep waits for d, and reports false if the webhook stopped meanwhile.
func (w *webhook) sleep(d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return true
	case <-w.ctx.Done():
		return false
	}
}

// redactURL is the scheme and host of a webhook URL.
func redactURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return "the configured URL"
	}
	return u.Scheme + "://" + u.Host
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// sevQueue is a bounded queue of alerts. When it is full the alert dropped
// is the oldest of the lowest severity, or the new one if it is lower
// still, so a critical alert never makes way for a lower one.
type sevQueue struct {
	max     int
	byLevel [severityLevels][]queuedAlert
	n       int
	next    uint64
}

func level(a Alert) int {
	return min(max(int(a.Finding.Severity), 0), severityLevels-1)
}

// push queues a with no URL; it reports whether an alert was dropped.
func (q *sevQueue) push(a Alert) bool { return q.pushTo("", a) }

func (q *sevQueue) pushTo(rawURL string, a Alert) (dropped bool) {
	lv := level(a)
	if q.n >= q.max {
		low := 0
		for low < severityLevels && len(q.byLevel[low]) == 0 {
			low++
		}
		if low == severityLevels || lv < low {
			return true
		}
		q.byLevel[low][0] = queuedAlert{}
		q.byLevel[low] = q.byLevel[low][1:]
		q.n--
		dropped = true
	}
	q.next++
	q.byLevel[lv] = append(q.byLevel[lv], queuedAlert{order: q.next, url: rawURL, a: a})
	q.n++
	return dropped
}

func (q *sevQueue) pop() (Alert, bool) {
	it, ok := q.popItem()
	return it.a, ok
}

// popItem takes the oldest alert of any severity.
func (q *sevQueue) popItem() (queuedAlert, bool) {
	best := -1
	for lv := range q.byLevel {
		if len(q.byLevel[lv]) > 0 && (best < 0 || q.byLevel[lv][0].order < q.byLevel[best][0].order) {
			best = lv
		}
	}
	if best < 0 {
		return queuedAlert{}, false
	}
	it := q.byLevel[best][0]
	q.byLevel[best][0] = queuedAlert{}
	q.byLevel[best] = q.byLevel[best][1:]
	q.n--
	return it, true
}

func (q *sevQueue) len() int { return q.n }
