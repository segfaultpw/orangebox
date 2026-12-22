package daemon

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/segfaultpw/orangebox/internal/config"
	"github.com/segfaultpw/orangebox/internal/store"
)

// headRetry is how soon a copy that could not be sent is tried again, when
// the configured interval is longer.
const headRetry = time.Minute

// headCopier posts where the log stands to a server, so that a copy of it
// leaves the machine: a log that root cuts back later no longer matches
// the copies. A copy is the line orangebox head prints, which
// orangebox verify --heads reads. The daemon sends it and not a job of the
// user's, because the agent can stop that one.
type headCopier struct {
	log    *log.Logger
	client *http.Client
	retry  time.Duration

	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}
	wake   chan struct{}

	mu    sync.Mutex
	url   string
	every time.Duration
	line  string
}

func newHeadCopier(logger *log.Logger, proxy func(*http.Request) (*url.URL, error)) *headCopier {
	ctx, cancel := context.WithCancel(context.Background())
	return &headCopier{
		log: logger, client: postClient(proxy), retry: headRetry,
		ctx: ctx, cancel: cancel, done: make(chan struct{}), wake: make(chan struct{}, 1),
	}
}

// configure takes the settings in force. A new URL gets a copy at once.
func (h *headCopier) configure(c config.HeadCopy) {
	h.mu.Lock()
	h.url, h.every = c.URL, time.Duration(c.EveryMinutes)*time.Minute
	h.mu.Unlock()
	h.poke()
}

// stands says where the log stands. It is told only entries that are on
// the disk: a copy of one that a power loss then takes back would look
// like a log that was cut.
func (h *headCopier) stands(seq uint64, hash string, ts time.Time) {
	h.mu.Lock()
	first := h.line == ""
	h.line = fmt.Sprintf("seq=%d ts=%s hash=%s\n", seq, ts.UTC().Format(store.TSLayout), hash)
	h.mu.Unlock()
	if first {
		h.poke()
	}
}

func (h *headCopier) poke() {
	select {
	case h.wake <- struct{}{}:
	default:
	}
}

func (h *headCopier) run() {
	defer close(h.done)
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	var (
		sentTo string
		tried  time.Time
		failed bool
	)
	for {
		h.mu.Lock()
		to, every, line := h.url, h.every, h.line
		h.mu.Unlock()
		if to != sentTo {
			tried, failed = time.Time{}, false
			sentTo = to
		}
		wait := every
		if failed {
			wait = min(wait, h.retry)
		}
		switch left := time.Until(tried.Add(wait)); {
		case to == "" || line == "":
			timer.Stop()
		case left > 0:
			timer.Reset(left)
		default:
			_, err := post(h.ctx, h.client, to, "text/plain; charset=utf-8", []byte(line))
			if h.ctx.Err() != nil {
				return
			}
			switch {
			case err != nil && !failed:
				h.log.Printf("head copy to %s not delivered, trying again until it is: %v", redactURL(to), err)
			case err == nil && failed:
				h.log.Printf("head copy to %s delivered again", redactURL(to))
			}
			tried, failed = time.Now(), err != nil
			continue
		}
		select {
		case <-h.wake:
		case <-timer.C:
		case <-h.ctx.Done():
			return
		}
	}
}

// stop ends the worker, giving up a request in flight.
func (h *headCopier) stop() {
	h.cancel()
	<-h.done
}
