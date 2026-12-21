// Package notify follows the daemon's alert stream and shows findings as
// desktop notifications. It also defines the Alert the stream carries and
// the deduplication the daemon's webhook shares with it.
package notify

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/segfaultpw/orangebox/internal/detect"
)

// Sender shows one notification.
type Sender interface {
	Notify(title, body string, critical bool) error
}

const (
	// DefaultDedup is the deduplication window Run uses.
	DefaultDedup = 60 * time.Second
	retryMin     = time.Second
	retryMax     = 30 * time.Second
	// lineMax bounds one line of the stream; the daemon's alerts are far
	// smaller, see Alert.Bounded.
	lineMax  = 1 << 20
	titleMax = 120
	bodyMax  = 600
	// bodyPartMax is the share of each of the three parts of the body,
	// with the line breaks between them and the line that names the entry.
	bodyPartMax = (bodyMax - 3 - showMax) / 3
	showLead    = "orangebox show "
	// showMax is room for that line: the lead and the digits of a uint64.
	showMax = len(showLead) + 20
	// acceptGrace is how long a connection must stay open, with no data,
	// to count as accepted by the daemon.
	acceptGrace = time.Second
	dedupGroups = 4096
)

// Options configure RunOptions.
type Options struct {
	// Socket is the daemon's alerts socket.
	Socket string
	// Min is the lowest severity shown.
	Min    detect.Severity
	Sender Sender
	// Dedup is the window within which alerts of one rule in one session
	// collapse into one notification with a count; 0 shows every alert.
	Dedup time.Duration
	// Log takes the notifier's own messages; nil writes them to stderr.
	Log *log.Logger
}

// Run shows every alert from the daemon at sock of severity min or above
// through s, until ctx is done. It connects again, with a backoff from one
// second doubling to thirty, whenever the daemon is not there or goes away.
func Run(ctx context.Context, sock string, minSeverity detect.Severity, s Sender) error {
	return RunOptions(ctx, Options{Socket: sock, Min: minSeverity, Sender: s, Dedup: DefaultDedup})
}

// RunOptions is Run with every setting given. It returns nil once ctx is
// done; it fails only for options it cannot run with.
func RunOptions(ctx context.Context, o Options) error {
	if o.Sender == nil {
		return errors.New("notify: no sender")
	}
	if o.Log == nil {
		o.Log = log.New(os.Stderr, "orangebox notify: ", 0)
	}
	n := &notifier{o: o, dedup: NewDedup(dedupGroups)}
	alerts := make(chan Alert)
	var wg sync.WaitGroup
	wg.Go(func() { n.follow(ctx, alerts) })
	defer wg.Wait()
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case a := <-alerts:
			n.take(a, time.Now())
		case <-timer.C:
		}
		due, next := n.dedup.Due(time.Now())
		for _, a := range due {
			n.show(a)
		}
		if !next.IsZero() {
			timer.Reset(time.Until(next))
		}
	}
}

type notifier struct {
	o     Options
	dedup *Dedup
	// failing is set while notifications fail, so that a failure is
	// logged once and not for every alert.
	failing bool
}

// follow connects to the daemon and sends what it streams to alerts, and
// connects again when the connection ends, until ctx is done.
func (n *notifier) follow(ctx context.Context, alerts chan<- Alert) {
	wait := retryMin
	down, closed := false, false
	for {
		var dl net.Dialer
		c, err := dl.DialContext(ctx, "unix", n.o.Socket)
		if err == nil {
			start := time.Now()
			var accepted atomic.Bool
			announce := func() {
				if !accepted.Swap(true) {
					n.o.Log.Printf("connected to %s", n.o.Socket)
				}
			}
			// The daemon closes a connection it refuses at once, and sends
			// nothing to say so, so the connection counts as made once data
			// comes or it stays open.
			grace := time.AfterFunc(acceptGrace, announce)
			err := n.read(ctx, c, alerts, announce)
			grace.Stop()
			if ctx.Err() != nil {
				return
			}
			switch {
			case accepted.Load():
				down, closed = false, false
				if err != nil {
					n.o.Log.Printf("lost the connection to %s: %v", n.o.Socket, err)
				} else {
					n.o.Log.Printf("lost the connection to %s", n.o.Socket)
				}
			case !closed:
				// A daemon that restarts closes its connections the same
				// way, so this is not called a refusal.
				n.o.Log.Printf("%s: the daemon closed the connection before sending anything; if this repeats, too many subscribers may be attached: check orangebox status", n.o.Socket)
				closed = true
			}
			// A daemon that restarts under socket activation is reachable
			// again at once. One that keeps closing the connection gets the
			// backoff instead of a busy loop.
			if time.Since(start) >= retryMax {
				wait = retryMin
				continue
			}
		} else {
			if ctx.Err() != nil {
				return
			}
			if !down {
				n.o.Log.Printf("cannot connect to %s: %v; trying again", n.o.Socket, err)
				down = true
			}
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		wait = min(wait*2, retryMax)
	}
}

// read decodes the alerts of one connection until it ends, and calls
// announce when the first data arrives. It returns why the stream ended,
// nil for an orderly close.
func (n *notifier) read(ctx context.Context, c net.Conn, alerts chan<- Alert, announce func()) error {
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	defer func() { _ = c.Close() }()
	sc := bufio.NewScanner(firstData{r: c, announce: announce})
	sc.Buffer(make([]byte, 0, 4096), lineMax)
	ignored := false
	for sc.Scan() {
		var a Alert
		if err := json.Unmarshal(sc.Bytes(), &a); err != nil {
			if !ignored {
				n.o.Log.Printf("ignored a line from %s that is not an alert: %v", n.o.Socket, err)
				ignored = true
			}
			continue
		}
		select {
		case alerts <- a:
		case <-ctx.Done():
			return nil
		}
	}
	return sc.Err()
}

// firstData calls announce when its reader first gives data.
type firstData struct {
	r        io.Reader
	announce func()
}

func (f firstData) Read(p []byte) (int, error) {
	n, err := f.r.Read(p)
	if n > 0 {
		f.announce()
	}
	return n, err
}

func (n *notifier) take(a Alert, now time.Time) {
	if a.Finding.Severity < n.o.Min {
		return
	}
	for _, out := range n.dedup.Add(a, n.o.Dedup, now) {
		n.show(out)
	}
}

func (n *notifier) show(a Alert) {
	title, body := format(a)
	err := n.o.Sender.Notify(title, body, a.Finding.Severity >= detect.Critical)
	switch {
	case err != nil && !n.failing:
		n.o.Log.Printf("desktop notification failed: %v; later alerts are tried again", err)
		n.failing = true
	case err == nil && n.failing:
		n.o.Log.Printf("desktop notifications work again")
		n.failing = false
	}
}

var markup = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

// format builds the notification of a. Everything in it passes through
// plain first, because an agent controls most of it. Notification servers
// may read the body as markup, so its markup characters are escaped; the
// title is plain text by the specification, so they are dropped from it.
// The count of a summary is in the title, and each part of the body has
// its own share of bodyMax, so no part can push another out.
func format(a Alert) (title, body string) {
	suffix := ""
	if a.Count > 1 {
		suffix = " (x" + strconv.Itoa(a.Count) + ")"
	}
	title = "orangebox: " + a.Finding.Severity.String() + " " + a.Finding.Rule
	title = Truncate(strings.Map(func(r rune) rune {
		if r == '<' || r == '>' || r == '&' {
			return -1
		}
		return r
	}, plain(title)), titleMax-len(suffix)) + suffix
	var parts []string
	for _, s := range []string{a.Finding.Message, a.Summary, a.CWD} {
		if s != "" {
			parts = append(parts, cutEscaped(markup.Replace(plain(s)), bodyPartMax))
		}
	}
	// A notification has room for the head of a command only. The entry's
	// number is how the reader gets the rest.
	if a.Finding.Ref != 0 {
		parts = append(parts, showLead+strconv.FormatUint(a.Finding.Ref, 10))
	}
	return title, strings.Join(parts, "\n")
}

// cutEscaped cuts s, whose only & are the starts of entities, to at most n
// bytes without splitting a character or an entity.
func cutEscaped(s string, n int) string {
	s = Truncate(s, n)
	if i := strings.LastIndexByte(s, '&'); i >= 0 && !strings.Contains(s[i:], ";") {
		s = s[:i]
	}
	return s
}

// plain makes s safe to show on one line, as the orangebox command line
// does with what it prints: line breaks, control characters, escape
// sequences, invisible formatting characters (bidirectional overrides,
// zero-width spaces) and invalid UTF-8 are shown as escapes.
func plain(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, w := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && w == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.In(r, unicode.Zl, unicode.Zp):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
		i += w
	}
	return b.String()
}

// Retrying returns a Sender that calls connect when it is first used, and
// again on every later use until connect succeeds. A notifier that starts
// before the desktop session's bus is up thus notifies once it is.
func Retrying(connect func() (Sender, error)) Sender {
	return &retrying{connect: connect}
}

type retrying struct {
	mu      sync.Mutex
	connect func() (Sender, error)
	s       Sender
}

func (r *retrying) Notify(title, body string, critical bool) error {
	r.mu.Lock()
	if r.s == nil {
		s, err := r.connect()
		if err != nil {
			r.mu.Unlock()
			return err
		}
		r.s = s
	}
	s := r.s
	r.mu.Unlock()
	return s.Notify(title, body, critical)
}
