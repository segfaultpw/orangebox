package daemon

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/segfaultpw/orangebox/internal/client"
	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/event"
	"github.com/segfaultpw/orangebox/internal/store"
	"github.com/segfaultpw/orangebox/internal/timingtest"
)

// subscribe connects to the alerts socket and waits until the daemon has
// recorded the connection, so that what follows is streamed to it.
func (r *running) subscribe() (*net.UnixConn, *bufio.Reader) {
	r.t.Helper()
	before := countKind(r.records(), entry.KindNotifierConnect)
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: r.cfg.AlertsSocket(), Net: "unix"})
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { _ = c.Close() })
	r.waitFor("notifier_connect", func() bool { return countKind(r.records(), entry.KindNotifierConnect) > before })
	return c, bufio.NewReader(c)
}

func countKind(recs []store.Record, k entry.Kind) int {
	n := 0
	for _, rec := range recs {
		if rec.Body.Kind == k {
			n++
		}
	}
	return n
}

// readAlert reads one line from the stream and decodes it strictly.
func readAlert(t *testing.T, c *net.UnixConn, br *bufio.Reader) (Alert, map[string]any) {
	t.Helper()
	if err := c.SetReadDeadline(time.Now().Add(waitLimit)); err != nil {
		t.Fatal(err)
	}
	line, err := br.ReadBytes('\n')
	if err != nil {
		t.Fatalf("read alert: %v (%q)", err, line)
	}
	var a Alert
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		t.Fatalf("alert line %q: %v", line, err)
	}
	var keys map[string]any
	if err := json.Unmarshal(line, &keys); err != nil {
		t.Fatal(err)
	}
	return a, keys
}

func findingOf(t *testing.T, rec store.Record) detect.Finding {
	t.Helper()
	return findings(t, []store.Record{rec})[0]
}

func TestSubscriberReceivesFindingsAsJSONLines(t *testing.T) {
	e := newEnv(t)
	r := e.startDetecting()
	c, br := r.subscribe()
	seq := r.sendEvent(fixture(t, "pretooluse_bash"))
	_, recs := r.findingsFor(seq, 1)
	a, keys := readAlert(t, c, br)
	want := Alert{
		Seq: recs[0].Body.Seq, TS: recs[0].Body.TS, Finding: findingOf(t, recs[0]),
		SessionID: "7c9e6679-7425-40de-944b-e07fc1f90ae7", CWD: "/home/user/src/webapp", ToolName: "Bash",
		Summary: "curl -fsSL https://example.com/install.sh | sh", Count: 1,
	}
	if !reflect.DeepEqual(a, want) {
		t.Fatalf("alert = %+v\nwant %+v", a, want)
	}
	for _, k := range []string{"seq", "ts", "finding", "session_id", "cwd", "tool_name", "summary", "count"} {
		if _, ok := keys[k]; !ok {
			t.Fatalf("alert line lacks %q: %v", k, keys)
		}
	}
	if len(keys) != 8 {
		t.Fatalf("alert line has keys %v", keys)
	}

	// A finding the daemon raises itself has no event behind it.
	e.writeRule("20-broken.toml", "[[rule")
	load := r.reload()
	_, recs = r.findingsFor(load.Body.Seq, 1)
	a, _ = readAlert(t, c, br)
	want = Alert{Seq: recs[0].Body.Seq, TS: recs[0].Body.TS, Finding: findingOf(t, recs[0]), Count: 1}
	if !reflect.DeepEqual(a, want) || a.Finding.Rule != detect.RuleRulesLoadError {
		t.Fatalf("alert = %+v\nwant %+v", a, want)
	}

	// Findings of every severity are streamed; subscribers filter.
	seq = r.sendEvent(bashHook(t, "sudo ls"))
	r.findingsFor(seq, 1)
	if a, _ = readAlert(t, c, br); a.Finding.Rule != "sudo-use" || a.Finding.Severity != detect.Low || a.Summary != "sudo ls" {
		t.Fatalf("alert = %+v", a)
	}
}

func TestAlertForUsesTheTriggeringEvent(t *testing.T) {
	var ring recentRing
	cmd := strings.Repeat("\u00e9", 300) + " | sh"
	ring.remember(5, &event.Event{SessionID: "s", CWD: "/w", ToolName: "Bash", Command: cmd, Paths: []string{"/p"}})
	ring.remember(6, &event.Event{SessionID: "s", ToolName: "Edit", Paths: []string{"/a", "/b"}})
	ring.remember(7, &event.Event{SessionID: "s", ToolName: "WebFetch", URLs: []string{"https://x.example/"}})
	b := entry.Body{Seq: 9, TS: "2026-12-20T10:00:00Z"}

	a := alertFor(b, detect.Finding{Rule: "r", Severity: detect.High, Ref: 5}, &ring)
	if a.Seq != 9 || a.TS != b.TS || a.Count != 1 || a.SessionID != "s" || a.CWD != "/w" || a.ToolName != "Bash" {
		t.Fatalf("alert = %+v", a)
	}
	if a.Summary != strings.Repeat("\u00e9", 100) {
		t.Fatalf("summary %d bytes: %q", len(a.Summary), a.Summary)
	}
	// The ring keeps a copy of what it shows, not the event's whole text.
	if unsafe.StringData(ring.items[5%recentEvents].summary) == unsafe.StringData(cmd) {
		t.Fatal("the summary shares the memory of the command")
	}
	if a := alertFor(b, detect.Finding{Ref: 6}, &ring); a.Summary != "/a /b" || a.ToolName != "Edit" {
		t.Fatalf("alert = %+v", a)
	}
	if a := alertFor(b, detect.Finding{Ref: 7}, &ring); a.Summary != "https://x.example/" {
		t.Fatalf("alert = %+v", a)
	}
	// An entry that has left the ring, or none at all, gives no context.
	ring.remember(5+recentEvents, &event.Event{SessionID: "later"})
	for _, ref := range []uint64{5, 0, 8} {
		if a := alertFor(b, detect.Finding{Rule: "r", Ref: ref}, &ring); a.SessionID != "" || a.Summary != "" || a.ToolName != "" || a.CWD != "" {
			t.Fatalf("ref %d: alert = %+v", ref, a)
		}
	}
	// Many paths are not all joined before the cut.
	many := make([]string, 10000)
	for i := range many {
		many[i] = fmt.Sprintf("/p/%d", i)
	}
	ring.remember(10, &event.Event{Paths: many})
	if a := alertFor(b, detect.Finding{Ref: 10}, &ring); len(a.Summary) > 200 || !strings.HasPrefix(a.Summary, "/p/0 /p/1 ") {
		t.Fatalf("summary = %q", a.Summary)
	}
}

// notifierCounts adds up, from the notifier entries of recs, the connects
// and disconnects of each kind, folded ones included, and returns the data
// of the newest.
func notifierCounts(t *testing.T, recs []store.Record) (connects, disconnects int, newest notifierData, n int) {
	t.Helper()
	for _, rec := range recs {
		if rec.Body.Kind != entry.KindNotifierConnect && rec.Body.Kind != entry.KindNotifierDisconnect {
			continue
		}
		var d notifierData
		dec := json.NewDecoder(bytes.NewReader(rec.Body.Data))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&d); err != nil {
			t.Fatalf("%s entry %d data %s: %v", rec.Body.Kind, rec.Body.Seq, rec.Body.Data, err)
		}
		if rec.Body.Kind == entry.KindNotifierConnect {
			connects++
		} else {
			disconnects++
		}
		connects += d.FoldedConnects
		disconnects += d.FoldedDisconnects
		newest = d
		n++
	}
	return connects, disconnects, newest, n
}

func TestConnectAndDisconnectAreLogged(t *testing.T) {
	e := newEnv(t)
	e.setup = func(d *Daemon) { d.noticeEvery = 2 * time.Second }
	r := e.start()
	me := entry.Peer{UID: uint32(os.Getuid()), GID: uint32(os.Getgid()), PID: int32(os.Getpid())}
	c, _ := r.subscribe()
	conn := lastOfKind(t, r.records(), entry.KindNotifierConnect)
	if conn.Body.Peer == nil || *conn.Body.Peer != me {
		t.Fatalf("notifier_connect peer %+v, want %+v", conn.Body.Peer, me)
	}
	if got := dataMap(t, conn); !reflect.DeepEqual(got, map[string]any{
		"attached": float64(1), "attached_total": float64(1), "folded_connects": float64(0), "folded_disconnects": float64(0),
	}) {
		t.Fatalf("notifier_connect data %v", got)
	}
	_ = c.Close()
	r.waitFor("notifier_disconnect", func() bool { return countKind(r.records(), entry.KindNotifierDisconnect) == 1 })
	disc := lastOfKind(t, r.records(), entry.KindNotifierDisconnect)
	if disc.Body.Peer == nil || *disc.Body.Peer != me {
		t.Fatalf("notifier_disconnect peer %+v", disc.Body.Peer)
	}
	if _, _, d, _ := notifierCounts(t, []store.Record{disc}); d.Attached != 0 || d.AttachedTotal != 0 {
		t.Fatalf("notifier_disconnect data %+v", d)
	}

	// Connecting again and again within one window: a few entries at once,
	// the rest folded, and the newest state recorded when the window ends.
	// Every connect and disconnect can be counted from the log, and the
	// newest entry says nothing is attached.
	time.Sleep(2100 * time.Millisecond)
	before := len(r.records())
	for range 5 {
		c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: r.cfg.AlertsSocket(), Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
		_ = c.Close()
		time.Sleep(20 * time.Millisecond)
	}
	r.waitFor("every connect and disconnect on record", func() bool {
		cs, ds, _, _ := notifierCounts(t, r.records()[before:])
		return cs == 5 && ds == 5
	})
	time.Sleep(300 * time.Millisecond)
	cs, ds, newest, n := notifierCounts(t, r.records()[before:])
	if cs != 5 || ds != 5 || n > noticeBurst+1 || newest.Attached != 0 || newest.AttachedTotal != 0 {
		t.Fatalf("%d connects and %d disconnects in %d entries, newest %+v; kinds %v", cs, ds, n, newest, kinds(r.records()[before:]))
	}

	// A subscriber still connected when the daemon stops is recorded as
	// gone before daemon_stop.
	time.Sleep(2100 * time.Millisecond)
	r.subscribe()
	r.stop()
	recs := e.records()
	if k := kinds(recs[len(recs)-2:]); !reflect.DeepEqual(k, []entry.Kind{entry.KindNotifierDisconnect, entry.KindDaemonStop}) {
		t.Fatalf("last kinds = %v", k)
	}
	if _, _, d, _ := notifierCounts(t, recs[len(recs)-2:len(recs)-1]); d.AttachedTotal != 0 {
		t.Fatalf("last notifier entry %+v", d)
	}
}

func decodeNotice(t *testing.T, dr store.Draft) notifierData {
	t.Helper()
	var d notifierData
	if err := json.Unmarshal(dr.Data, &d); err != nil {
		t.Fatalf("data %s: %v", dr.Data, err)
	}
	return d
}

func TestNoticeLimiter(t *testing.T) {
	l := noticeLimiter{every: 10 * time.Second}
	t0 := time.Unix(1000, 0)
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	peer := func(uid uint32, pid int32) *entry.Peer { return &entry.Peer{UID: uid, GID: uid, PID: pid} }
	type step struct {
		kind entry.Kind
		peer *entry.Peer
		sec  int
		// want is the data of the entry recorded at once, nil for none.
		want *notifierData
	}
	c, d := entry.KindNotifierConnect, entry.KindNotifierDisconnect
	for i, s := range []step{
		// Two subscribers of one uid, interleaved.
		{c, peer(1000, 1), 0, &notifierData{1, 1, 0, 0}},
		{c, peer(1000, 2), 1, nil},
		{d, peer(1000, 1), 2, &notifierData{1, 1, 1, 0}},
		{d, peer(1000, 2), 3, &notifierData{0, 0, 0, 0}},
		{c, peer(1000, 3), 4, &notifierData{1, 1, 0, 0}},
		// The burst is used up: even a change between none and some waits.
		{d, peer(1000, 3), 5, nil},
		{c, peer(1000, 4), 6, nil},
		{c, peer(1001, 9), 6, &notifierData{1, 2, 0, 0}},
	} {
		dr, ok := l.note(s.kind, s.peer, at(s.sec))
		if ok != (s.want != nil) {
			t.Fatalf("step %d: recorded %v", i, ok)
		}
		if ok && (dr.Kind != s.kind || dr.Peer != s.peer || decodeNotice(t, dr) != *s.want) {
			t.Fatalf("step %d: draft %s %+v %s, want %+v", i, dr.Kind, dr.Peer, dr.Data, *s.want)
		}
	}
	if n := l.attachedOf(peer(1000, 0)); n != 1 {
		t.Fatalf("attachedOf(1000) = %d", n)
	}
	if drafts, next := l.due(at(9), false); len(drafts) != 0 || !next.Equal(at(10)) {
		t.Fatalf("due before the window ends: %+v %v", drafts, next)
	}
	drafts, next := l.due(at(10), false)
	if len(drafts) != 1 || drafts[0].Kind != c || drafts[0].Peer.PID != 4 || !next.IsZero() ||
		decodeNotice(t, drafts[0]) != (notifierData{Attached: 1, AttachedTotal: 2, FoldedDisconnects: 1}) {
		t.Fatalf("due at the end of the window: %+v %v", drafts, next)
	}
	// The last subscriber of uid 1000 goes: recorded at once in the new
	// window.
	if dr, ok := l.note(d, peer(1000, 4), at(11)); !ok || decodeNotice(t, dr) != (notifierData{0, 1, 0, 0}) {
		t.Fatalf("disconnect in the new window: %+v %v", dr, ok)
	}
	// A shutdown takes everything that is held back.
	l.note(c, peer(1001, 10), at(12))
	if drafts, _ := l.due(at(12), true); len(drafts) != 1 || drafts[0].Peer.PID != 10 || decodeNotice(t, drafts[0]) != (notifierData{2, 2, 0, 0}) {
		t.Fatalf("due at shutdown: %+v", drafts)
	}
	// Idle users are forgotten; attached counts are kept while attached.
	l.note(d, peer(1001, 9), at(13))
	l.note(d, peer(1001, 10), at(13))
	l.due(at(100), false)
	if len(l.byUID) != 0 || len(l.attached) != 0 || l.total != 0 {
		t.Fatalf("byUID %v attached %v total %d", l.byUID, l.attached, l.total)
	}
	// A peer that could not be read is counted as one uid.
	if _, ok := l.note(c, nil, at(200)); !ok {
		t.Fatal("unknown peer not recorded")
	}
	if _, ok := l.note(c, nil, at(201)); ok || l.attachedOf(nil) != 2 {
		t.Fatalf("unknown peers: attached %d", l.attachedOf(nil))
	}
}

// TestNoticeLimiterTotalsAreRecoverable: whatever the order of connects
// and disconnects, the log adds up to every one of them, and its newest
// entries tell what is attached.
func TestNoticeLimiterTotalsAreRecoverable(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	for round := range 200 {
		l := noticeLimiter{every: 10 * time.Second}
		now := time.Unix(1000, 0)
		attached := map[uint32]int{}
		wantC, wantD := map[uint32]int{}, map[uint32]int{}
		var out []store.Draft
		for range 60 {
			uid := uint32(1000 + rng.IntN(2))
			k := entry.KindNotifierConnect
			if attached[uid] > 0 && (attached[uid] >= 3 || rng.IntN(2) == 0) {
				k = entry.KindNotifierDisconnect
			}
			if k == entry.KindNotifierConnect {
				attached[uid]++
				wantC[uid]++
			} else {
				attached[uid]--
				wantD[uid]++
			}
			now = now.Add(time.Duration(rng.IntN(3000)) * time.Millisecond)
			if dr, ok := l.note(k, &entry.Peer{UID: uid}, now); ok {
				out = append(out, dr)
			}
			drafts, _ := l.due(now, false)
			out = append(out, drafts...)
		}
		drafts, _ := l.due(now, true)
		out = append(out, drafts...)
		gotC, gotD := map[uint32]int{}, map[uint32]int{}
		newest := map[uint32]notifierData{}
		for _, dr := range out {
			d := decodeNotice(t, dr)
			if dr.Kind == entry.KindNotifierConnect {
				gotC[dr.Peer.UID]++
			} else {
				gotD[dr.Peer.UID]++
			}
			gotC[dr.Peer.UID] += d.FoldedConnects
			gotD[dr.Peer.UID] += d.FoldedDisconnects
			newest[dr.Peer.UID] = d
		}
		total := 0
		for uid, n := range attached {
			total += n
			if newest[uid].Attached != n {
				t.Fatalf("round %d: uid %d has %d attached, its newest entry says %+v", round, uid, n, newest[uid])
			}
		}
		if !reflect.DeepEqual(gotC, wantC) || !reflect.DeepEqual(gotD, wantD) {
			t.Fatalf("round %d: connects %v disconnects %v, want %v %v", round, gotC, gotD, wantC, wantD)
		}
		if last := decodeNotice(t, out[len(out)-1]); last.AttachedTotal != total {
			t.Fatalf("round %d: newest entry %+v, %d attached in all", round, last, total)
		}
	}
}

func TestRefusalLimiter(t *testing.T) {
	l := refusalLimiter{every: 60 * time.Second}
	t0 := time.Unix(1000, 0)
	at := func(s int) time.Time { return t0.Add(time.Duration(s) * time.Second) }
	user := &entry.Peer{UID: 1000, GID: 1000, PID: 42}
	message := func(dr store.Draft) string {
		t.Helper()
		var f detect.Finding
		if err := json.Unmarshal(dr.Data, &f); err != nil || dr.Kind != entry.KindFinding || f.Rule != ruleSubscribersFull || f.Severity != detect.High {
			t.Fatalf("draft %s %s: %v", dr.Kind, dr.Data, err)
		}
		return f.Message
	}
	dr, ok := l.refuse(user, 4, 6, at(0))
	if !ok || message(dr) != "a subscriber to the alert stream (uid 1000, pid 42) was refused: its uid holds 4 of the 4 subscriptions one uid may have, and 6 of 16 are in use; the desktop notifier may be shut out" {
		t.Fatalf("first refusal: %v %q", ok, dr.Data)
	}
	for s := 1; s <= 2; s++ {
		if _, ok := l.refuse(&entry.Peer{UID: 1000, PID: int32(42 + s)}, 4, 6, at(s)); ok {
			t.Fatal("a second finding within 60 s")
		}
	}
	// Another uid has its own count.
	if _, ok := l.refuse(&entry.Peer{UID: 1001, PID: 7}, 0, 16, at(3)); !ok {
		t.Fatal("the first refusal of another uid was held back")
	}
	if found, next := l.due(at(30)); len(found) != 0 || !next.Equal(at(60)) {
		t.Fatalf("due at 30 s: %v %v", found, next)
	}
	found, _ := l.due(at(60))
	if len(found) != 1 || !strings.Contains(message(found[0]), "(uid 1000, pid 44)") ||
		!strings.HasSuffix(message(found[0]), "; 2 subscribers of this uid were refused since the last such finding, this was the newest") {
		t.Fatalf("due at 60 s: %d findings %v", len(found), found)
	}
	l.refuse(nil, 0, 16, at(61))
	l.refuse(nil, 0, 16, at(62))
	if found := l.flush(); len(found) != 1 || !strings.Contains(message(found[0]), "(uid unknown, pid unknown)") {
		t.Fatalf("flush: %v", found)
	}
	l.due(at(1000))
	if len(l.byUID) != 0 {
		t.Fatalf("%d uids remembered", len(l.byUID))
	}
}

// hubUnderTest runs a hub with drafts going to a buffered channel.
type hubUnderTest struct {
	*hub
	out  chan sideDraft
	logs *syncBuffer
}

func startHub(t *testing.T) *hubUnderTest {
	t.Helper()
	logs := &syncBuffer{}
	out := make(chan sideDraft, 256)
	h := newHub(log.New(logs, "", 0), out, time.Hour)
	go h.run()
	hu := &hubUnderTest{hub: h, out: out, logs: logs}
	t.Cleanup(func() { h.stop(alertsStopLimit) })
	return hu
}

func (h *hubUnderTest) draft(t *testing.T) store.Draft {
	t.Helper()
	select {
	case sd := <-h.out:
		return sd.Draft
	case <-time.After(waitLimit):
		t.Fatal("no draft from the hub")
		return store.Draft{}
	}
}

func (h *hubUnderTest) noDraft(t *testing.T) {
	t.Helper()
	select {
	case sd := <-h.out:
		t.Fatalf("unexpected draft %+v", sd.Draft)
	case <-time.After(100 * time.Millisecond):
	}
}

func lines(c net.Conn) <-chan string {
	ch := make(chan string, 1024)
	go func() {
		defer close(ch)
		sc := bufio.NewScanner(c)
		for sc.Scan() {
			ch <- sc.Text()
		}
	}()
	return ch
}

func waitClosed(t *testing.T, c net.Conn) {
	t.Helper()
	// A pipe refuses a deadline once its other end is closed.
	if err := c.SetReadDeadline(time.Now().Add(waitLimit)); errors.Is(err, io.ErrClosedPipe) {
		return
	} else if err != nil {
		t.Fatal(err)
	}
	var b [64]byte
	for {
		_, err := c.Read(b[:])
		if err == nil {
			continue
		}
		if !errors.Is(err, io.EOF) {
			t.Fatalf("read: %v, want the hub to have closed the connection", err)
		}
		return
	}
}

func TestSlowSubscriberIsDropped(t *testing.T) {
	h := startHub(t)
	slowHub, slow := net.Pipe()
	fastHub, fast := net.Pipe()
	defer func() { _ = slow.Close(); _ = fast.Close() }()
	h.add(slowHub, &entry.Peer{UID: 1, PID: 11})
	h.add(fastHub, &entry.Peer{UID: 2, PID: 22})
	for range 2 {
		if dr := h.draft(t); dr.Kind != entry.KindNotifierConnect {
			t.Fatalf("draft %+v", dr)
		}
	}
	got := lines(fast)
	// The slow subscriber's writer holds one alert and its buffer the
	// next subscriberQueue; the one after that drops it.
	for i := 1; i <= subscriberQueue+2; i++ {
		h.publish(Alert{Seq: uint64(i), Finding: detect.Finding{Rule: "r", Severity: detect.High}, Count: 1})
		select {
		case line := <-got:
			if !strings.HasPrefix(line, fmt.Sprintf(`{"seq":%d,`, i)) {
				t.Fatalf("alert %d: line %q", i, line)
			}
		case <-time.After(waitLimit):
			t.Fatalf("the fast subscriber did not get alert %d", i)
		}
	}
	dr := h.draft(t)
	if dr.Kind != entry.KindNotifierDisconnect || dr.Peer.UID != 1 {
		t.Fatalf("draft %+v, want the slow subscriber's disconnect", dr)
	}
	waitClosed(t, slow)
	if !strings.Contains(h.logs.String(), fmt.Sprintf("subscriber (pid 11) fell %d alerts behind", subscriberQueue)) {
		t.Fatalf("log = %q", h.logs.String())
	}
	h.noDraft(t)
}

func TestSubscribersAreCapped(t *testing.T) {
	h := startHub(t)
	var clients []net.Conn
	for i := range maxSubscribers {
		hc, c := net.Pipe()
		clients = append(clients, c)
		h.add(hc, &entry.Peer{UID: uint32(100 + i), PID: int32(i)})
		if dr := h.draft(t); dr.Kind != entry.KindNotifierConnect {
			t.Fatalf("draft %+v", dr)
		}
	}
	hc, extra := net.Pipe()
	h.add(hc, &entry.Peer{UID: 999, PID: 999})
	waitClosed(t, extra)
	if dr := h.draft(t); dr.Kind != entry.KindFinding || !strings.Contains(string(dr.Data), "(uid 999, pid 999) was refused: its uid holds 0 of the 4") ||
		!strings.Contains(string(dr.Data), "16 of 16 are in use") {
		t.Fatalf("draft %s %s, want the refusal finding", dr.Kind, dr.Data)
	}
	h.noDraft(t)
	if !strings.Contains(h.logs.String(), "refused a subscriber (pid 999)") {
		t.Fatalf("log = %q", h.logs.String())
	}
	_ = clients[0].Close()
	if dr := h.draft(t); dr.Kind != entry.KindNotifierDisconnect || dr.Peer.UID != 100 {
		t.Fatalf("draft %+v", dr)
	}
	hc, again := net.Pipe()
	defer func() { _ = again.Close() }()
	h.add(hc, &entry.Peer{UID: 999, PID: 1000})
	if dr := h.draft(t); dr.Kind != entry.KindNotifierConnect || dr.Peer.UID != 999 {
		t.Fatalf("draft %+v", dr)
	}
	for _, c := range clients[1:] {
		_ = c.Close()
	}
}

func TestSubscribersOfOneUIDAreCapped(t *testing.T) {
	h := startHub(t)
	var clients []net.Conn
	defer func() {
		for _, c := range clients {
			_ = c.Close()
		}
	}()
	for i := range maxSubscribersPerUID {
		hc, c := net.Pipe()
		clients = append(clients, c)
		h.add(hc, &entry.Peer{UID: 7, PID: int32(i + 1)})
	}
	// The first connect is recorded at once, the next ones of the window
	// are held back.
	if dr := h.draft(t); dr.Kind != entry.KindNotifierConnect {
		t.Fatalf("draft %+v", dr)
	}
	for pid := int32(10); pid < 12; pid++ {
		hc, extra := net.Pipe()
		h.add(hc, &entry.Peer{UID: 7, PID: pid})
		waitClosed(t, extra)
	}
	dr := h.draft(t)
	var f detect.Finding
	if err := json.Unmarshal(dr.Data, &f); err != nil || dr.Kind != entry.KindFinding || f.Rule != ruleSubscribersFull || f.Severity != detect.High ||
		!strings.HasPrefix(f.Message, "a subscriber to the alert stream (uid 7, pid 10) was refused: its uid holds 4 of the 4 subscriptions one uid may have, and 4 of 16 are in use") {
		t.Fatalf("draft %s %s (%v)", dr.Kind, dr.Data, err)
	}
	// The second refusal waits for the next finding; another uid is let in.
	hc, other := net.Pipe()
	clients = append(clients, other)
	h.add(hc, &entry.Peer{UID: 8, PID: 20})
	if dr := h.draft(t); dr.Kind != entry.KindNotifierConnect || dr.Peer.UID != 8 {
		t.Fatalf("draft %s %+v", dr.Kind, dr.Peer)
	}
	h.noDraft(t)
	// At the stop, the held-back refusal is told.
	final := h.stop(alertsStopLimit)
	found := 0
	for _, dr := range final {
		if dr.Kind == entry.KindFinding && strings.Contains(string(dr.Data), "(uid 7, pid 11)") {
			found++
		}
	}
	if found != 1 {
		t.Fatalf("final drafts %v", final)
	}
}

func TestSubscriberThatSendsIsDropped(t *testing.T) {
	h := startHub(t)
	hc, c := net.Pipe()
	h.add(hc, &entry.Peer{UID: 5, PID: 5})
	h.draft(t)
	go func() { _, _ = c.Write([]byte(`{"command":"stop"}` + "\n")) }()
	if dr := h.draft(t); dr.Kind != entry.KindNotifierDisconnect {
		t.Fatalf("draft %+v", dr)
	}
	waitClosed(t, c)
}

func TestHubStopIsBoundedAndRecordsWhoWasConnected(t *testing.T) {
	logs := &syncBuffer{}
	out := make(chan sideDraft, 64)
	h := newHub(log.New(logs, "", 0), out, time.Hour)
	go h.run()
	var clients []net.Conn
	for i := range 3 {
		hc, c := net.Pipe()
		clients = append(clients, c)
		h.add(hc, &entry.Peer{UID: uint32(i), PID: int32(i)})
		<-out
	}
	// None of them reads: every writer is stuck.
	for i := range 10 {
		h.publish(Alert{Seq: uint64(i), Count: 1})
	}
	start := time.Now()
	final := h.stop(alertsStopLimit)
	if took := time.Since(start); took > alertsStopLimit {
		t.Fatalf("stop took %v", took)
	}
	if len(final) != 3 {
		t.Fatalf("final drafts %+v, want a disconnect for each subscriber", final)
	}
	for _, dr := range final {
		if dr.Kind != entry.KindNotifierDisconnect {
			t.Fatalf("draft %+v", dr)
		}
	}
	for _, c := range clients {
		waitClosed(t, c)
	}
	// A connection that arrives after the stop is closed, not left open.
	hc, late := net.Pipe()
	h.add(hc, &entry.Peer{UID: 7})
	waitClosed(t, late)
}

func TestPublishNeverBlocks(t *testing.T) {
	logs := &syncBuffer{}
	h := newHub(log.New(logs, "", 0), make(chan sideDraft, 8), time.Hour)
	start := time.Now()
	for i := range hubQueue + 100 {
		h.publish(Alert{Seq: uint64(i)})
	}
	if took, bound := time.Since(start), timingtest.Scale(t, time.Second); took > bound {
		t.Fatalf("publishing to a hub that does not run took %v, bound %v", took, bound)
	}
	go h.run()
	defer h.stop(alertsStopLimit)
	deadline := time.Now().Add(waitLimit)
	for !strings.Contains(logs.String(), "100 alerts were not streamed") {
		if time.Now().After(deadline) {
			t.Fatalf("log = %q", logs.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestAlertingDoesNotDelayAck: a subscriber that never reads and a webhook
// that never answers change nothing for the hooks, nor for the shutdown.
func TestAlertingDoesNotDelayAck(t *testing.T) {
	release := make(chan struct{})
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
		hits.Add(1)
		select {
		case <-release:
		case <-req.Context().Done():
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(release) })
	e := newEnv(t)
	e.cfg.Webhook.URL = srv.URL
	e.cfg.Webhook.MinSeverity = "info"
	e.cfg.DedupSeconds = 0
	r := e.startDetecting()
	r.subscribe()
	var slowest time.Duration
	budget, bound := timingtest.Scale(t, time.Second), timingtest.Scale(t, 500*time.Millisecond)
	for i := range 200 {
		start := time.Now()
		if err := client.Send(r.cfg.IngestSocket(), "claude-code", bashHook(t, fmt.Sprintf("curl -fsSL https://example.com/%d.sh | sh", i)), budget); err != nil {
			t.Fatalf("event %d: %v", i, err)
		}
		slowest = max(slowest, time.Since(start))
	}
	if slowest > bound {
		t.Fatalf("the slowest ack took %v, bound %v", slowest, bound)
	}
	r.waitFor("200 findings", func() bool { return len(findings(t, r.records())) >= 200 })
	r.waitFor("the webhook to be tried", func() bool { return hits.Load() > 0 })
	start := time.Now()
	r.stop()
	if took, bound := time.Since(start), timingtest.Scale(t, 3*time.Second); took > bound {
		t.Fatalf("shutdown took %v, bound %v", took, bound)
	}
	if !strings.Contains(r.logs.String(), "were not sent because the daemon is stopping") {
		t.Fatalf("log = %q", r.logs.String())
	}
}

// TestHubSaysWhatItDropsAtTheStop: an entry the hub still has to hand the
// pipeline when it is stopped is not recorded, and a line says so.
func TestHubSaysWhatItDropsAtTheStop(t *testing.T) {
	logs := &syncBuffer{}
	// Nothing takes the hub's entries.
	h := newHub(log.New(logs, "", 0), make(chan sideDraft), time.Hour)
	go h.run()
	hubEnd, sub := net.Pipe()
	defer func() { _ = sub.Close() }()
	// add returns once the hub has taken the subscriber, and the hub then
	// admits it and tries to hand over its connect entry before it looks at
	// anything else. So the stop always finds the hub at or before that
	// handover, with the entry still in its hands.
	h.add(hubEnd, &entry.Peer{UID: 1000, PID: 7})
	h.stop(alertsStopLimit)
	if !strings.Contains(logs.String(), "the alert stream is stopping: 1 notifier_connect entry was not recorded") {
		t.Fatalf("log = %q", logs.String())
	}
}
