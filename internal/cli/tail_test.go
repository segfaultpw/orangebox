package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/event"
	"github.com/segfaultpw/orangebox/internal/store"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// runTailer runs tailLog until the test ends or stop is called, and
// returns its output and exit status.
type runTailer struct {
	out, errs lockedBuffer
	cancel    context.CancelFunc
	done      chan int
}

func startTail(t *testing.T, dir string, f Filter, n int) *runTailer {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	r := &runTailer{cancel: cancel, done: make(chan int, 1)}
	go func() { r.done <- tailLog(ctx, dir, f, n, 5*time.Millisecond, &r.out, &r.errs) }()
	t.Cleanup(func() { r.stop(t) })
	return r
}

func (r *runTailer) await(t *testing.T, text string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(r.out.String(), text) {
		if time.Now().After(deadline) {
			t.Fatalf("tail did not print %q; output:\n%s\nstderr: %q", text, r.out.String(), r.errs.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func (r *runTailer) stop(t *testing.T) int {
	t.Helper()
	r.cancel()
	select {
	case code := <-r.done:
		r.done <- code
		return code
	case <-time.After(5 * time.Second):
		t.Fatal("tail did not stop")
	}
	return -1
}

func bash(cmd, session string) event.Event {
	return event.Event{SessionID: session, Event: event.ToolPre, ToolName: "Bash", Command: cmd, CWD: "/w"}
}

func TestTailBacklogFollowAndLateFindings(t *testing.T) {
	l := newTestLogSized(t, 2048)
	first := l.event(bash("cmd-one", "s1"), "")
	l.event(bash("cmd-two", "s1"), "")
	third := l.event(bash("cmd-three", "s1"), "")
	l.finding(detect.Finding{Rule: "in-backlog", Severity: detect.High, Ref: third})
	l.finding(detect.Finding{Rule: "old-ref", Severity: detect.Low, Ref: first})

	r := startTail(t, l.dir, Filter{}, 2)
	r.await(t, "cmd-three\n          └─ HIGH     in-backlog\n          └─ LOW      old-ref [for seq "+strconv.FormatUint(first, 10)+"]\n")
	if out := r.out.String(); strings.Contains(out, "cmd-one") || strings.Contains(out, "cmd-two") {
		t.Fatalf("a backlog of 2 items must hold cmd-three and the finding about an older entry only:\n%s", out)
	}

	before, err := store.ListSegments(l.dir)
	if err != nil {
		t.Fatal(err)
	}
	var last uint64
	for k := range 40 {
		last = l.event(bash("follow-"+strconv.Itoa(k)+"-"+strings.Repeat("x", 100), "s1"), "")
	}
	after, err := store.ListSegments(l.dir)
	if err != nil || len(after) <= len(before) {
		t.Fatalf("segments %d then %d: %v; the test needs rotation", len(before), len(after), err)
	}
	r.await(t, "follow-39-")
	l.finding(detect.Finding{Rule: "late", Severity: detect.Critical, Message: "arrived later", Layer: 2, Ref: last})
	l.finding(detect.Finding{Rule: "intake-flood", Severity: detect.Critical, Message: "too fast"})
	r.await(t, "          └─ CRITICAL late: arrived later (layer 2) [for seq "+strconv.FormatUint(last, 10)+"]\n")
	r.await(t, "  -     finding\n          └─ CRITICAL intake-flood: too fast\n")
	out := r.out.String()
	for k := range 40 {
		if strings.Count(out, "follow-"+strconv.Itoa(k)+"-") != 1 {
			t.Fatalf("follow-%d printed %d times:\n%s", k, strings.Count(out, "follow-"+strconv.Itoa(k)+"-"), out)
		}
	}
	if code := r.stop(t); code != 0 || r.errs.String() != "" {
		t.Fatalf("tail exit %d, stderr %q", code, r.errs.String())
	}
}

func TestTailFilterAppliesToLateFindings(t *testing.T) {
	l := newTestLog(t)
	mine := l.event(bash("mine", "aaaa"), "")
	theirs := l.event(bash("theirs", "bbbb"), "")
	r := startTail(t, l.dir, Filter{Session: "aaaa"}, 10)
	r.await(t, "mine\n")
	l.finding(detect.Finding{Rule: "about-theirs", Severity: detect.High, Ref: theirs})
	l.finding(detect.Finding{Rule: "about-mine", Severity: detect.High, Ref: mine})
	r.await(t, "about-mine")
	l.event(bash("theirs-again", "bbbb"), "")
	l.event(bash("mine-again", "aaaa"), "")
	r.await(t, "mine-again")
	if out := r.out.String(); strings.Contains(out, "theirs") || strings.Contains(out, "about-theirs") {
		t.Fatalf("other session shown:\n%s", out)
	}
}

func TestTailWaitsForTheFirstSegment(t *testing.T) {
	dir := t.TempDir()
	r := startTail(t, dir, Filter{}, 10)
	time.Sleep(20 * time.Millisecond)
	l := &testLog{t: t, dir: dir, now: logStart}
	l.root = seedKey(t, dir)
	l.open()
	t.Cleanup(l.close)
	l.event(bash("first-ever", "s"), "")
	r.await(t, "first-ever")
}

func TestTailReportsUnterminatedOldSegment(t *testing.T) {
	l := newTestLogSized(t, 1024)
	for k := range 20 {
		l.event(bash("c"+strconv.Itoa(k)+strings.Repeat("y", 64), "s"), "")
	}
	l.close()
	segs, err := store.ListSegments(l.dir)
	if err != nil || len(segs) < 2 {
		t.Fatalf("segments %v %v", segs, err)
	}
	f, err := os.OpenFile(filepath.Join(l.dir, segs[0].Name), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"hash":"torn`); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	r := startTail(t, l.dir, Filter{}, 1000)
	r.await(t, "c19")
	if !strings.Contains(r.errs.String(), "orangebox: warning: "+segs[0].Name+" line ") {
		t.Fatalf("stderr %q, want a warning about the torn line", r.errs.String())
	}
}

func TestTailMissingDir(t *testing.T) {
	var out, errs bytes.Buffer
	code := tailLog(context.Background(), filepath.Join(t.TempDir(), "absent"), Filter{}, 10, time.Millisecond, &out, &errs)
	if code != 1 || errs.String() != notInitialized+"\n" {
		t.Fatalf("%d %q", code, errs.String())
	}
}

func TestHeadReadsNewestSegment(t *testing.T) {
	l := newTestLogSized(t, 1024)
	for k := range 20 {
		l.event(bash("c"+strconv.Itoa(k)+strings.Repeat("y", 64), "s"), "")
	}
	l.close()
	var want store.Record
	for rec, err := range store.Read(l.dir) {
		if err != nil {
			t.Fatal(err)
		}
		want = rec
	}
	segs, err := store.ListSegments(l.dir)
	if err != nil || len(segs) < 2 {
		t.Fatalf("segments %v %v", segs, err)
	}
	f, err := os.OpenFile(filepath.Join(l.dir, segs[len(segs)-1].Name), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"hash":"being written`); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runMain([]string{"head", "--dir", l.dir}, nil)
	if code != 0 || errs != "" || out != "seq="+strconv.FormatUint(want.Body.Seq, 10)+" ts="+want.Body.TS+" hash="+want.Line.Hash+"\n" {
		t.Fatalf("head: %d %q %q", code, out, errs)
	}
	if code, _, errs := runMain([]string{"head", "--dir", t.TempDir()}, nil); code != 1 || !strings.Contains(errs, "has no entries") {
		t.Fatalf("empty log: %d %q", code, errs)
	}
}
