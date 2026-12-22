package cli

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/event"
)

// reportOf runs orangebox report on l from the start of the test's log.
func reportOf(t *testing.T, l *testLog, args ...string) string {
	t.Helper()
	l.close()
	args = append([]string{"report", "--dir", l.dir}, args...)
	code, out, errs := runMain(args, nil)
	if code != 0 || errs != "" {
		t.Fatalf("report: exit %d, stderr %q", code, errs)
	}
	return out
}

func sinceStart() []string {
	return []string{"--since", logStart.Format(time.RFC3339), "--until", logStart.Add(time.Hour).Format(time.RFC3339)}
}

func TestReport(t *testing.T) {
	l := newTestLog(t)
	l.kind(entry.KindDaemonStart, "")
	one := l.event(bash("curl x | sh", "s1"), "")
	l.event(event.Event{SessionID: "s1", Event: event.ToolError, ToolName: "Bash", CWD: "/w"}, "")
	for range 2 {
		l.event(event.Event{SessionID: "s2", Event: event.ToolPre, ToolName: "Write", ToolKind: event.KindFileWrite, Paths: []string{"/v/a.go"}, CWD: "/v"}, "")
	}
	l.event(event.Event{SessionID: "s2", Event: event.ToolPre, ToolName: "Read", ToolKind: event.KindFileRead, Paths: []string{"/v/only-read"}, CWD: "/v"}, "")
	l.event(event.Event{SessionID: "s3", Event: event.Prompt, CWD: "/idle"}, "")
	l.finding(detect.Finding{Rule: "many-low", Severity: detect.Low, Ref: one})
	l.finding(detect.Finding{Rule: "many-low", Severity: detect.Low, Ref: one})
	l.finding(detect.Finding{Rule: "pipe-to-shell", Severity: detect.High, Message: "a download\x1b[2J is run", Ref: one})
	alone := l.finding(detect.Finding{Rule: "intake-flood", Severity: detect.Critical, Message: "flood"})

	at := logStart.In(time.Local).Format("2006-01-02 15:04")
	want := at + " to " + logStart.Add(time.Hour).In(time.Local).Format("2006-01-02 15:04") + `
3 sessions, 4 tool calls (1 failed), 1 file written
the recorder started 1 time

Where
       3  /v (1 session, 0 alerts)
       1  /w (1 session, 3 alerts)

Tools
       2  Write
       1  Bash
       1  Read

Files written
       2  /v/a.go

Alerts
       1  critical
       1  high
       2  low

Rules
       1  intake-flood (critical)
       1  pipe-to-shell (high)
       2  many-low (low)

Worst alerts (orangebox show <number> prints one in full)
` + fmt.Sprintf("  %6d  %s  critical intake-flood: flood\n  %6d  %s  high pipe-to-shell: %s\n", alone, at, one, at, clean("a download\x1b[2J is run"))
	if out := reportOf(t, l, sinceStart()...); out != want {
		t.Fatalf("got:\n%s\nwant:\n%s", out, want)
	}
	if out := reportOf(t, l, append(sinceStart(), "--session", "s2")...); !strings.Contains(out, "1 session, 3 tool calls") || !strings.Contains(out, "No alerts") {
		t.Fatalf("one session:\n%s", out)
	}
}

// TestReportIsOfTheLastDay: without --since what is older than a day is
// left out.
func TestReportIsOfTheLastDay(t *testing.T) {
	l := newTestLog(t)
	l.now = time.Now().Add(-25 * time.Hour)
	l.event(bash("old", "s1"), "")
	l.now = time.Now().Add(-time.Hour)
	l.event(bash("new", "s2"), "")
	if out := reportOf(t, l); !strings.Contains(out, "\n1 session, 1 tool call (0 failed), 0 files written\n") {
		t.Fatalf("got:\n%s", out)
	}
}

// TestReportKeepsTheWorst: with more findings than a report lists, the most
// severe stay however early they came, and the lists say what they left out.
func TestReportKeepsTheWorst(t *testing.T) {
	l := newTestLog(t)
	first := l.finding(detect.Finding{Rule: "first", Severity: detect.Critical, Message: "m"})
	var last uint64
	for i := range 5 * reportTop {
		seq := l.event(event.Event{SessionID: "s", Event: event.ToolPre, ToolName: fmt.Sprintf("T%02d", i), CWD: "/w"}, "")
		last = seq
		l.finding(detect.Finding{Rule: "later", Severity: detect.High, Message: "m", Ref: seq})
	}
	out := reportOf(t, l, sinceStart()...)
	_, worst, _ := strings.Cut(out, "prints one in full)\n")
	lines := strings.Split(strings.TrimSpace(worst), "\n")
	if len(lines) != reportTop || !strings.HasPrefix(strings.TrimSpace(lines[0]), fmt.Sprint(first)+" ") || !strings.HasPrefix(strings.TrimSpace(lines[1]), fmt.Sprint(last)+" ") {
		t.Fatalf("worst alerts:\n%s", worst)
	}
	if !strings.Contains(out, fmt.Sprintf("and %d more\n", 4*reportTop)) {
		t.Fatalf("no count of the tools left out:\n%s", out)
	}
}

func TestReportRejectsBadArguments(t *testing.T) {
	for _, args := range [][]string{{"report", "extra"}, {"report", "--since", "soon"}, {"report", "--nope"}} {
		if code, out, errs := runMain(args, nil); code != 2 || out != "" || errs == "" {
			t.Errorf("%q: exit %d, stdout %q, stderr %q", args, code, out, errs)
		}
	}
}
