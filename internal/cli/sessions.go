package cli

import (
	"bufio"
	"fmt"
	"io"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/event"
)

const sessionIDWidth = 8

// sessionSummary is one line of orangebox sessions.
type sessionSummary struct {
	id       string
	start    time.Time
	cwd      string
	events   int
	tools    int
	findings int
	worst    detect.Severity
}

func runSessions(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("sessions", stderr)
	c := addCommon(fs)
	ff := addFilters(fs, false, "")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return usageStatus(err, 2)
	}
	if len(pos) > 0 {
		_, _ = fmt.Fprintf(stderr, "orangebox sessions: unexpected argument %q\n", pos[0])
		return 2
	}
	f, err := ff.filter(time.Now())
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "orangebox sessions: %v\n", err)
		return 2
	}
	_, dir, err := c.load()
	if err != nil {
		return fail(stderr, "%v", err)
	}
	var list []*sessionSummary
	byID := map[string]*sessionSummary{}
	for row, err := range Query(dir, f) {
		if err != nil {
			if recoverable(err) {
				warnEntry(stderr, err)
				continue
			}
			return failRead(stderr, dir, err)
		}
		ev, ok := normOf(row.Event.Body)
		if !ok || ev.SessionID == "" {
			continue
		}
		s := byID[ev.SessionID]
		if s == nil {
			s = &sessionSummary{id: ev.SessionID}
			if ts, err := time.Parse(time.RFC3339Nano, row.Event.Body.TS); err == nil {
				s.start = ts
			}
			byID[ev.SessionID] = s
			list = append(list, s)
		}
		if s.cwd == "" {
			s.cwd = ev.CWD
		}
		s.events++
		if ev.Event == event.ToolPre {
			s.tools++
		}
		for _, fd := range row.Findings {
			if s.findings == 0 || fd.Severity > s.worst {
				s.worst = fd.Severity
			}
			s.findings++
		}
	}
	out := bufio.NewWriter(stdout)
	writeSessions(out, newFormatter(out, stdout), list)
	if err := out.Flush(); err != nil {
		return fail(stderr, "write output: %s", rootCause(err))
	}
	return 0
}

// writeSessions prints the summaries in a table, oldest session first.
// Errors surface at the caller's Flush.
func writeSessions(w io.Writer, fm *formatter, list []*sessionSummary) {
	if len(list) == 0 {
		_, _ = io.WriteString(w, "no sessions\n")
		return
	}
	cwds := make([]string, len(list))
	cwdCol := len("CWD")
	for i, s := range list {
		cwds[i] = clean(fm.tilde(s.cwd))
		if cwds[i] == "" {
			cwds[i] = "-"
		}
		cwdCol = max(cwdCol, utf8.RuneCountInString(cwds[i]))
	}
	_, _ = fmt.Fprintf(w, "%-19s  %-8s  %s  %6s  %5s  %8s  %s\n", "START", "SESSION", pad("CWD", cwdCol), "EVENTS", "TOOLS", "FINDINGS", "WORST")
	for i, s := range list {
		start := "-"
		if !s.start.IsZero() {
			start = s.start.In(fm.loc).Format("2006-01-02 15:04:05")
		}
		worst := "-"
		if s.findings > 0 {
			worst = s.worst.String()
		}
		_, _ = fmt.Fprintf(w, "%-19s  %s  %s  %6s  %5s  %8s  %s\n", start, pad(clean(firstRunes(s.id, sessionIDWidth)), sessionIDWidth),
			pad(cwds[i], cwdCol), strconv.Itoa(s.events), strconv.Itoa(s.tools), strconv.Itoa(s.findings), worst)
	}
}
