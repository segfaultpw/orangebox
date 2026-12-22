package cli

import (
	"bufio"
	"cmp"
	"fmt"
	"io"
	"maps"
	"slices"
	"time"

	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/event"
)

const (
	// reportSince is the period of a report without --since.
	reportSince = "24h"
	// reportTop is how many lines a list of a report has at most.
	reportTop = 10
)

// report is what orangebox report counts over the rows it is given.
type report struct {
	sessions     map[string]bool
	calls, fails int
	starts       int
	projects     map[string]*reportProject
	tools, files map[string]int
	rules        map[string]*reportRule
	severities   map[detect.Severity]int
	worst        []reportFinding
}

type reportProject struct {
	sessions map[string]bool
	calls    int
	alerts   int
}

type reportRule struct {
	worst detect.Severity
	count int
}

type reportFinding struct {
	seq uint64
	ts  string
	fd  detect.Finding
}

func newReport() *report {
	return &report{
		sessions: map[string]bool{}, projects: map[string]*reportProject{}, tools: map[string]int{}, files: map[string]int{},
		rules: map[string]*reportRule{}, severities: map[detect.Severity]int{},
	}
}

func (r *report) add(row Row) {
	b := row.Event.Body
	if b.Kind == entry.KindDaemonStart {
		r.starts++
	}
	ev, ok := normOf(b)
	if ok {
		p := r.projects[ev.CWD]
		if p == nil {
			p = &reportProject{sessions: map[string]bool{}}
			r.projects[ev.CWD] = p
		}
		if ev.SessionID != "" {
			r.sessions[ev.SessionID], p.sessions[ev.SessionID] = true, true
		}
		p.alerts += len(row.Findings)
		switch ev.Event {
		case event.ToolPre:
			r.calls++
			p.calls++
			r.tools[ev.ToolName]++
			if ev.ToolKind == event.KindFileWrite || ev.ToolKind == event.KindFileEdit {
				for _, f := range ev.Paths {
					r.files[f]++
				}
			}
		case event.ToolError:
			r.fails++
		}
	}
	for _, fd := range row.Findings {
		r.severities[fd.Severity]++
		rule := r.rules[fd.Rule]
		if rule == nil {
			rule = &reportRule{worst: fd.Severity}
			r.rules[fd.Rule] = rule
		}
		rule.count++
		rule.worst = max(rule.worst, fd.Severity)
		if fd.Severity >= detect.High {
			r.worst = append(r.worst, reportFinding{b.Seq, b.TS, fd})
		}
	}
	if len(r.worst) > 2*reportTop {
		r.sortWorst()
	}
}

// sortWorst keeps the most severe findings, and among equals the newest.
func (r *report) sortWorst() {
	slices.SortStableFunc(r.worst, func(a, b reportFinding) int {
		return cmp.Or(cmp.Compare(b.fd.Severity, a.fd.Severity), cmp.Compare(b.seq, a.seq))
	})
	r.worst = r.worst[:min(len(r.worst), reportTop)]
}

func runReport(args []string, stdout, stderr io.Writer) int {
	fs := newFlagSet("report", stderr)
	c := addCommon(fs)
	ff := addFilters(fs, false, "")
	pos, err := parseArgs(fs, args)
	if err != nil {
		return usageStatus(err, 2)
	}
	if len(pos) > 0 {
		_, _ = fmt.Fprintf(stderr, "orangebox report: unexpected argument %q\n", pos[0])
		return 2
	}
	if ff.since == "" {
		ff.since = reportSince
	}
	now := time.Now()
	f, err := ff.filter(now)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "orangebox report: %v\n", err)
		return 2
	}
	_, dir, err := c.load()
	if err != nil {
		return fail(stderr, "%v", err)
	}
	r := newReport()
	for row, err := range Query(dir, f) {
		if err != nil {
			if recoverable(err) {
				warnEntry(stderr, err)
				continue
			}
			return failRead(stderr, dir, err)
		}
		r.add(row)
	}
	until := f.Until
	if until.IsZero() {
		until = now
	}
	out := bufio.NewWriter(stdout)
	r.write(out, newFormatter(out, stdout), f.Since, until)
	if err := out.Flush(); err != nil {
		return fail(stderr, "write output: %s", rootCause(err))
	}
	return 0
}

// write prints the report. Errors surface at the caller's Flush.
func (r *report) write(w io.Writer, fm *formatter, since, until time.Time) {
	line := func(format string, args ...any) {
		_, _ = io.WriteString(w, cut(fmt.Sprintf(format, args...), fm.width)+"\n")
	}
	const layout = "2006-01-02 15:04"
	line("%s to %s", since.In(fm.loc).Format(layout), until.In(fm.loc).Format(layout))
	line("%s, %s (%d failed), %s written",
		plural(len(r.sessions), "session"), plural(r.calls, "tool call"), r.fails, plural(len(r.files), "file"))
	if r.starts > 0 {
		line("the recorder started %s", plural(r.starts, "time"))
	}
	maps.DeleteFunc(r.projects, func(_ string, p *reportProject) bool { return p.calls == 0 && p.alerts == 0 })
	if len(r.projects) > 0 {
		line("\nWhere")
		for _, k := range topKeys(r.projects, func(p *reportProject) int { return p.calls }) {
			p := r.projects[k]
			name := clean(fm.tilde(k))
			if name == "" {
				name = "-"
			}
			line("  %6d  %s (%s, %s)", p.calls, name, plural(len(p.sessions), "session"), plural(p.alerts, "alert"))
		}
	}
	count := func(title string, m map[string]int, show func(string) string) {
		if len(m) == 0 {
			return
		}
		line("\n%s", title)
		for _, k := range topKeys(m, func(n int) int { return n }) {
			line("  %6d  %s", m[k], clean(show(k)))
		}
		if more := len(m) - reportTop; more > 0 {
			line("          and %d more", more)
		}
	}
	count("Tools", r.tools, func(s string) string { return s })
	count("Files written", r.files, fm.tilde)
	if len(r.rules) == 0 {
		line("\nNo alerts")
		return
	}
	line("\nAlerts")
	for sev := detect.Critical; sev >= detect.Info; sev-- {
		if n := r.severities[sev]; n > 0 {
			line("  %6d  %s", n, sev)
		}
	}
	line("\nRules")
	for _, k := range topKeys(r.rules, func(x *reportRule) int { return int(x.worst)<<40 + x.count }) {
		line("  %6d  %s (%s)", r.rules[k].count, clean(k), r.rules[k].worst)
	}
	if r.sortWorst(); len(r.worst) > 0 {
		line("\nWorst alerts (orangebox show <number> prints one in full)")
		for _, f := range r.worst {
			at := f.ts
			if ts, err := time.Parse(time.RFC3339Nano, f.ts); err == nil {
				at = ts.In(fm.loc).Format(layout)
			}
			line("  %6d  %s  %s %s: %s", f.seq, clean(at), f.fd.Severity, clean(f.fd.Rule), clean(f.fd.Message))
		}
	}
}

// topKeys is the reportTop keys of m with the highest rank, then by name.
func topKeys[V any](m map[string]V, rank func(V) int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int { return cmp.Or(cmp.Compare(rank(m[b]), rank(m[a])), cmp.Compare(a, b)) })
	return keys[:min(len(keys), reportTop)]
}

// plural is n and the noun, which takes an s for any number but one.
func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
