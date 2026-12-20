package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/event"
	"github.com/segfaultpw/orangebox/internal/store"
)

// Filter selects the rows Query yields. A zero field matches everything.
type Filter struct {
	// Session matches session ids that start with it.
	Session      string
	Since, Until time.Time
	// CWD matches a working directory equal to it or below it.
	CWD string
	// Tool matches the tool name, ignoring case.
	Tool string
	// Grep is a regular expression matched against the strings of the
	// entry and of its findings.
	Grep string
	// MinSeverity applies when HasSeverity is set: a row is kept when one of
	// its findings is at least this severe.
	MinSeverity detect.Severity
	HasSeverity bool
}

// Row is one entry with the findings that refer to it. A finding whose
// entry is not in the log, or comes after it, is a row of its own, with
// itself as its only finding.
type Row struct {
	Event    store.Record
	Findings []detect.Finding
}

// EntryError reports an entry that was read but whose content cannot be
// used. Query goes on after it, as after a *store.LineError.
type EntryError struct {
	Seq     uint64
	Segment string
	Err     error
}

func (e *EntryError) Error() string {
	return fmt.Sprintf("entry %d in %s: %v", e.Seq, e.Segment, e.Err)
}

func (e *EntryError) Unwrap() error { return e.Err }

// recoverable reports whether a reader of Query or of the log can go on
// after err.
func recoverable(err error) bool {
	var le *store.LineError
	var ee *EntryError
	return errors.As(err, &le) || errors.As(err, &ee)
}

// Query yields the rows of the log in dir that match f, oldest first.
//
// Detection runs after an event is stored, so a finding is written some
// entries after the event it refers to. Query reads the log twice: once to
// gather the findings, which are small, by the seq they refer to, and once
// to yield each row with its findings. The second pass stops at the entries
// the first one saw, so both describe the same log while it grows.
//
// Errors that leave the rest readable (a *store.LineError or an
// *EntryError) are yielded and reading goes on; any other error ends the
// sequence.
func Query(dir string, f Filter) iter.Seq2[Row, error] {
	return func(yield func(Row, error) bool) {
		m, err := newMatcher(f)
		if err != nil {
			yield(Row{}, err)
			return
		}
		pending := map[uint64][]detect.Finding{}
		var seen int
		for rec, err := range store.Read(dir) {
			seen++
			if err != nil {
				if recoverable(err) {
					continue
				}
				yield(Row{}, err)
				return
			}
			if rec.Body.Kind != entry.KindFinding {
				continue
			}
			if fd, err := decodeFinding(rec.Body); err == nil && fd.Ref != 0 && fd.Ref < rec.Body.Seq {
				pending[fd.Ref] = append(pending[fd.Ref], fd)
			}
		}
		attached := map[uint64]int{}
		n := 0
		for rec, err := range store.Read(dir) {
			if n++; n > seen {
				return
			}
			if err != nil {
				if !yield(Row{}, err) || !recoverable(err) {
					return
				}
				continue
			}
			row, ok, err := rowOf(rec, pending, attached)
			if err != nil {
				if !yield(Row{}, &EntryError{Seq: rec.Body.Seq, Segment: rec.Segment, Err: err}) {
					return
				}
				continue
			}
			if ok && m.match(row) && !yield(row, nil) {
				return
			}
		}
	}
}

// rowOf turns rec into a row. An event takes the findings pending for its
// seq; a finding is a row only when no earlier entry took it. attached
// counts, per referenced seq, the findings already handed to a row.
func rowOf(rec store.Record, pending map[uint64][]detect.Finding, attached map[uint64]int) (Row, bool, error) {
	b := rec.Body
	switch b.Kind {
	case entry.KindHeartbeat, entry.KindSegmentHeader:
		return Row{}, false, nil
	case entry.KindFinding:
		fd, err := decodeFinding(b)
		if err != nil {
			return Row{}, false, err
		}
		if fd.Ref != 0 && fd.Ref < b.Seq && attached[fd.Ref] > 0 {
			attached[fd.Ref]--
			return Row{}, false, nil
		}
		return Row{Event: rec, Findings: []detect.Finding{fd}}, true, nil
	}
	fds := pending[b.Seq]
	if len(fds) > 0 {
		delete(pending, b.Seq)
		attached[b.Seq] += len(fds)
	}
	return Row{Event: rec, Findings: fds}, true, nil
}

// decodeFinding reads a finding entry's data. The keys are those of
// detect.Finding.
func decodeFinding(b entry.Body) (detect.Finding, error) {
	var fd detect.Finding
	if len(b.Data) == 0 {
		return fd, errors.New("finding has no data")
	}
	if err := json.Unmarshal(b.Data, &fd); err != nil {
		return fd, errors.New("finding data cannot be decoded")
	}
	return fd, nil
}

type matcher struct {
	f    Filter
	grep *regexp.Regexp
	cwd  string
}

func newMatcher(f Filter) (*matcher, error) {
	m := &matcher{f: f}
	if f.Grep != "" {
		re, err := regexp.Compile(f.Grep)
		if err != nil {
			return nil, fmt.Errorf("invalid --grep pattern %q", f.Grep)
		}
		m.grep = re
	}
	if f.CWD != "" {
		m.cwd = strings.TrimRight(f.CWD, "/")
	}
	return m, nil
}

func (m *matcher) match(r Row) bool {
	f := m.f
	if !f.Since.IsZero() || !f.Until.IsZero() {
		ts, err := time.Parse(time.RFC3339Nano, r.Event.Body.TS)
		if err != nil || (!f.Since.IsZero() && ts.Before(f.Since)) || (!f.Until.IsZero() && ts.After(f.Until)) {
			return false
		}
	}
	if f.HasSeverity && !hasSeverity(r.Findings, f.MinSeverity) {
		return false
	}
	if f.Session != "" || f.CWD != "" || f.Tool != "" {
		ev, ok := normOf(r.Event.Body)
		if !ok {
			return false
		}
		if f.Session != "" && !strings.HasPrefix(ev.SessionID, f.Session) {
			return false
		}
		if f.CWD != "" && !under(ev.CWD, m.cwd) {
			return false
		}
		if f.Tool != "" && !strings.EqualFold(ev.ToolName, f.Tool) {
			return false
		}
	}
	return m.grep == nil || m.grepMatch(r)
}

func hasSeverity(fds []detect.Finding, min detect.Severity) bool {
	for _, fd := range fds {
		if fd.Severity >= min {
			return true
		}
	}
	return false
}

// under reports whether path is dir or inside it; dir has no trailing slash,
// and is empty for the root directory.
func under(path, dir string) bool {
	if path == "" {
		return false
	}
	return path == dir || strings.HasPrefix(path, dir+"/")
}

func (m *matcher) grepMatch(r Row) bool {
	b := r.Event.Body
	texts := []string{string(b.Kind)}
	if ev, ok := normOf(b); ok {
		texts = append(texts, ev.ToolName, ev.Command, ev.Event)
		texts = append(texts, ev.Paths...)
		texts = append(texts, ev.URLs...)
	}
	for _, raw := range []json.RawMessage{b.Raw, b.Data} {
		if len(raw) > 0 {
			leaves, _ := event.StringLeaves(raw)
			texts = append(texts, leaves...)
		}
	}
	for _, fd := range r.Findings {
		texts = append(texts, fd.Rule, fd.Message, fd.Evidence)
	}
	for _, s := range texts {
		if s != "" && m.grep.MatchString(s) {
			return true
		}
	}
	return false
}

// normOf decodes an event entry's normalized event.
func normOf(b entry.Body) (event.Event, bool) {
	var ev event.Event
	if b.Kind != entry.KindEvent || len(b.Norm) == 0 || json.Unmarshal(b.Norm, &ev) != nil {
		return event.Event{}, false
	}
	return ev, true
}

// parseTime reads a --since or --until value: an RFC 3339 time, or a
// duration before now such as 90m, 2d or 1w2d12h.
func parseTime(s string, now time.Time) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		return t, nil
	}
	d, err := parseAgo(s)
	if err != nil {
		return time.Time{}, fmt.Errorf("%q is neither a duration such as 1h or 2d nor an RFC 3339 time", s)
	}
	return now.Add(-d), nil
}

// parseAgo extends time.ParseDuration with leading w (weeks) and d (days)
// terms, which it does not know.
func parseAgo(s string) (time.Duration, error) {
	if s == "" {
		return 0, errors.New("empty duration")
	}
	var total time.Duration
	rest := s
	for _, u := range []struct {
		suffix string
		unit   time.Duration
	}{{"w", 7 * 24 * time.Hour}, {"d", 24 * time.Hour}} {
		i := 0
		for i < len(rest) && rest[i] >= '0' && rest[i] <= '9' {
			i++
		}
		if i == 0 || i >= len(rest) || rest[i:i+1] != u.suffix {
			continue
		}
		n, err := strconv.ParseInt(rest[:i], 10, 64)
		if err != nil || n > int64(1<<62)/int64(u.unit) {
			return 0, errors.New("duration out of range")
		}
		total += time.Duration(n) * u.unit
		rest = rest[i+1:]
	}
	if rest != "" {
		if rest[0] < '0' || rest[0] > '9' {
			return 0, errors.New("invalid duration")
		}
		d, err := time.ParseDuration(rest)
		if err != nil {
			return 0, err
		}
		total += d
	}
	if total < 0 {
		return 0, errors.New("negative duration")
	}
	return total, nil
}
