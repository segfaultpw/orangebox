package notify

import (
	"time"
	"unicode/utf8"

	"github.com/segfaultpw/orangebox/internal/detect"
)

// Limits on the strings of an Alert, in bytes. Most of what an alert holds
// comes from the agent's commands and paths, so every string is bounded
// whatever the size of the event behind it.
const (
	// SummaryMax bounds Alert.Summary.
	SummaryMax  = 200
	sessionMax  = 200
	cwdMax      = 1024
	toolMax     = 200
	ruleMax     = 200
	messageMax  = 1024
	evidenceMax = 200
)

// Alert is one finding as the daemon streams it on alerts.sock, one JSON
// object per line, and posts it to the webhook.
type Alert struct {
	// Seq and TS are those of the finding entry.
	Seq     uint64         `json:"seq"`
	TS      string         `json:"ts"`
	Finding detect.Finding `json:"finding"`
	// SessionID, CWD and ToolName are those of the event the finding is
	// about, and Summary is its command or paths; all are empty when that
	// event is not known, as for the daemon's own findings.
	SessionID string `json:"session_id"`
	CWD       string `json:"cwd"`
	ToolName  string `json:"tool_name"`
	Summary   string `json:"summary"`
	// Count is above 1 for an alert that stands for that many findings of
	// one rule in one session, see Dedup.
	Count int `json:"count"`
}

// Bounded returns a with every string cut to its limit.
func (a Alert) Bounded() Alert {
	a.Finding.Rule = Truncate(a.Finding.Rule, ruleMax)
	a.Finding.Message = Truncate(a.Finding.Message, messageMax)
	a.Finding.Evidence = Truncate(a.Finding.Evidence, evidenceMax)
	a.SessionID = Truncate(a.SessionID, sessionMax)
	a.CWD = Truncate(a.CWD, cwdMax)
	a.ToolName = Truncate(a.ToolName, toolMax)
	a.Summary = Truncate(a.Summary, SummaryMax)
	return a
}

// Truncate cuts s to at most n bytes without splitting a UTF-8 sequence.
func Truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n <= 0 {
		return ""
	}
	i := n
	// A sequence is at most four bytes long, so its start is at most three
	// bytes back; bytes that start nothing are not a sequence to keep whole.
	for k := 0; k < utf8.UTFMax-1 && i > 0 && !utf8.RuneStart(s[i]); k++ {
		i--
	}
	if !utf8.RuneStart(s[i]) {
		i = n
	}
	return s[:i]
}

// Dedup collapses the alerts of one rule in one session. The first alert of
// a group is sent at once; those that follow within the window are counted,
// and when the window ends one alert with the count is sent: the newest of
// the group, with the number of times the rule fired. The first was already
// delivered, and repeating it would let whoever raises the alerts choose
// what is shown: a harmless command first, then the one that matters. The
// count stands for the ones between; the log holds every one of them. A
// critical alert is never held back: it is sent at once, and counted all
// the same.
//
// It holds at most max groups; past that the oldest is ended early.
type Dedup struct {
	max    int
	groups map[string]*group
	// order holds the groups by start, oldest first, and may still hold
	// groups that have ended.
	order []*group
}

type group struct {
	key   string
	end   time.Time
	count int
	last  Alert
	ended bool
}

// NewDedup returns a Dedup of at most max groups.
func NewDedup(maxGroups int) *Dedup {
	return &Dedup{max: max(maxGroups, 1), groups: map[string]*group{}}
}

func dedupKey(a Alert) string { return a.Finding.Rule + "\x00" + a.SessionID }

// Add takes a, seen at now, and returns the alerts to send now: a itself
// unless it is held, after the summaries of groups that ended to make room
// for it. A window of 0 or less sends every alert.
func (d *Dedup) Add(a Alert, window time.Duration, now time.Time) []Alert {
	a.Count = 1
	if window <= 0 {
		return []Alert{a}
	}
	var out []Alert
	key := dedupKey(a)
	if g, ok := d.groups[key]; ok {
		if now.Before(g.end) {
			g.count++
			g.last = a
			if a.Finding.Severity >= detect.Critical {
				out = append(out, a)
			}
			return out
		}
		out = append(out, d.endGroup(g)...)
	}
	for len(d.groups) >= d.max {
		out = append(out, d.evict()...)
	}
	g := &group{key: key, end: now.Add(window), count: 1, last: a}
	d.groups[key] = g
	d.order = append(d.order, g)
	return append(out, a)
}

// Due ends the groups whose window is over by now and returns their
// summaries, and when the next window ends, zero if none is open. Windows
// end in the order the groups started, which is the order of their ends
// while the window length stays the same.
func (d *Dedup) Due(now time.Time) (out []Alert, next time.Time) {
	for len(d.order) > 0 {
		g := d.order[0]
		if !g.ended && now.Before(g.end) {
			return out, g.end
		}
		d.order[0] = nil
		d.order = d.order[1:]
		if !g.ended {
			out = append(out, d.endGroup(g)...)
		}
	}
	d.order = nil
	return out, time.Time{}
}

// Pending is how many summaries the open groups will send when they end.
func (d *Dedup) Pending() int {
	n := 0
	for _, g := range d.groups {
		if g.count > 1 {
			n++
		}
	}
	return n
}

// evict ends the oldest open group.
func (d *Dedup) evict() []Alert {
	for len(d.order) > 0 {
		g := d.order[0]
		d.order[0] = nil
		d.order = d.order[1:]
		if !g.ended {
			return d.endGroup(g)
		}
	}
	return nil
}

func (d *Dedup) endGroup(g *group) []Alert {
	delete(d.groups, g.key)
	g.ended = true
	if g.count < 2 {
		return nil
	}
	s := g.last
	s.Count = g.count
	return []Alert{s}
}
