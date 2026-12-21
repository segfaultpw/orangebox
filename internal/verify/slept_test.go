package verify

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/store"
)

// clockResume appends the resume entry a daemon writes when its clocks
// show a sleep from from to to.
func (l *testLog) clockResume(from, to time.Time) entry.Body {
	l.t.Helper()
	return l.resumeWith(entry.ResumeData{
		Source: entry.ResumeSourceClock, From: from.UTC().Format(time.RFC3339Nano), To: to.UTC().Format(time.RFC3339Nano),
		Seconds: int64(to.Sub(from) / time.Second),
	})
}

func (l *testLog) resumeWith(data any) entry.Body {
	l.t.Helper()
	raw, err := json.Marshal(data)
	if err != nil {
		l.t.Fatal(err)
	}
	b, err := l.s.Append(store.Draft{Kind: entry.KindResume, Data: raw})
	if err != nil {
		l.t.Fatal(err)
	}
	l.clk.Advance(time.Second)
	return b
}

// sleptGaps verifies the log and returns which of its gaps are slept.
func sleptGaps(t *testing.T, l *testLog) []bool {
	t.Helper()
	l.close()
	r := l.verify(l.root)
	if !r.OK() {
		t.Fatalf("log does not verify: %+v", r)
	}
	var out []bool
	for _, g := range r.Gaps {
		if g.Clean {
			t.Fatalf("gap %+v is clean without a suspend or a stop before it", g)
		}
		out = append(out, g.Slept)
	}
	return out
}

// TestGapCoveredByAClockResumeIsSlept: the daemon noticed on wake that the
// machine slept, and says so in the first entry after the gap.
func TestGapCoveredByAClockResumeIsSlept(t *testing.T) {
	l := newLog(t, 0)
	before := l.events(2)[1]
	asleep := l.clk.Now().Add(2 * time.Second)
	l.clk.Advance(10 * time.Minute)
	resume := l.clockResume(asleep, l.clk.Now())
	l.events(1)
	l.close()
	r := l.verify(l.root)
	want := Gap{AfterSeq: before.Seq, From: ts(t, before), To: ts(t, resume), Slept: true}
	if !r.OK() || len(r.Gaps) != 1 || !gapsEqual(r.Gaps, []Gap{want}) || !r.Gaps[0].Slept {
		t.Fatalf("gaps = %+v, want %+v", r.Gaps, want)
	}
}

// TestGapIsSleptWhenAnEntryCameBeforeTheResume: a heartbeat or a hook
// event can reach the log between the wake and the daemon's next look at
// its clocks.
func TestGapIsSleptWhenAnEntryCameBeforeTheResume(t *testing.T) {
	l := newLog(t, 0)
	l.events(2)
	asleep := l.clk.Now().Add(2 * time.Second)
	l.clk.Advance(10 * time.Minute)
	awake := l.clk.Now()
	l.add(entry.KindHeartbeat)
	l.events(2)
	l.clockResume(asleep, awake.Add(4*time.Second))
	if got := sleptGaps(t, l); len(got) != 1 || !got[0] {
		t.Fatalf("slept = %v, want the one gap slept", got)
	}
}

// TestGapNotCoveredStaysUnclean: a resume entry excuses only the time its
// clocks account for, and only when it is what the daemon writes.
func TestGapNotCoveredStaysUnclean(t *testing.T) {
	for name, resume := range map[string]func(l *testLog, gapFrom, gapTo time.Time){
		"covers 100 s of 15 min": func(l *testLog, from, to time.Time) { l.clockResume(to.Add(-100*time.Second), to) },
		"another source": func(l *testLog, from, to time.Time) {
			l.resumeWith(entry.ResumeData{Source: "logind", From: from.Format(time.RFC3339Nano), To: to.Format(time.RFC3339Nano)})
		},
		"no data":       func(l *testLog, from, to time.Time) { l.add(entry.KindResume) },
		"not an object": func(l *testLog, from, to time.Time) { l.resumeWith("clock") },
		"times do not read": func(l *testLog, from, to time.Time) {
			l.resumeWith(entry.ResumeData{Source: "clock", From: "then", To: "now"})
		},
		"ends before it starts": func(l *testLog, from, to time.Time) {
			l.resumeWith(entry.ResumeData{Source: "clock", From: to.Format(time.RFC3339Nano), To: from.Format(time.RFC3339Nano)})
		},
		"another time": func(l *testLog, from, to time.Time) { l.clockResume(from.Add(-time.Hour), from.Add(-time.Minute)) },
	} {
		l := newLog(t, 0)
		l.events(2)
		from := l.clk.Now()
		l.clk.Advance(15 * time.Minute)
		resume(l, from, l.clk.Now())
		if got := sleptGaps(t, l); len(got) != 1 || got[0] {
			t.Errorf("%s: slept = %v, want one gap that is not", name, got)
		}
	}
}

// TestALateResumeDoesNotExcuseAnOldGap: the entry must follow the gap
// closely, as the daemon's does; one written long after says nothing about
// it, whatever times it carries.
func TestALateResumeDoesNotExcuseAnOldGap(t *testing.T) {
	l := newLog(t, 0)
	l.events(2)
	from := l.clk.Now()
	l.clk.Advance(15 * time.Minute)
	to := l.clk.Now()
	l.events(1)
	// Heartbeats keep the log without a further gap for seven minutes.
	for range 7 {
		l.clk.Advance(DefaultHeartbeat - time.Second)
		l.add(entry.KindHeartbeat)
	}
	l.clockResume(from, to)
	if got := sleptGaps(t, l); len(got) != 1 || got[0] {
		t.Fatalf("slept = %v, want one gap that is not", got)
	}
}

// TestAShortSleepLeavesNoGap: a sleep under the gap threshold is recorded
// and is no gap at all.
func TestAShortSleepLeavesNoGap(t *testing.T) {
	l := newLog(t, 0)
	l.events(2)
	from := l.clk.Now()
	l.clk.Advance(2 * time.Minute)
	l.clockResume(from, l.clk.Now())
	if got := sleptGaps(t, l); len(got) != 0 {
		t.Fatalf("gaps slept = %v, want no gap", got)
	}
}

// TestOneResumeExcusesOnlyItsOwnGap: two gaps close together, one sleep.
func TestOneResumeExcusesOnlyItsOwnGap(t *testing.T) {
	l := newLog(t, 0)
	l.events(2)
	l.clk.Advance(10 * time.Minute) // a crash: nothing says why
	l.events(1)
	asleep := l.clk.Now()
	l.clk.Advance(10 * time.Minute)
	l.clockResume(asleep, l.clk.Now())
	if got := sleptGaps(t, l); len(got) != 2 || got[0] || !got[1] {
		t.Fatalf("slept = %v, want only the second gap", got)
	}
}
