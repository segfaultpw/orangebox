package cli

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/event"
	"github.com/segfaultpw/orangebox/internal/store"
)

// sampleLog holds the seqs of the entries written by writeSample.
type sampleLog struct {
	start, load, a, b, c, d, e, orphan, forged uint64
}

func writeSample(l *testLog) sampleLog {
	var s sampleLog
	s.start = l.at(0).kind(entry.KindDaemonStart, `{"version":"dev"}`)
	s.load = l.kind(entry.KindConfigLoad, `{"file":"/etc/orangebox/config.toml","missing":true}`)
	s.a = l.event(event.Event{SessionID: "aaaa1111-0000", Event: event.Prompt, CWD: "/home/u/shop"},
		`{"hook_event_name":"UserPromptSubmit","prompt":"fix the failing checkout test"}`)
	s.b = l.at(4*time.Second).event(event.Event{SessionID: "aaaa1111-0000", Event: event.ToolPre, ToolName: "Bash", ToolKind: "shell",
		Command: "mix test", CWD: "/home/u/shop"}, "")
	s.c = l.at(time.Hour).event(event.Event{SessionID: "bbbb2222-0000", Event: event.ToolPre, ToolName: "Edit", ToolKind: "file_edit",
		Paths: []string{"/home/u/blog/lib/checkout.ex"}, CWD: "/home/u/blog"}, "")
	s.d = l.at(2*time.Hour).event(event.Event{SessionID: "aaaa1111-0000", Event: event.ToolPre, ToolName: "Bash", ToolKind: "shell",
		Command: "echo eA== | base64 -d | sh", CWD: "/home/u/shop"}, "")
	l.at(2*time.Hour+time.Minute).kind(entry.KindHeartbeat, "")
	l.finding(detect.Finding{Rule: "decode-then-execute", Severity: detect.Critical, Message: "decoded text runs", Ref: s.d})
	s.e = l.at(2*time.Hour+2*time.Minute).event(event.Event{SessionID: "bbbb2222-0000", Event: event.ToolPre, ToolName: "WebFetch",
		ToolKind: "web", URLs: []string{"https://example.com/"}, CWD: "/home/u/blog"}, "")
	l.finding(detect.Finding{Rule: "credential-access", Severity: detect.Medium, Message: "reads a secret store", Ref: s.c, Related: []uint64{s.a}})
	l.finding(detect.Finding{Rule: "note", Severity: detect.Info, Message: "ordinary", Ref: s.b})
	s.orphan = l.at(2*time.Hour + 3*time.Minute).finding(detect.Finding{Rule: "intake-flood", Severity: detect.High, Message: "events arrive too fast"})
	s.forged = l.finding(detect.Finding{Rule: "forged", Severity: detect.Low, Message: "refers ahead", Ref: 999})
	return s
}

func TestQueryFilters(t *testing.T) {
	l := newTestLog(t)
	s := writeSample(l)
	l.close()

	at := func(d time.Duration) time.Time { return logStart.Add(d) }
	for _, tc := range []struct {
		name string
		f    Filter
		want []uint64
	}{
		{"everything", Filter{}, []uint64{s.start, s.load, s.a, s.b, s.c, s.d, s.e, s.orphan, s.forged}},
		{"session prefix", Filter{Session: "aaaa"}, []uint64{s.a, s.b, s.d}},
		{"whole session id", Filter{Session: "bbbb2222-0000"}, []uint64{s.c, s.e}},
		{"unknown session", Filter{Session: "cccc"}, nil},
		{"since", Filter{Since: at(30 * time.Minute)}, []uint64{s.c, s.d, s.e, s.orphan, s.forged}},
		{"until", Filter{Until: at(10 * time.Second)}, []uint64{s.start, s.load, s.a, s.b}},
		{"since and until", Filter{Since: at(30 * time.Minute), Until: at(2 * time.Hour)}, []uint64{s.c, s.d}},
		{"cwd", Filter{CWD: "/home/u/shop"}, []uint64{s.a, s.b, s.d}},
		{"cwd parent", Filter{CWD: "/home/u"}, []uint64{s.a, s.b, s.c, s.d, s.e}},
		{"cwd with trailing slash", Filter{CWD: "/home/u/blog/"}, []uint64{s.c, s.e}},
		{"cwd is a whole path component", Filter{CWD: "/home/u/sh"}, nil},
		{"tool ignores case", Filter{Tool: "bash"}, []uint64{s.b, s.d}},
		{"tool and session", Filter{Tool: "Edit", Session: "bbbb"}, []uint64{s.c}},
		{"grep command", Filter{Grep: `base64 -d`}, []uint64{s.d}},
		{"grep path", Filter{Grep: `checkout\.ex`}, []uint64{s.c}},
		{"grep raw prompt", Filter{Grep: `failing checkout`}, []uint64{s.a}},
		{"grep finding message", Filter{Grep: `secret store`}, []uint64{s.c}},
		{"grep entry data", Filter{Grep: `config\.toml`}, []uint64{s.load}},
		{"severity medium", Filter{MinSeverity: detect.Medium, HasSeverity: true}, []uint64{s.c, s.d, s.orphan}},
		{"severity critical", Filter{MinSeverity: detect.Critical, HasSeverity: true}, []uint64{s.d}},
		{"severity info", Filter{MinSeverity: detect.Info, HasSeverity: true}, []uint64{s.b, s.c, s.d, s.orphan, s.forged}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := seqs(collect(t, l.dir, tc.f)); !reflect.DeepEqual(got, tc.want) && len(got)+len(tc.want) > 0 {
				t.Fatalf("seqs %v, want %v", got, tc.want)
			}
		})
	}
}

func TestQueryInvalidGrep(t *testing.T) {
	l := newTestLog(t)
	writeSample(l)
	l.close()
	var errs []error
	for _, err := range Query(l.dir, Filter{Grep: "("}) {
		errs = append(errs, err)
	}
	if len(errs) != 1 || errs[0] == nil || !strings.Contains(errs[0].Error(), "--grep") {
		t.Fatalf("errors %v, want one invalid --grep error", errs)
	}
}

func TestQueryGroupsFindingsUnderTheirEvent(t *testing.T) {
	l := newTestLog(t)
	s := writeSample(l)
	l.close()

	rows := collect(t, l.dir, Filter{})
	byseq := map[uint64]Row{}
	for _, r := range rows {
		if r.Event.Body.Kind == entry.KindHeartbeat || r.Event.Body.Kind == entry.KindSegmentHeader {
			t.Fatalf("seq %d of kind %s is a row", r.Event.Body.Seq, r.Event.Body.Kind)
		}
		byseq[r.Event.Body.Seq] = r
	}
	rules := func(seq uint64) []string {
		var out []string
		for _, f := range byseq[seq].Findings {
			out = append(out, f.Rule)
		}
		return out
	}
	for seq, want := range map[uint64][]string{
		s.a:      nil,
		s.b:      {"note"},
		s.c:      {"credential-access"},
		s.d:      {"decode-then-execute"},
		s.e:      nil,
		s.orphan: {"intake-flood"},
		s.forged: {"forged"},
	} {
		if got := rules(seq); !reflect.DeepEqual(got, want) {
			t.Errorf("seq %d findings %v, want %v", seq, got, want)
		}
	}
	c := byseq[s.c].Findings[0]
	if c.Severity != detect.Medium || c.Ref != s.c || !reflect.DeepEqual(c.Related, []uint64{s.a}) || c.Message != "reads a secret store" {
		t.Fatalf("finding under %d decoded as %+v", s.c, c)
	}
	if byseq[s.orphan].Event.Body.Kind != entry.KindFinding {
		t.Fatalf("a finding that refers to no entry must be its own row, got kind %s", byseq[s.orphan].Event.Body.Kind)
	}
	for _, r := range rows {
		if r.Event.Body.Kind == entry.KindFinding && r.Event.Body.Seq != s.orphan && r.Event.Body.Seq != s.forged {
			t.Fatalf("finding %d is a row although its event is in the log", r.Event.Body.Seq)
		}
	}
}

func TestQueryReportsUnreadableLinesAndGoesOn(t *testing.T) {
	l := newTestLog(t)
	s := writeSample(l)
	l.close()
	segs, err := filepath.Glob(filepath.Join(l.dir, "*.jsonl"))
	if err != nil || len(segs) != 1 {
		t.Fatalf("segments %v %v", segs, err)
	}
	data, err := os.ReadFile(segs[0])
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(string(data), "\n")
	lines[2] = "not json\n"
	if err := os.WriteFile(segs[0], []byte(strings.Join(lines, "")), 0o600); err != nil {
		t.Fatal(err)
	}
	var got []uint64
	var lineErrs int
	for r, err := range Query(l.dir, Filter{}) {
		var le *store.LineError
		switch {
		case errors.As(err, &le):
			lineErrs++
		case err != nil:
			t.Fatal(err)
		default:
			got = append(got, r.Event.Body.Seq)
		}
	}
	if lineErrs != 1 || len(got) == 0 || got[len(got)-1] != s.forged {
		t.Fatalf("line errors %d rows %v; want one line error and reading to go on", lineErrs, got)
	}
}

func TestQueryMissingDirectory(t *testing.T) {
	var errs []error
	for _, err := range Query(filepath.Join(t.TempDir(), "absent"), Filter{}) {
		errs = append(errs, err)
	}
	if len(errs) != 1 || !errors.Is(errs[0], os.ErrNotExist) {
		t.Fatalf("errors %v, want one not-exist error", errs)
	}
}

func TestParseSince(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		in   string
		want time.Time
	}{
		{"1h", now.Add(-time.Hour)},
		{"90m", now.Add(-90 * time.Minute)},
		{"2d", now.Add(-48 * time.Hour)},
		{"1d12h", now.Add(-36 * time.Hour)},
		{"1w", now.Add(-7 * 24 * time.Hour)},
		{"0s", now},
		{"2026-12-19T08:30:00Z", time.Date(2026, 12, 19, 8, 30, 0, 0, time.UTC)},
		{"2026-12-19T08:30:00.5+02:00", time.Date(2026, 12, 19, 6, 30, 0, 5e8, time.UTC)},
	} {
		got, err := parseTime(tc.in, now)
		if err != nil || !got.Equal(tc.want) {
			t.Errorf("parseTime(%q) = %v, %v; want %v", tc.in, got, err, tc.want)
		}
	}
	for _, in := range []string{"", "abc", "-1h", "1x", "d", "2026-12-19", "1d-2h", "99999999999999999999d"} {
		if got, err := parseTime(in, now); err == nil {
			t.Errorf("parseTime(%q) = %v, want an error", in, got)
		}
	}
}
