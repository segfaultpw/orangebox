package cli

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/segfaultpw/orangebox/internal/store"
)

// view is what a reader saw of one line, enough to tell readers apart.
type view struct {
	Seq     uint64
	Hash    string
	ErrSeg  string
	ErrLine int
}

func viewOf(rec store.Record, err error) view {
	v := view{Seq: rec.Body.Seq, Hash: rec.Line.Hash}
	if err != nil {
		v = view{ErrSeg: "?"}
		var le *store.LineError
		if errors.As(err, &le) {
			v.ErrSeg, v.ErrLine = le.Segment, le.Line
		}
	}
	return v
}

func damagedLogs(t *testing.T) map[string]string {
	t.Helper()
	build := func() (string, []store.Segment) {
		l := newTestLogSized(t, 700)
		for k := range 12 {
			l.event(bash("cmd-"+strconv.Itoa(k), "s"), "")
		}
		l.close()
		segs, err := store.ListSegments(l.dir)
		if err != nil || len(segs) < 3 {
			t.Fatalf("want rotation: %d segments, %v", len(segs), err)
		}
		return l.dir, segs
	}
	appendTo := func(dir, name, text string) {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(text); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
	}
	logs := map[string]string{}
	dir, _ := build()
	logs["rotation"] = dir
	dir, segs := build()
	appendTo(dir, segs[1].Name, `{"hash":"torn`)
	logs["torn tail in an old segment"] = dir
	dir, segs = build()
	appendTo(dir, segs[len(segs)-1].Name, `{"hash":"torn`)
	logs["torn tail in the newest segment"] = dir
	dir, segs = build()
	p := filepath.Join(dir, segs[1].Name)
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	first, rest, _ := strings.Cut(string(data), "\n")
	if err := os.WriteFile(p, []byte(first+"\ngarbage\n"+rest), 0o600); err != nil {
		t.Fatal(err)
	}
	logs["garbage line in the middle"] = dir
	return logs
}

func TestFollowerAndStatusSeeWhatReadSees(t *testing.T) {
	for name, dir := range damagedLogs(t) {
		t.Run(name, func(t *testing.T) {
			var want []view
			for rec, err := range store.Read(dir) {
				want = append(want, viewOf(rec, err))
			}

			var followed []view
			var warn bytes.Buffer
			fl := &follower{dir: dir, warn: &warn}
			if err := fl.poll(func(rec store.Record, err error) bool {
				followed = append(followed, viewOf(rec, err))
				return true
			}); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(followed, want) || warn.Len() != 0 {
				t.Fatalf("follower:\n%v\nRead:\n%v\nwarnings %q", followed, want, warn.String())
			}

			sc, err := scanLog(dir)
			if err != nil {
				t.Fatal(err)
			}
			scanned := make([]view, len(sc.window))
			for i, it := range sc.window {
				scanned[i] = viewOf(store.Record{}, it.err)
				if it.err == nil {
					scanned[i] = view{Seq: it.seq, Hash: it.hash}
				}
			}
			if !reflect.DeepEqual(scanned, want) {
				t.Fatalf("status scan:\n%v\nRead:\n%v", scanned, want)
			}

			ch := chainCheck(sc.window)
			damaged := name == "torn tail in an old segment" || name == "garbage line in the middle"
			if ch.ok == damaged {
				t.Fatalf("chain check %+v on %s", ch, name)
			}
			if damaged && !strings.Contains(ch.text, " cannot be read; run orangebox verify") {
				t.Fatalf("chain check text %q", ch.text)
			}

			_, _, problems, err := lastEntry(dir)
			if err != nil {
				t.Fatal(err)
			}
			if name == "torn tail in the newest segment" && len(problems) != 0 {
				t.Fatalf("a line being written is not a problem for head: %v", problems)
			}
		})
	}
}

func TestFollowerRestartsAShrunkSegment(t *testing.T) {
	l := newTestLog(t)
	for k := range 5 {
		l.event(bash("cmd-"+strconv.Itoa(k), "s"), "")
	}
	l.close()
	var warn bytes.Buffer
	fl := &follower{dir: l.dir, warn: &warn}
	count := func() int {
		n := 0
		if err := fl.poll(func(_ store.Record, err error) bool {
			if err != nil {
				t.Fatal(err)
			}
			n++
			return true
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(); n != 6 {
		t.Fatalf("first poll read %d entries, want the header and the five events", n)
	}
	segs, err := store.ListSegments(l.dir)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(l.dir, segs[0].Name)
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.SplitAfter(string(data), "\n")
	if err := os.WriteFile(p, []byte(strings.Join(lines[:2], "")), 0o600); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 2 {
		t.Fatalf("after the cut, read %d entries, want the 2 left from the start", n)
	}
	if !strings.Contains(warn.String(), "orangebox: warning: "+segs[0].Name+" is shorter than when it was read; reading it again from the start") {
		t.Fatalf("warning %q", warn.String())
	}
}

func TestHeadExitStatusReportsDamageInTheSegmentItReads(t *testing.T) {
	logs := damagedLogs(t)
	for name, want := range map[string]int{
		"rotation":                        0,
		"torn tail in the newest segment": 0,
	} {
		code, out, errs := runMain([]string{"head", "--dir", logs[name]}, nil)
		if code != want || !strings.HasPrefix(out, "seq=") || errs != "" {
			t.Fatalf("%s: %d %q %q, want exit %d", name, code, out, errs, want)
		}
	}
	dir := logs["rotation"]
	segs, err := store.ListSegments(dir)
	if err != nil {
		t.Fatal(err)
	}
	newest := filepath.Join(dir, segs[len(segs)-1].Name)
	data, err := os.ReadFile(newest)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(newest, append([]byte("garbage\n"), data...), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runMain([]string{"head", "--dir", dir}, nil)
	if code != 3 || !strings.HasPrefix(out, "seq=") ||
		errs != "orangebox: warning: "+segs[len(segs)-1].Name+" line 1 cannot be read; run orangebox verify\n" {
		t.Fatalf("head over a damaged newest segment: %d %q %q", code, out, errs)
	}
}

func TestHeadWarnsAboutTornOlderSegment(t *testing.T) {
	logs := damagedLogs(t)
	code, out, errs := runMain([]string{"head", "--dir", logs["torn tail in an old segment"]}, nil)
	if code != 0 || !strings.HasPrefix(out, "seq=") {
		t.Fatalf("head: %d %q %q", code, out, errs)
	}
	if errs != "" {
		t.Fatalf("head reads only the newest segment, so it must not warn about older ones: %q", errs)
	}
	dir := logs["torn tail in the newest segment"]
	segs, err := store.ListSegments(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, segs[len(segs)-1].Name), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(filepath.Join(dir, segs[len(segs)-2].Name), 0); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(dir, segs[len(segs)-2].Name), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("garbage\n{\"hash\":\"torn"); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	code, out, errs = runMain([]string{"head", "--dir", dir}, nil)
	name := segs[len(segs)-2].Name
	// The head line is still printed for whoever anchors it, but a cron job
	// must notice the damage, so the exit status says it was seen.
	if code != 3 || !strings.HasPrefix(out, "seq=") ||
		errs != "orangebox: warning: "+name+" line 1 cannot be read; run orangebox verify\n"+
			"orangebox: warning: "+name+" line 2 cannot be read; run orangebox verify\n" {
		t.Fatalf("head over damaged segments: %d %q %q", code, out, errs)
	}
}
