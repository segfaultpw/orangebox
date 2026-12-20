package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
)

func findingsOfRule(t *testing.T, recs []store.Record, rule string) []detect.Finding {
	t.Helper()
	var out []detect.Finding
	for _, r := range ofKind(recs, entry.KindFinding) {
		var f detect.Finding
		if err := json.Unmarshal(r.Body.Data, &f); err != nil {
			t.Fatalf("finding %d: %v", r.Body.Seq, err)
		}
		if f.Rule == rule {
			out = append(out, f)
		}
	}
	return out
}

// TestFloodIsLoudAndNothingIsDropped: hooks that come faster than the
// threshold for longer than the sustain time raise one critical finding,
// every one of their events is recorded, and the log verifies.
func TestFloodIsLoudAndNothingIsDropped(t *testing.T) {
	i := Prepare(t, "[flood]\nevents_per_second = 20\nsustain_seconds = 1\n")
	i.Restart()
	var sent atomic.Int64
	var stop atomic.Bool
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for !stop.Load() {
				if r := i.Hook("pretooluse_read"); r.Code != 0 || r.Stdout != "" || r.Stderr != "" {
					t.Errorf("hook: exit %d, stdout %q, stderr %q", r.Code, r.Stdout, r.Stderr)
					return
				}
				sent.Add(1)
			}
		})
	}
	i.WaitFor("the intake-flood finding", func() bool { return len(findingsOfRule(t, i.Log(), "intake-flood")) > 0 })
	st := i.CLI("status")
	stop.Store(true)
	wg.Wait()
	if !regexp.MustCompile(`(?m)^FAIL  intake      flood reported (just now|\d+ seconds? ago) \(seq [\d,]+\): uid=\d+ rate=\d+ threshold=20 seconds=1$`).MatchString(st.Stdout) {
		t.Fatalf("status during the flood:\n%s", st.Stdout)
	}
	i.Stop()

	recs := i.Log()
	floods := findingsOfRule(t, recs, "intake-flood")
	if len(floods) != 1 || floods[0].Severity != detect.Critical ||
		!strings.Contains(floods[0].Message, fmt.Sprintf("uid %d sent ", os.Getuid())) || !strings.Contains(floods[0].Message, "above the threshold of 20 a second") {
		t.Fatalf("intake-flood findings within a minute: %+v", floods)
	}
	if got := int64(len(events(recs))); got != sent.Load() || got < 20 {
		t.Fatalf("%d events recorded of %d hooks", got, sent.Load())
	}
	assertSeqsContinuous(t, recs)
	assertVerified(t, i, len(recs))
	v := i.CLI("verify", "--key-file", writeKeyFile(t, i.StateDir, i.Root))
	if v.Code != 0 || !strings.Contains(v.Stdout, fmt.Sprintf("Signatures:  OK (%s) using key from ", entriesText(len(recs)))) {
		t.Fatalf("orangebox verify after the flood: exit %d\n%s%s", v.Code, v.Stdout, v.Stderr)
	}
}

// entriesText is n entries as orangebox prints the count.
func entriesText(n int) string {
	s := fmt.Sprint(n)
	if len(s) > 3 {
		s = s[:len(s)-3] + "," + s[len(s)-3:]
	}
	return s + " entries"
}

// TestPruneThenVerify: a daemon started with retention_days removes the
// segments that are older, records which, and the log that is left
// verifies through orangebox verify: with every key, where the key of the
// chain that was pruned away is said to be that, and with the key of what
// is left alone.
func TestPruneThenVerify(t *testing.T) {
	i := Prepare(t, "retention_days = 7\n")
	second, err := seal.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	// Four days of an earlier run, half a day off the full days so that
	// none is at the cutoff: 10.5, 9.5 and 8.5 days ago are past the
	// retention, 6.5 days ago is within it. The log is rekeyed as the
	// second day starts.
	now := time.Now().Add(-10*24*time.Hour - 12*time.Hour)
	st, _, err := store.Open(store.Options{Dir: i.StateDir, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	add := func(k entry.Kind) {
		t.Helper()
		if _, err := st.Append(store.Draft{Kind: k}); err != nil {
			t.Fatal(err)
		}
	}
	for d, step := range []time.Duration{0, 24 * time.Hour, 24 * time.Hour, 48 * time.Hour} {
		now = now.Add(step)
		if d == 1 {
			if err := st.Rekey(store.OfferNext(st, second)); err != nil {
				t.Fatal(err)
			}
		}
		add(entry.KindDaemonStart)
		add(entry.KindHeartbeat)
		add(entry.KindDaemonStop)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	// One segment a day, and one more on the second day, in which the new
	// chain starts.
	old, err := store.ListSegments(i.StateDir)
	if err != nil || len(old) != 5 {
		t.Fatalf("segments of the earlier run: %v %v", old, err)
	}

	i.Restart()
	i.WaitFor("the prune entry", func() bool { return len(ofKind(i.Log(), entry.KindPrune)) == 1 })
	i.WaitFor("the old segments to be removed", func() bool {
		segs, err := store.ListSegments(i.StateDir)
		return err == nil && len(segs) == 2
	})
	hook(t, i, "userpromptsubmit")
	recs := i.Log()
	var data store.PruneData
	if err := json.Unmarshal(ofKind(recs, entry.KindPrune)[0].Body.Data, &data); err != nil {
		t.Fatal(err)
	}
	if len(data.Segments) != 4 || data.Segments[0].Name != old[0].Name || data.Segments[3].Name != old[3].Name || data.Segments[0].FirstSeq != 1 {
		t.Fatalf("prune data %+v, want the four oldest of %v", data, old)
	}
	if _, err := time.Parse(time.RFC3339Nano, data.Cutoff); err != nil {
		t.Fatalf("cutoff %q: %v", data.Cutoff, err)
	}
	first := recs[0]
	if first.Body.Seq != data.Segments[3].LastSeq+1 || first.Body.Kind != entry.KindSegmentHeader || first.Segment != old[4].Name {
		t.Fatalf("history starts with %s at seq %d in %s", first.Body.Kind, first.Body.Seq, first.Segment)
	}
	// The daemon says so after it has removed the segments, which the test
	// has seen already.
	if lines := i.WaitStderr("orangeboxd: pruned "); len(lines) != 1 || !strings.HasPrefix(lines[0], "orangeboxd: pruned 4 segments older than ") {
		t.Fatalf("prune lines %q, want one for 3 segments", lines)
	}

	status := i.CLI("status")
	date, err := time.Parse("20060102", old[4].Date)
	if err != nil {
		t.Fatal(err)
	}
	if want := "ok    retention   segments older than 7 days are pruned; the oldest segment is from " + date.Format(time.DateOnly) + "\n"; !strings.Contains(status.Stdout, want) {
		t.Fatalf("status lacks %q:\n%s", want, status.Stdout)
	}
	i.Stop()

	all := i.CLI("verify", "--key-file", writeKeyFile(t, i.StateDir, i.Root, second))
	if all.Code != 0 || all.Stderr != "" {
		t.Fatalf("verify with every key: exit %d\n%s%s", all.Code, all.Stdout, all.Stderr)
	}
	for _, want := range []string{
		fmt.Sprintf("History:     starts at seq %d (earlier entries were pruned or are missing)\n", first.Body.Seq),
		"Signatures:  OK (",
		" using 2 keys from ",
		"\n             key number 1 is the key of chain 0, which was pruned\n",
		"\n             the newest prune entry, seq ",
		"Gaps:        1 clean (stop), 0 unclean\n",
	} {
		if !strings.Contains(all.Stdout, want) {
			t.Fatalf("verify with every key lacks %q:\n%s", want, all.Stdout)
		}
	}
	left := i.CLI("verify", "--key-file", writeKeyFile(t, i.StateDir, second))
	if left.Code != 0 || strings.Contains(left.Stdout, ", which was pruned") || !strings.Contains(left.Stdout, " using key from ") {
		t.Fatalf("verify with the key of what is left: exit %d\n%s%s", left.Code, left.Stdout, left.Stderr)
	}
	gone := i.CLI("verify", "--key-file", writeKeyFile(t, i.StateDir, i.Root))
	if gone.Code != 1 || !strings.Contains(gone.Stdout, "do not verify with any key given") {
		t.Fatalf("verify with only the pruned chain's key: exit %d\n%s", gone.Code, gone.Stdout)
	}
	// A key of another log is not taken for the pruned chain's.
	other, err := seal.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	foreign := i.CLI("verify", "--key-file", writeKeyFile(t, i.StateDir, other, second))
	if foreign.Code != 1 || !strings.Contains(foreign.Stdout, "key number 1 matches nothing in this log") || strings.Contains(foreign.Stdout, ", which was pruned") {
		t.Fatalf("verify with a key of another log in place of the pruned chain's: exit %d\n%s", foreign.Code, foreign.Stdout)
	}
	// Without a terminal and without a key the command asks for one of
	// the two, and checks nothing.
	bare0 := i.CLI("verify")
	if bare0.Code != 1 || bare0.Stdout != "" || !strings.Contains(bare0.Stderr, "pass --key-file <path>, or --no-key") {
		t.Fatalf("verify with neither a key nor --no-key: exit %d %q %q", bare0.Code, bare0.Stdout, bare0.Stderr)
	}
	// Without a key the chain still holds from the first entry left.
	bare := i.CLI("verify", "--no-key")
	if bare.Code != 0 || !strings.Contains(bare.Stdout, "Hash chain:  OK (") {
		t.Fatalf("verify without a key: exit %d\n%s", bare.Code, bare.Stdout)
	}
}
