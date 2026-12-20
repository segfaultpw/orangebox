package daemon

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
	"github.com/segfaultpw/orangebox/internal/verify"
)

func findingsOf(t *testing.T, recs []store.Record, rule string) []detect.Finding {
	t.Helper()
	var out []detect.Finding
	for _, f := range findings(t, recs) {
		if f.Rule == rule {
			out = append(out, f)
		}
	}
	return out
}

// TestUnremovableSideFileDoesNotStopTheDaemon: the daemon starts although
// the temporary key file of an interrupted rekey cannot be removed, records
// that as critical, and records the removal once a retry gets it done.
func TestUnremovableSideFileDoesNotStopTheDaemon(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: root removes files from a read-only directory")
	}
	e := newEnv(t)
	r := e.startDetecting()
	r.sendEvent(bashHook(t, "ls"))
	r.stop()
	side := filepath.Join(e.cfg.StateDir, store.NextKeyFileName)
	next, err := seal.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	// A rekey that stopped before its entry: the side file names the seq
	// after the next entry.
	last := e.records()[len(e.records())-1].Body.Seq
	if err := seal.SaveState(side, seal.State{Seq: last + 2, Key: next}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(e.cfg.StateDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(e.cfg.StateDir, 0o750) })

	r = e.startDetecting()
	got := findingsOf(t, r.records(), store.RuleRekeyIncomplete)
	if len(got) != 1 || got[0].Severity != detect.Critical ||
		!strings.Contains(got[0].Message, store.NextKeyFileName+" could not be removed") ||
		!strings.Contains(got[0].Message, "the daemon keeps retrying, and if this persists delete "+store.NextKeyFileName+" in the state directory by hand") {
		t.Fatalf("findings at a start with a side file that cannot be removed: %+v\n%s", got, r.logs.String())
	}
	if len(findingsOf(t, r.records(), store.RuleRekeyAbandoned)) != 0 {
		t.Fatal("the rekey is reported as undone while its side file is still there")
	}
	if err := os.Chmod(e.cfg.StateDir, 0o750); err != nil {
		t.Fatal(err)
	}
	// The store retries on an append once its backoff of a second is over.
	deadline := time.Now().Add(waitLimit)
	for {
		r.sendEvent(bashHook(t, "pwd"))
		if _, err := os.Lstat(side); errors.Is(err, fs.ErrNotExist) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the side file was not removed by a retry")
		}
		time.Sleep(200 * time.Millisecond)
	}
	r.waitFor("the finding of the removal", func() bool {
		return len(findingsOf(t, r.records(), store.RuleRekeyAbandoned)) == 1
	})
	done := findingsOf(t, r.records(), store.RuleRekeyAbandoned)[0]
	if done.Severity != detect.Low || !strings.Contains(done.Message, "is now removed; nothing is left to do by hand") {
		t.Fatalf("finding of the removal: %+v", done)
	}
	r.stop()
	rep, err := verify.Run(verify.Options{Dir: e.cfg.StateDir, Roots: seal.Roots(e.root)})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK() || rep.MACUncheckedFrom != 0 || len(rep.Rekeys) != 0 {
		t.Fatalf("verify: %+v", rep)
	}
}

// TestUnfinishedRekeyFindingNamesTheStep: what the owner is told to do
// depends on the step of the rekey that failed.
func TestUnfinishedRekeyFindingNamesTheStep(t *testing.T) {
	for mode, want := range map[string]string{
		"unsynced-rekey": "the rekey entry was written but could not be synced to disk: injected: input/output error; orangeboxd retries on the next entries. " +
			"Until the entry is on disk a power loss undoes the rekey, and the old key then stays in force; check the disk that holds %[1]s. Do not delete %[2]s: a restart needs it",
		"unswitched-rekey": "the rekey took effect but the key file seal.key could not be switched to the new key: injected: input/output error; orangeboxd retries on the next entries, " +
			"and a restart finishes the switch from %[2]s, so do not delete it; check that %[3]s can be written and the disk that holds it",
	} {
		t.Run(mode, func(t *testing.T) {
			e := newEnv(t)
			f := withFaultyStore(e)
			r := e.startDetecting()
			e.writePending()
			f.set(mode)
			r.reload()
			f.set("")
			recs := r.records()
			if lastOfKind(t, recs, entry.KindRekey).Body.Seq == 0 {
				t.Fatal("no rekey entry")
			}
			got := findingsOf(t, recs, store.RuleRekeyIncomplete)
			msg := fmt.Sprintf(want, e.cfg.StateDir, filepath.Join(e.cfg.StateDir, store.NextKeyFileName), filepath.Join(e.cfg.StateDir, store.KeyFileName))
			if len(got) != 1 || got[0].Severity != detect.Critical || got[0].Message != msg {
				t.Fatalf("findings\n%+v\nwant the message\n%s", got, msg)
			}
			if strings.Contains(got[0].Message, "by hand") {
				t.Fatalf("the finding tells the owner to delete the side file: %q", got[0].Message)
			}
			if !strings.Contains(r.logs.String(), "rekey: "+msg) {
				t.Fatalf("daemon log: %q", r.logs.String())
			}
		})
	}
}

// TestSquattedSegmentNameIsAFinding: something at the next segment's name
// is moved aside, the event is stored, and a critical finding says so.
func TestSquattedSegmentNameIsAFinding(t *testing.T) {
	e := newEnv(t)
	// Every entry gets its own segment, so the name of the next one is
	// known: today's date and the next seq.
	e.cfg.SegmentMaxBytes = 1
	r := e.startDetecting()
	recs := r.records()
	next := recs[len(recs)-1].Body.Seq + 1
	name := fmt.Sprintf("%s-%012d.jsonl", time.Now().UTC().Format("20060102"), next)
	victim := filepath.Join(e.cfg.StateDir, "victim")
	if err := os.WriteFile(victim, []byte("victim\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("victim", filepath.Join(e.cfg.StateDir, name)); err != nil {
		t.Fatal(err)
	}
	r.sendEvent(bashHook(t, "ls"))
	r.waitFor("the finding of the displaced link", func() bool {
		return len(findingsOf(t, r.records(), store.RuleLogCorrupt)) == 1
	})
	got := findingsOf(t, r.records(), store.RuleLogCorrupt)[0]
	want := "a symbolic link was found at the name of the next segment, " + name + "; it was renamed to " + name + ".displaced-"
	if got.Severity != detect.Critical || !strings.HasPrefix(got.Message, want) {
		t.Fatalf("finding %+v, want a critical one starting %q", got, want)
	}
	if !strings.Contains(r.logs.String(), want) {
		t.Fatalf("daemon log: %q", r.logs.String())
	}
	if ev := lastOfKind(t, r.records(), entry.KindEvent); ev.Body.Seq == 0 {
		t.Fatal("the event was not stored")
	}
	if data, err := os.ReadFile(victim); err != nil || string(data) != "victim\n" {
		t.Fatalf("the link's target changed: %q %v", data, err)
	}
	r.stop()
	rep, err := verify.Run(verify.Options{Dir: e.cfg.StateDir, Roots: seal.Roots(e.root)})
	if err != nil {
		t.Fatal(err)
	}
	if !rep.OK() || rep.MACUncheckedFrom != 0 {
		t.Fatalf("verify: %+v", rep)
	}
}

// TestLostRekeyKeyFindingNamesTheRekeyEntry: the finding for a rekey entry
// whose key is gone refers to that entry, which is how verify tells a rekey
// the daemon knows did not take effect from one it cannot account for.
func TestLostRekeyKeyFindingNamesTheRekeyEntry(t *testing.T) {
	e := newEnv(t)
	r := e.startDetecting()
	r.sendEvent(bashHook(t, "ls"))
	next := e.writePending()
	r.reload()
	s := lastOfKind(t, r.records(), entry.KindRekey).Body.Seq
	r.stop()
	keepThrough(t, e, s)
	if err := seal.SaveState(filepath.Join(e.cfg.StateDir, store.KeyFileName), seal.State{Seq: s, Key: seal.At(e.root, s)}); err != nil {
		t.Fatal(err)
	}

	r = e.startDetecting()
	r.sendEvent(bashHook(t, "pwd"))
	r.stop()
	got := findingsOf(t, r.records(), store.RuleRekeyIncomplete)
	if len(got) != 1 || got[0].Ref != s || got[0].Severity != detect.Critical || !strings.Contains(got[0].Message, "its key file is missing") {
		t.Fatalf("findings %+v, want one that refers to the rekey entry %d", got, s)
	}
	for _, roots := range [][]seal.Root{{{Key: e.root}}, {{Key: next, Chain: 1}, {Key: e.root}}} {
		rep, err := verify.Run(verify.Options{Dir: e.cfg.StateDir, Roots: roots})
		if err != nil {
			t.Fatal(err)
		}
		if !rep.OK() || rep.MACUncheckedFrom != 0 || rep.RekeyNotInEffect != s || len(rep.UnusedRoots) != len(roots)-1 || len(rep.KeyChains) != 2 ||
			rep.KeyChains[1].State != verify.ChainContinued || rep.KeyChains[1].NotedSeq == 0 {
			t.Fatalf("verify with %d keys: %+v", len(roots), rep)
		}
	}
}

// TestLostChainsIsACriticalFindingAtEveryStart: a log that no longer names
// its key chains cannot verify. The daemon records on and says so each
// time it starts, not only the first.
func TestLostChainsIsACriticalFindingAtEveryStart(t *testing.T) {
	e := newEnv(t)
	// The key file is past seq 1 and there is no segment.
	if err := seal.SaveState(filepath.Join(e.cfg.StateDir, store.KeyFileName), seal.State{Seq: 9, Key: seal.At(e.root, 9)}); err != nil {
		t.Fatal(err)
	}
	for start := 1; start <= 3; start++ {
		r := e.start()
		r.send("claude-code", fixture(t, "stop"))
		r.stop()
		got := findingsOf(t, r.records(), store.RuleChainsLost)
		if len(got) != start {
			t.Fatalf("%d log-chains-lost findings after %d starts", len(got), start)
		}
		f := got[start-1]
		if f.Severity != detect.Critical || !strings.Contains(f.Message, "orangebox verify fails on it") || !strings.Contains(f.Message, "run orangebox init") {
			t.Fatalf("finding %+v", f)
		}
	}
	rep, err := verify.Run(verify.Options{Dir: e.cfg.StateDir, Roots: seal.Roots(e.root)})
	if err != nil || rep.OK() || !strings.Contains(rep.ChainBreak, "does not name its key chain") {
		t.Fatalf("verify: %+v %v", rep, err)
	}
}
