package store_test

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/keytest"
	"github.com/segfaultpw/orangebox/internal/leaktest"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
	"github.com/segfaultpw/orangebox/internal/verify"
)

var errCrash = errors.New("simulated crash")

func key(b byte) seal.Key {
	var k seal.Key
	for i := range k {
		k[i] = b
	}
	return k
}

type rekeyLog struct {
	t          *testing.T
	dir        string
	root, next seal.Key
	now        time.Time
}

func newRekeyLog(t *testing.T) *rekeyLog {
	t.Helper()
	l := &rekeyLog{t: t, dir: t.TempDir(), root: key(0x11), next: key(0x22), now: time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)}
	if err := store.Seed(l.dir, l.root); err != nil {
		t.Fatal(err)
	}
	return l
}

func (l *rekeyLog) path(name string) string { return filepath.Join(l.dir, name) }

func (l *rekeyLog) open() (*store.Store, []store.RecoveryNote) {
	l.t.Helper()
	s, notes, err := store.Open(store.Options{Dir: l.dir, Now: func() time.Time { return l.now }})
	if err != nil {
		l.t.Fatal(err)
	}
	return s, notes
}

// events brings the log n entries further. On an empty log the header of
// the first segment, which the first event brings with it, is one of the n,
// so that events(s, 2) always leaves the next entry at the seq 2 further.
func (l *rekeyLog) events(s *store.Store, n int) {
	l.t.Helper()
	if seq, _, _ := s.Last(); seq == 0 && len(l.segmentFiles()) == 0 {
		n--
	}
	l.appendEvents(s, n)
}

func (l *rekeyLog) segmentFiles() []store.Segment {
	l.t.Helper()
	segs, err := store.ListSegments(l.dir)
	if err != nil {
		l.t.Fatal(err)
	}
	return segs
}

// appendEvents appends n events.
func (l *rekeyLog) appendEvents(s *store.Store, n int) {
	l.t.Helper()
	for i := range n {
		if _, err := s.Append(store.Draft{Kind: entry.KindEvent, Norm: json.RawMessage(fmt.Sprintf(`{"n":%d}`, i))}); err != nil {
			l.t.Fatal(err)
		}
	}
}

func (l *rekeyLog) verify(roots ...seal.Key) verify.Report {
	l.t.Helper()
	rep, err := verify.Run(verify.Options{Dir: l.dir, Roots: keytest.Held(l.dir, roots...), Now: func() time.Time { return l.now }})
	if err != nil {
		l.t.Fatal(err)
	}
	return rep
}

func noKeyIn(t *testing.T, notes []store.RecoveryNote, keys ...seal.Key) {
	t.Helper()
	for _, n := range notes {
		for _, k := range keys {
			if strings.Contains(n.Message, hex.EncodeToString(k[:])) || strings.Contains(n.Message, seal.EncodeRoot(k, 0)[:len("obx1-")+59]) {
				t.Fatalf("a key is in the note %q", n.Message)
			}
		}
	}
}

func rules(notes []store.RecoveryNote) []string {
	out := make([]string, len(notes))
	for i, n := range notes {
		out[i] = n.Rule
	}
	return out
}

// rekeySeq is where the rekey entry lands in these tests: the header of the
// first segment and one event come first, so the new chain starts at seq 4.
const rekeySeq = 3

// crashAt runs Rekey on a log with two events and stops it after step, as
// a crash there would, leaving the files as they are.
func (l *rekeyLog) crashAt(step int) {
	l.t.Helper()
	s, _ := l.open()
	l.events(s, 2)
	store.SetRekeyStep(func(n int) error {
		if n == step {
			return errCrash
		}
		return nil
	})
	err := s.Rekey(store.OfferNext(s, l.next))
	store.SetRekeyStep(nil)
	if !errors.Is(err, errCrash) {
		l.t.Fatalf("Rekey: %v", err)
	}
	store.Crash(s)
}

func (l *rekeyLog) keyFile() seal.State {
	l.t.Helper()
	st, err := seal.LoadState(l.path(store.KeyFileName))
	if err != nil {
		l.t.Fatal(err)
	}
	return st
}

// TestRekeyCrashAfterEachStep stops Rekey after each of its four steps,
// reopens the log and appends to it.
func TestRekeyCrashAfterEachStep(t *testing.T) {
	cases := []struct {
		name string
		step int
		// oldChainAhead rewrites the key file as an older store left it,
		// advanced on the old chain past the rekey entry.
		oldChainAhead bool
		wantRule      string
		tookEffect    bool
	}{
		{name: "after the side file", step: 1, wantRule: store.RuleRekeyAbandoned},
		{name: "after the entry", step: 2, wantRule: store.RuleRekeyCompleted, tookEffect: true},
		{name: "after the entry, key file advanced on the old chain", step: 2, oldChainAhead: true, wantRule: store.RuleRekeyCompleted, tookEffect: true},
		{name: "after the key file", step: 3, wantRule: store.RuleRekeyCompleted, tookEffect: true},
		{name: "after the removal", step: 4, tookEffect: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := newRekeyLog(t)
			l.crashAt(c.step)
			if c.step == 2 {
				// The rekey entry's append leaves the key file alone, so it
				// cannot get ahead of the entry on disk.
				if st := l.keyFile(); st.Seq != rekeySeq || st.Key != seal.At(l.root, rekeySeq) {
					t.Fatalf("key file after the entry's append is at seq %d, want the old chain at %d", st.Seq, rekeySeq)
				}
			}
			if c.oldChainAhead {
				if err := seal.SaveState(l.path(store.KeyFileName), seal.State{Seq: rekeySeq + 1, Key: seal.At(l.root, rekeySeq+1)}); err != nil {
					t.Fatal(err)
				}
			}

			s, notes := l.open()
			noKeyIn(t, notes, l.root, l.next)
			want := []string{}
			if c.wantRule != "" {
				want = []string{c.wantRule}
			}
			if got := rules(notes); fmt.Sprint(got) != fmt.Sprint(want) {
				t.Fatalf("recovery notes %+v, want rules %v", notes, want)
			}
			if present(l.path(store.NextKeyFileName)) {
				t.Fatalf("%s left after recovery", store.NextKeyFileName)
			}
			l.events(s, 2)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			l.verifyOutcome(c.tookEffect)
		})
	}
}

// verifyOutcome checks the log with both keys and with the old one alone.
func (l *rekeyLog) verifyOutcome(tookEffect bool) {
	l.t.Helper()
	if rep := l.verify(l.root, l.next); !rep.OK() || rep.MACUncheckedFrom != 0 {
		l.t.Fatalf("verify with both keys: %+v", rep)
	}
	old := l.verify(l.root)
	if tookEffect {
		if old.MACUncheckedFrom != rekeySeq+1 || old.BadMACCount != 0 || len(old.Rekeys) != 1 || old.Rekeys[0] != rekeySeq {
			l.t.Fatalf("verify with the old key: %+v", old)
		}
	} else if !old.OK() || len(old.Rekeys) != 0 {
		l.t.Fatalf("verify with the old key after an abandoned rekey: %+v", old)
	}
}

func present(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// TestRekeyUnfinishedIsRetried injects a failure into step 3 or step 4.
// The new chain is in force, Rekey says the side file is still there, a
// second rekey is refused, recording goes on, and the side file goes on
// the first append after the backoff, or on Close.
func TestRekeyUnfinishedIsRetried(t *testing.T) {
	for _, step := range []string{"key file", "removal"} {
		for _, how := range []string{"append", "close"} {
			t.Run(step+" then "+how, func(t *testing.T) {
				if step == "removal" && os.Geteuid() == 0 {
					t.Skip("running as root: root removes files from a read-only directory")
				}
				l := newRekeyLog(t)
				s, _ := l.open()
				clock := time.Now()
				store.SetMono(s, func() time.Time { return clock })
				failing := true
				switch step {
				case "key file":
					store.SetDatasync(s, func(f *os.File) error {
						if failing && filepath.Base(f.Name()) == store.KeyFileName {
							return errors.New("injected: input/output error")
						}
						return nil
					})
				}
				l.events(s, 2)
				if step == "removal" {
					// The side file is made first; then the directory turns
					// read-only, so only its removal fails.
					store.SetRekeyStep(func(n int) error {
						if n == 1 {
							chmod(t, l.dir, 0o500)
						}
						return nil
					})
					t.Cleanup(func() { _ = os.Chmod(l.dir, 0o750) })
				}
				err := s.Rekey(store.OfferNext(s, l.next))
				store.SetRekeyStep(nil)
				if !errors.Is(err, store.ErrRekeyUnfinished) || errors.Is(err, store.ErrRekeyNotStarted) {
					t.Fatalf("Rekey: %v", err)
				}
				if strings.Contains(err.Error(), hex.EncodeToString(l.next[:])) {
					t.Fatal("the error holds the key")
				}
				if !present(l.path(store.NextKeyFileName)) {
					t.Fatal("the side file is gone although its removal failed")
				}
				if err := s.Rekey(store.OfferNext(s, key(0x44))); !errors.Is(err, store.ErrRekeyNotStarted) {
					t.Fatalf("a second rekey with the first unfinished: %v", err)
				}
				l.events(s, 1)
				if !present(l.path(store.NextKeyFileName)) {
					t.Fatal("retried before the backoff")
				}
				failing = false
				if err := os.Chmod(l.dir, 0o750); err != nil {
					t.Fatal(err)
				}
				switch how {
				case "append":
					clock = clock.Add(2 * time.Second)
					l.events(s, 1)
					if present(l.path(store.NextKeyFileName)) {
						t.Fatal("the side file is still there after a due retry")
					}
					if err := s.Close(); err != nil {
						t.Fatal(err)
					}
				case "close":
					if err := s.Close(); err != nil {
						t.Fatal(err)
					}
					if present(l.path(store.NextKeyFileName)) {
						t.Fatal("Close did not finish the rekey")
					}
				}
				// The new chain's header and one event came after the rekey,
				// and the append case adds one.
				after := uint64(2)
				switch {
				case how == "append":
					after = 3
				case step == "removal":
					// The directory took no new segment while it was
					// read-only, and nothing was appended after that: the
					// chain's own segment is still owed, and only the
					// event came after the rekey.
					after = 1
				}
				if st := l.keyFile(); st.Seq != rekeySeq+1+after || st.Key != seal.At(l.next, 1+after) {
					t.Fatalf("key file at seq %d after the retry, want the new chain at %d", st.Seq, rekeySeq+1+after)
				}
				_, notes := l.open()
				if len(notes) != 0 {
					t.Fatalf("recovery notes after a finished rekey: %+v", notes)
				}
				l.verifyOutcome(true)
			})
		}
	}
}

// TestRekeySideFileRecovery plants side files Rekey would not leave, and
// side files a crash leaves. Open never fails or blocks on them.
func TestRekeySideFileRecovery(t *testing.T) {
	const left = "; it was left in place for inspection and the current key stays in force"
	missing := fmt.Sprintf("a rekey entry is on record at seq %d but its key file is missing: the rekey did not take effect and the previous key seals the entries after it; a key orangebox rekey printed for it verifies nothing, so run orangebox rekey again", rekeySeq)
	cases := map[string]struct {
		// crashStep is the step of a rekey that stopped before the side
		// file was planted; 0 means a log with two events and no rekey.
		crashStep int
		plant     func(t *testing.T, l *rekeyLog)
		want      []store.RecoveryNote
		// kept is whether the side file must still be there after Open.
		kept bool
	}{
		"wrong mode": {
			plant: func(t *testing.T, l *rekeyLog) {
				l.save(seal.State{Seq: 9, Key: l.next})
				chmod(t, l.path(store.NextKeyFileName), 0o644)
			},
			want: []store.RecoveryNote{{Rule: store.RuleRekeyIncomplete, Message: store.NextKeyFileName + " was found but it has mode 0644, not 0600" + left}},
			kept: true,
		},
		"wrong owner": {
			plant: func(t *testing.T, l *rekeyLog) {
				l.save(seal.State{Seq: 9, Key: l.next})
				store.SetProcessUID(func() int { return os.Geteuid() + 1 })
				t.Cleanup(func() { store.SetProcessUID(os.Geteuid) })
			},
			want: []store.RecoveryNote{{Rule: store.RuleRekeyIncomplete, Message: fmt.Sprintf("%s was found but it is not owned by uid %d%s", store.NextKeyFileName, os.Geteuid()+1, left)}},
			kept: true,
		},
		"symlink": {
			plant: func(t *testing.T, l *rekeyLog) {
				if err := os.Symlink(store.KeyFileName, l.path(store.NextKeyFileName)); err != nil {
					t.Fatal(err)
				}
			},
			want: []store.RecoveryNote{{Rule: store.RuleRekeyIncomplete, Message: store.NextKeyFileName + " was found but it is not a regular file" + left}},
			kept: true,
		},
		"directory": {
			plant: func(t *testing.T, l *rekeyLog) {
				if err := os.Mkdir(l.path(store.NextKeyFileName), 0o700); err != nil {
					t.Fatal(err)
				}
			},
			want: []store.RecoveryNote{{Rule: store.RuleRekeyIncomplete, Message: store.NextKeyFileName + " was found but it is not a regular file" + left}},
			kept: true,
		},
		"unreadable": {
			plant: func(t *testing.T, l *rekeyLog) {
				if os.Geteuid() == 0 {
					t.Skip("running as root: root opens a mode 000 file")
				}
				l.save(seal.State{Seq: 9, Key: l.next})
				chmod(t, l.path(store.NextKeyFileName), 0)
			},
			want: []store.RecoveryNote{{Rule: store.RuleRekeyIncomplete, Message: store.NextKeyFileName + " was found but it could not be opened (openat " + store.NextKeyFileName + ": permission denied)" + left}},
			kept: true,
		},
		"swapped for a FIFO after the lstat": {
			plant: func(t *testing.T, l *rekeyLog) {
				l.save(seal.State{Seq: 9, Key: l.next})
				store.SetNextKeyOpenHook(func() {
					tmp := l.path("fifo")
					if err := syscall.Mkfifo(tmp, 0o600); err != nil {
						t.Error(err)
					}
					if err := os.Rename(tmp, l.path(store.NextKeyFileName)); err != nil {
						t.Error(err)
					}
				})
				t.Cleanup(func() { store.SetNextKeyOpenHook(nil) })
			},
			want: []store.RecoveryNote{{Rule: store.RuleRekeyIncomplete, Message: store.NextKeyFileName + " was found but it changed while it was read" + left}},
			kept: true,
		},
		"empty, no rekey entry": {
			plant: func(t *testing.T, l *rekeyLog) { l.write(nil, 0o600) },
			want:  []store.RecoveryNote{abandoned},
		},
		"short, no rekey entry": {
			plant: func(t *testing.T, l *rekeyLog) { l.write([]byte("not a key"), 0o600) },
			want:  []store.RecoveryNote{abandoned},
		},
		"bad magic, no rekey entry": {
			plant: func(t *testing.T, l *rekeyLog) { l.write(make([]byte, 44), 0o600) },
			want:  []store.RecoveryNote{abandoned},
		},
		"stale seq, no rekey entry": {
			plant: func(t *testing.T, l *rekeyLog) { l.save(seal.State{Seq: 2, Key: l.next}) },
			want:  []store.RecoveryNote{abandoned},
		},
		"short, rekey entry on record": {
			crashStep: 2,
			plant:     func(t *testing.T, l *rekeyLog) { l.write([]byte("not a key"), 0o600) },
			want: []store.RecoveryNote{
				{Rule: store.RuleRekeyIncomplete, Message: fmt.Sprintf("%s was found but it is 9 bytes, not 44, and a rekey entry at seq %d is on record%s", store.NextKeyFileName, rekeySeq, left)},
				{Rule: store.RuleRekeyIncomplete, Message: missing, Ref: rekeySeq},
			},
			kept: true,
		},
		"seq other than the rekey entry's": {
			crashStep: 2,
			plant:     func(t *testing.T, l *rekeyLog) { l.save(seal.State{Seq: 9, Key: l.next}) },
			want: []store.RecoveryNote{
				{Rule: store.RuleRekeyIncomplete, Message: fmt.Sprintf("%s names seq 9 but the rekey entry on record is at seq %d%s", store.NextKeyFileName, rekeySeq, left)},
				{Rule: store.RuleRekeyIncomplete, Message: missing, Ref: rekeySeq},
			},
			kept: true,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			l := newRekeyLog(t)
			if c.crashStep != 0 {
				l.crashAt(c.crashStep)
				if err := os.Remove(l.path(store.NextKeyFileName)); err != nil {
					t.Fatal(err)
				}
			} else {
				s, _ := l.open()
				l.events(s, 2)
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
			}
			c.plant(t, l)

			done := make(chan struct{})
			var s *store.Store
			var notes []store.RecoveryNote
			go func() {
				defer close(done)
				var err error
				s, notes, err = store.Open(store.Options{Dir: l.dir, Now: func() time.Time { return l.now }})
				if err != nil {
					t.Error(err)
				}
			}()
			select {
			case <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("Open blocked on the side file")
			}
			if s == nil {
				t.FailNow()
			}
			noKeyIn(t, notes, l.root, l.next)
			var got []store.RecoveryNote
			for _, n := range notes {
				if n.Rule == store.RuleRekeyIncomplete || n.Rule == store.RuleRekeyAbandoned || n.Rule == store.RuleRekeyCompleted {
					got = append(got, n)
				}
			}
			if fmt.Sprint(got) != fmt.Sprint(c.want) {
				t.Fatalf("rekey notes\n%+v\nwant\n%+v", got, c.want)
			}
			if present(l.path(store.NextKeyFileName)) != c.kept {
				t.Fatalf("side file present %v, want %v", present(l.path(store.NextKeyFileName)), c.kept)
			}
			l.events(s, 1)
			if c.kept {
				if err := s.Rekey(store.OfferNext(s, key(0x33))); !errors.Is(err, store.ErrRekeyNotStarted) {
					t.Fatalf("Rekey over a side file that was left in place: %v", err)
				}
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

var abandoned = store.RecoveryNote{Rule: store.RuleRekeyAbandoned, Message: "a rekey was interrupted before its entry was written; the old key stays in force"}

func chmod(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// TestRekeyEntryWithoutItsKey is the state only tampering leaves: the
// rekey entry is on record, the key file is still the old chain's and the
// side file is gone. The store opens and records on with the old key, and
// verify shows that the rekey did not take effect.
func TestRekeyEntryWithoutItsKey(t *testing.T) {
	l := newRekeyLog(t)
	l.crashAt(2)
	if err := os.Remove(l.path(store.NextKeyFileName)); err != nil {
		t.Fatal(err)
	}
	s, notes := l.open()
	want := fmt.Sprintf("a rekey entry is on record at seq %d but its key file is missing: the rekey did not take effect and the previous key seals the entries after it; a key orangebox rekey printed for it verifies nothing, so run orangebox rekey again", rekeySeq)
	found := false
	for _, n := range notes {
		if n.Rule == store.RuleRekeyIncomplete && n.Message == want {
			found = true
		}
	}
	if !found {
		t.Fatalf("recovery notes %+v lack %q", notes, want)
	}
	// The start left a segment header after the rekey entry, which says
	// the first chain is still the one in force.
	if seq, _, _ := s.Last(); seq != rekeySeq+1 {
		t.Fatalf("the log ends at seq %d after the start, want the header at %d", seq, rekeySeq+1)
	}
	l.events(s, 2)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	// The old key, ratcheted on, verifies the entries after the rekey, and
	// the report says the rekey did not take effect, which orangebox verify
	// never lets pass. The lost key verifies nothing.
	for _, roots := range [][]seal.Key{{l.root, l.next}, {l.root}} {
		rep := l.verify(roots...)
		want := []verify.KeyChain{{Start: 1, End: rekeySeq, State: verify.ChainVerified}, {Start: rekeySeq + 1, End: rekeySeq + 3, State: verify.ChainContinued}}
		if !rep.OK() || rep.MACUncheckedFrom != 0 || rep.RekeyNotInEffect != rekeySeq || len(rep.UnusedRoots) != len(roots)-1 ||
			fmt.Sprint(rep.KeyChains) != fmt.Sprint(want) {
			t.Fatalf("verify with %d keys: %+v", len(roots), rep)
		}
	}
}

// TestRekeyEarlyFailuresAreNotStarted: whatever fails before the rekey
// entry is written leaves no side file and says the rekey did not start.
func TestRekeyEarlyFailuresAreNotStarted(t *testing.T) {
	l := newRekeyLog(t)
	s, _ := l.open()
	l.events(s, 1)
	if os.Geteuid() != 0 {
		// The next day needs a new segment, which a read-only directory
		// refuses.
		chmod(t, l.dir, 0o500)
		l.now = l.now.Add(24 * time.Hour)
		err := s.Rekey(store.OfferNext(s, l.next))
		chmod(t, l.dir, 0o750)
		if !errors.Is(err, store.ErrRekeyNotStarted) {
			t.Fatalf("Rekey with a failed rotation: %v", err)
		}
		if present(l.path(store.NextKeyFileName)) {
			t.Fatal("side file left by a rekey that did not start")
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Rekey(store.OfferNext(s, l.next)); !errors.Is(err, store.ErrRekeyNotStarted) {
		t.Fatalf("Rekey on a closed store: %v", err)
	}
}

// TestSegmentReadersRefuseWhatIsNotARegularFile: a FIFO or a link renamed
// over a segment is an error for the readers, never a blocked open.
func TestSegmentReadersRefuseWhatIsNotARegularFile(t *testing.T) {
	for _, kind := range []string{"fifo", "symlink"} {
		t.Run(kind, func(t *testing.T) {
			l := newRekeyLog(t)
			s, _ := l.open()
			l.events(s, 2)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			segs, err := store.ListSegments(l.dir)
			if err != nil || len(segs) != 1 {
				t.Fatalf("segments %v %v", segs, err)
			}
			name := segs[0].Name
			tmp := l.path("tmp")
			switch kind {
			case "fifo":
				err = syscall.Mkfifo(tmp, 0o600)
			case "symlink":
				err = os.Symlink(store.KeyFileName, tmp)
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(tmp, l.path(name)); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				_, err := store.ReadSegment(l.dir, name, store.SegmentPos{}, func(store.Record, error) bool { return true })
				done <- err
			}()
			select {
			case err := <-done:
				if err == nil || !strings.Contains(err.Error(), name+" is not a regular file") {
					t.Fatalf("ReadSegment: %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("ReadSegment blocked")
			}
		})
	}
}

func (l *rekeyLog) write(data []byte, mode os.FileMode) {
	l.t.Helper()
	if err := os.WriteFile(l.path(store.NextKeyFileName), data, mode); err != nil {
		l.t.Fatal(err)
	}
}

func (l *rekeyLog) save(st seal.State) {
	l.t.Helper()
	if err := seal.SaveState(l.path(store.NextKeyFileName), st); err != nil {
		l.t.Fatal(err)
	}
}

// TestNoRootKeyOnDiskAtAnyStepOfARekey: whichever step of the switch a
// crash stops, and after the start that repairs it, the files hold neither
// the new chain's root key nor its tag key, nor those of the first chain.
// The store is only ever given the seal start state and the tag.
func TestNoRootKeyOnDiskAtAnyStepOfARekey(t *testing.T) {
	for step := 1; step <= 4; step++ {
		t.Run(fmt.Sprintf("step %d", step), func(t *testing.T) {
			l := newRekeyLog(t)
			secrets := append(leaktest.Of("first", l.root), leaktest.Of("new", l.next)...)
			check := func(when string) {
				t.Helper()
				found, err := leaktest.InDir(l.dir, secrets...)
				if err != nil || len(found) > 0 {
					t.Fatalf("%s: %v\n%s", when, err, strings.Join(found, "\n"))
				}
			}
			check("after init")
			l.crashAt(step)
			check("after the crash")
			s, notes := l.open()
			noKeyIn(t, notes, l.root, l.next, seal.TagKey(l.root), seal.TagKey(l.next))
			check("after the start that followed")
			l.events(s, 2)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			check("after the log went on")
			// Once the log has gone on, no file holds a chain's seal start
			// state either.
			for _, state := range []seal.Key{seal.Start(l.root), seal.Start(l.next)} {
				ents, err := os.ReadDir(l.dir)
				if err != nil {
					t.Fatal(err)
				}
				for _, ent := range ents {
					data, err := os.ReadFile(l.path(ent.Name()))
					if err != nil {
						t.Fatal(err)
					}
					if bytes.Contains(data, state[:]) {
						t.Fatalf("%s holds a seal start state after the log went on", ent.Name())
					}
				}
			}
		})
	}
}

// snapshot is the names and sizes of the files of dir.
func snapshot(t *testing.T, dir string) map[string]int64 {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int64{}
	for _, ent := range ents {
		fi, err := ent.Info()
		if err != nil {
			t.Fatal(err)
		}
		out[ent.Name()] = fi.Size()
	}
	return out
}

// TestFailingOpenWritesNoHeader: a start on a log that ends with a rekey
// entry writes the new chain's header at once. A start that fails does
// not: the log is as it was, and the start after it writes the header.
func TestFailingOpenWritesNoHeader(t *testing.T) {
	l := newRekeyLog(t)
	l.crashAt(2)
	before, err := store.ListSegments(l.dir)
	if err != nil || len(before) != 1 {
		t.Fatalf("segments after the crash: %v %v", before, err)
	}
	size := snapshot(t, l.dir)[before[0].Name]

	boom := errors.New("injected: the start fails")
	store.SetRecoverFault(func() error { return boom })
	_, _, err = store.Open(store.Options{Dir: l.dir, Now: func() time.Time { return l.now }})
	store.SetRecoverFault(nil)
	if !errors.Is(err, boom) {
		t.Fatalf("Open: %v", err)
	}
	after := snapshot(t, l.dir)
	if segs, err := store.ListSegments(l.dir); err != nil || len(segs) != 1 || after[before[0].Name] != size {
		t.Fatalf("the failed start wrote to the log: %v %v, files %v", segs, err, after)
	}

	s, _ := l.open()
	segs, err := store.ListSegments(l.dir)
	if err != nil || len(segs) != 2 || segs[1].First != rekeySeq+1 {
		t.Fatalf("segments after a start that succeeds: %v %v", segs, err)
	}
	l.events(s, 1)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if rep := l.verify(l.root, l.next); !rep.OK() || len(rep.UnusedRoots) != 0 {
		t.Fatalf("verify: %+v", rep)
	}
}

// TestChainsBesideARunningStore: orangebox rekey reads the chains and the
// end of the log while the daemon writes. The newest segment may be empty,
// as it is for a moment at every rekey and rotation, or end in a line that
// is not whole yet. Neither is the end of the log, and neither gives seq 0.
func TestChainsBesideARunningStore(t *testing.T) {
	build := func(t *testing.T) (*rekeyLog, uint64) {
		t.Helper()
		l := newRekeyLog(t)
		s, _ := l.open()
		l.events(s, 3)
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		chains, last, err := store.Chains(l.dir)
		if err != nil || len(chains) != 1 || last != 3 {
			t.Fatalf("chains %+v, last seq %d, %v", chains, last, err)
		}
		return l, last
	}
	newest := func(t *testing.T, l *rekeyLog) string {
		t.Helper()
		segs, err := store.ListSegments(l.dir)
		if err != nil || len(segs) == 0 {
			t.Fatalf("segments: %v %v", segs, err)
		}
		return l.path(segs[len(segs)-1].Name)
	}
	t.Run("an empty newest segment", func(t *testing.T) {
		l, last := build(t)
		if err := os.WriteFile(l.path(fmt.Sprintf("20261219-%012d.jsonl", last+1)), nil, 0o640); err != nil {
			t.Fatal(err)
		}
		chains, got, err := store.Chains(l.dir)
		if err != nil || got != last || len(chains) != 1 {
			t.Fatalf("chains %+v, last seq %d, %v; want seq %d", chains, got, err, last)
		}
	})
	t.Run("a newest segment with only the start of a line", func(t *testing.T) {
		l, last := build(t)
		if err := os.WriteFile(l.path(fmt.Sprintf("20261219-%012d.jsonl", last+1)), []byte(`{"seq":4,"ts":"2026`), 0o640); err != nil {
			t.Fatal(err)
		}
		if _, got, err := store.Chains(l.dir); err != nil || got != last {
			t.Fatalf("last seq %d, %v; want seq %d", got, err, last)
		}
	})
	t.Run("a last line caught mid-write", func(t *testing.T) {
		l, last := build(t)
		f, err := os.OpenFile(newest(t, l), os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(`{"seq":4,"ts":"2026-12-19T10:00:0`); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		if _, got, err := store.Chains(l.dir); err != nil || got != last {
			t.Fatalf("last seq %d, %v; want seq %d", got, err, last)
		}
	})
	t.Run("a last complete line that is no entry", func(t *testing.T) {
		l, _ := build(t)
		f, err := os.OpenFile(newest(t, l), os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString("not an entry\n"); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		_, got, err := store.Chains(l.dir)
		if err == nil || got != 0 || !strings.Contains(err.Error(), "the last complete line of ") || !strings.Contains(err.Error(), "is not an entry") {
			t.Fatalf("last seq %d, %v; want an error", got, err)
		}
	})
	t.Run("a log without an entry", func(t *testing.T) {
		l := newRekeyLog(t)
		chains, got, err := store.Chains(l.dir)
		if err != nil || got != 0 || len(chains) != 1 {
			t.Fatalf("chains %+v, last seq %d, %v", chains, got, err)
		}
	})
}
