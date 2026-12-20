package store_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
)

func (l *rekeyLog) segment() string {
	l.t.Helper()
	segs, err := store.ListSegments(l.dir)
	if err != nil || len(segs) != 1 {
		l.t.Fatalf("segments %v %v", segs, err)
	}
	return segs[0].Name
}

// TestOpenNeverFailsOnAnUnremovableSideFile: the side file cannot be
// removed, not by the running store and not by the next Open. Open still
// succeeds, says so in a critical note, and the store retries the removal
// on later appends as the running store does.
func TestOpenNeverFailsOnAnUnremovableSideFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root: root removes files from a read-only directory")
	}
	side := store.NextKeyFileName
	cases := map[string]struct {
		// arrange leaves a log with a side file in a read-only directory.
		arrange    func(t *testing.T, l *rekeyLog)
		wantNote   string
		wantDone   store.RecoveryNote
		tookEffect bool
	}{
		"the rekey took effect": {
			arrange: func(t *testing.T, l *rekeyLog) {
				s, _ := l.open()
				l.events(s, 2)
				store.SetRekeyStep(func(n int) error {
					if n == 1 {
						chmod(t, l.dir, 0o500)
					}
					return nil
				})
				err := s.Rekey(store.OfferNext(s, l.next))
				store.SetRekeyStep(nil)
				if !errors.Is(err, store.ErrRekeyUnfinished) {
					t.Fatalf("Rekey: %v", err)
				}
				l.events(s, 3)
				if err := s.Close(); !errors.Is(err, store.ErrRekeyUnfinished) {
					t.Fatalf("Close with the directory still read-only: %v", err)
				}
			},
			wantNote: fmt.Sprintf("a rekey was interrupted after its entry at seq %d was written; the new key seals the entries from seq %d, but %[3]s could not be removed (remove %[3]s: removeat %[3]s: permission denied); the daemon keeps retrying, and if this persists delete %[3]s in the state directory by hand: until it is gone, whoever can read it can derive every key of the new chain",
				rekeySeq, rekeySeq+1, side),
			wantDone:   store.RecoveryNote{Rule: store.RuleRekeyCompleted, Message: "the rekey that was left unfinished is now complete: its entry is on disk, seal.key holds the new key and seal.key.next is removed; nothing is left to do by hand"},
			tookEffect: true,
		},
		"the rekey is abandoned": {
			arrange: func(t *testing.T, l *rekeyLog) {
				l.crashAt(1)
				chmod(t, l.dir, 0o500)
			},
			wantNote: fmt.Sprintf("a rekey was interrupted before its entry was written; the old key stays in force, but %[1]s could not be removed (remove %[1]s: removeat %[1]s: permission denied); the daemon keeps retrying, and if this persists delete %[1]s in the state directory by hand",
				side),
			wantDone: store.RecoveryNote{Rule: store.RuleRekeyAbandoned, Message: "seal.key.next, left by a rekey that was interrupted before its entry was written, is now removed; nothing is left to do by hand"},
		},
	}
	for name, c := range cases {
		// The retry that removes the side file leaves the note that nothing
		// is left to do by hand, whether it is the first retry or a later one.
		for _, firstRetryFails := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, first retry fails %v", name, firstRetryFails), func(t *testing.T) {
				l := newRekeyLog(t)
				t.Cleanup(func() { _ = os.Chmod(l.dir, 0o750) })
				c.arrange(t, l)

				s, notes, err := store.Open(store.Options{Dir: l.dir, Now: func() time.Time { return l.now }})
				if err != nil {
					t.Fatalf("Open with a side file that cannot be removed: %v", err)
				}
				noKeyIn(t, notes, l.root, l.next)
				want := []store.RecoveryNote{{Rule: store.RuleRekeyIncomplete, Message: c.wantNote}}
				if fmt.Sprint(notes) != fmt.Sprint(want) {
					t.Fatalf("recovery notes\n%+v\nwant\n%+v", notes, want)
				}
				clock := time.Now().Add(time.Hour)
				store.SetMono(s, func() time.Time { return clock })
				if firstRetryFails {
					// The first append is a due retry that fails, and recording
					// goes on.
					l.events(s, 1)
					if !present(l.path(side)) || len(s.TakeNotes()) != 0 {
						t.Fatal("the side file went, or a note came, while the directory was read-only")
					}
					if err := s.Rekey(store.OfferNext(s, key(0x44))); !errors.Is(err, store.ErrRekeyNotStarted) {
						t.Fatalf("a rekey with the side file still there: %v", err)
					}
					chmod(t, l.dir, 0o750)
					l.events(s, 1)
					if !present(l.path(side)) {
						t.Fatal("retried before the backoff")
					}
					clock = clock.Add(time.Hour)
				} else {
					chmod(t, l.dir, 0o750)
				}
				l.events(s, 1)
				if present(l.path(side)) {
					t.Fatal("the side file is still there after a due retry in a writable directory")
				}
				if got := s.TakeNotes(); fmt.Sprint(got) != fmt.Sprint([]store.RecoveryNote{c.wantDone}) {
					t.Fatalf("notes after the retry %+v, want %+v", got, c.wantDone)
				}
				if got := s.TakeNotes(); len(got) != 0 {
					t.Fatalf("notes taken twice: %+v", got)
				}
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
				if _, notes := l.open(); len(notes) != 0 {
					t.Fatalf("recovery notes after the removal: %+v", notes)
				}
				l.verifyOutcome(c.tookEffect)
			})
		}
	}
}

// TestRekeyEntrySyncFailure: the sync of the rekey entry fails. The key
// file must not be switched while the entry may be lost, by Rekey or by a
// later append, so a crash leaves a state Open can finish or undo.
func TestRekeyEntrySyncFailure(t *testing.T) {
	arrange := func(t *testing.T) (*rekeyLog, *store.Store, *bool, *time.Time) {
		t.Helper()
		l := newRekeyLog(t)
		s, _ := l.open()
		clock := time.Now()
		store.SetMono(s, func() time.Time { return clock })
		failing := true
		store.SetDatasync(s, func(f *os.File) error {
			if failing && strings.HasSuffix(f.Name(), ".jsonl") {
				return errors.New("injected: input/output error")
			}
			return nil
		})
		l.events(s, 2)
		err := s.Rekey(store.OfferNext(s, l.next))
		if !errors.Is(err, store.ErrRekeyUnfinished) || !errors.Is(err, store.ErrRekeyEntryNotSynced) ||
			errors.Is(err, store.ErrRekeyNotStarted) || errors.Is(err, store.ErrRekeyKeyFileNotSwitched) {
			t.Fatalf("Rekey with a failing segment sync: %v", err)
		}
		if !strings.Contains(err.Error(), "the rekey entry was written but could not be synced to disk: injected") ||
			strings.Contains(err.Error(), "could not be removed") {
			t.Fatalf("Rekey error %q", err)
		}
		l.events(s, 1)
		if st := l.keyFile(); st.Seq != rekeySeq || st.Key != seal.At(l.root, rekeySeq) {
			t.Fatalf("key file at seq %d with the rekey entry not synced, want the old chain at %d", st.Seq, rekeySeq)
		}
		if !present(l.path(store.NextKeyFileName)) {
			t.Fatal("the side file is gone before the switch was finished")
		}
		if err := s.Rekey(store.OfferNext(s, key(0x44))); !errors.Is(err, store.ErrRekeyNotStarted) {
			t.Fatalf("a second rekey with the first unfinished: %v", err)
		}
		return l, s, &failing, &clock
	}

	t.Run("power loss takes the entry", func(t *testing.T) {
		l, s, _, _ := arrange(t)
		store.Crash(s)
		seg := l.path(l.segment())
		data, err := os.ReadFile(seg)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.SplitAfter(string(data), "\n")
		if err := os.WriteFile(seg, []byte(strings.Join(lines[:rekeySeq-1], "")), 0o640); err != nil {
			t.Fatal(err)
		}
		s, notes := l.open()
		if got := rules(notes); fmt.Sprint(got) != fmt.Sprint([]string{store.RuleRekeyAbandoned}) {
			t.Fatalf("recovery notes %+v, want the rekey abandoned and nothing else", notes)
		}
		l.events(s, 2)
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		l.verifyOutcome(false)
	})

	t.Run("crash with the entry on disk", func(t *testing.T) {
		l, s, _, _ := arrange(t)
		store.Crash(s)
		s, notes := l.open()
		if got := rules(notes); fmt.Sprint(got) != fmt.Sprint([]string{store.RuleRekeyCompleted, store.RuleKeyRecovered}) {
			t.Fatalf("recovery notes %+v, want the rekey completed and the key advanced over the entry after it", notes)
		}
		l.events(s, 1)
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		l.verifyOutcome(true)
	})

	t.Run("a later append finishes it", func(t *testing.T) {
		l, s, failing, clock := arrange(t)
		*failing = false
		*clock = clock.Add(2 * time.Second)
		l.events(s, 1)
		if present(l.path(store.NextKeyFileName)) {
			t.Fatal("the side file is still there after a due retry")
		}
		// An event came after the rekey entry while it was not on disk,
		// then, with the entry synced, the header of the new chain's own
		// segment and the second event.
		if st := l.keyFile(); st.Seq != rekeySeq+4 || st.Key != seal.At(l.next, 4) {
			t.Fatalf("key file at seq %d after the retry, want the new chain at %d", st.Seq, rekeySeq+4)
		}
		if segs, err := store.ListSegments(l.dir); err != nil || len(segs) != 2 || segs[1].First != rekeySeq+2 {
			t.Fatalf("segments %v %v, want the new chain's segment from seq %d", segs, err, rekeySeq+2)
		}
		got := s.TakeNotes()
		if len(got) != 1 || got[0].Rule != store.RuleRekeyCompleted {
			t.Fatalf("notes after the retry: %+v", got)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		l.verifyOutcome(true)
	})
}

// TestRekeyKeyFileFailureIsNamed: a failed switch of the key file is told
// apart from a failed removal.
func TestRekeyKeyFileFailureIsNamed(t *testing.T) {
	l := newRekeyLog(t)
	s, _ := l.open()
	store.SetDatasync(s, func(f *os.File) error {
		if filepath.Base(f.Name()) == store.KeyFileName {
			return errors.New("injected: input/output error")
		}
		return nil
	})
	l.events(s, 2)
	err := s.Rekey(store.OfferNext(s, l.next))
	if !errors.Is(err, store.ErrRekeyUnfinished) || !errors.Is(err, store.ErrRekeyKeyFileNotSwitched) || errors.Is(err, store.ErrRekeyEntryNotSynced) {
		t.Fatalf("Rekey with a failing key file sync: %v", err)
	}
	if strings.Contains(err.Error(), "could not be removed") {
		t.Fatalf("Rekey error blames the removal: %q", err)
	}
	store.Crash(s)
}

// TestSquattedSegmentName plants something at the name the next segment
// will get. Recording goes on in a segment of that name, the squatter is
// renamed aside without being followed or opened, and a note says so.
func TestSquattedSegmentName(t *testing.T) {
	plant := map[string]struct {
		make func(t *testing.T, l *rekeyLog, path string)
		what string
	}{
		"regular file": {
			make: func(t *testing.T, l *rekeyLog, path string) {
				if err := os.WriteFile(path, []byte("not a segment\n"), 0o640); err != nil {
					t.Fatal(err)
				}
			},
			what: "a file the log did not create",
		},
		"symlink": {
			make: func(t *testing.T, l *rekeyLog, path string) {
				if err := os.WriteFile(l.path("victim"), []byte("victim\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("victim", path); err != nil {
					t.Fatal(err)
				}
			},
			what: "a symbolic link",
		},
		"directory": {
			make: func(t *testing.T, l *rekeyLog, path string) {
				if err := os.Mkdir(path, 0o700); err != nil {
					t.Fatal(err)
				}
			},
			what: "a directory",
		},
		"fifo": {
			make: func(t *testing.T, l *rekeyLog, path string) {
				if err := syscall.Mkfifo(path, 0o600); err != nil {
					t.Fatal(err)
				}
			},
			what: "a FIFO",
		},
	}
	const nextDay = "20261220-000000000003.jsonl"
	for name, c := range plant {
		for _, how := range []string{"renamed aside", "rename fails"} {
			t.Run(name+", "+how, func(t *testing.T) {
				l := newRekeyLog(t)
				s, _ := l.open()
				l.events(s, 2)
				c.make(t, l, l.path(nextDay))
				before, err := os.Lstat(l.path(nextDay))
				if err != nil {
					t.Fatal(err)
				}
				if how == "rename fails" {
					t.Cleanup(store.SetDisplaceRename(func(*os.Root, string, string) error {
						return errors.New("injected: operation not permitted")
					}))
				}
				l.now = l.now.Add(24 * time.Hour)

				done := make(chan error, 1)
				go func() {
					var errs []error
					for range 2 {
						_, err := s.Append(store.Draft{Kind: entry.KindEvent, Norm: json.RawMessage(`{"n":9}`)})
						errs = append(errs, err)
					}
					done <- errors.Join(errs...)
				}()
				select {
				case err := <-done:
					if err != nil {
						t.Fatalf("Append with the next segment's name taken: %v", err)
					}
				case <-time.After(10 * time.Second):
					t.Fatal("Append blocked on the squatted name")
				}

				aside := fmt.Sprintf("%s.displaced-%d", nextDay, l.now.UnixNano())
				segment := nextDay
				want := fmt.Sprintf("%s was found at the name of the next segment, %s; it was renamed to %s and the log continues in a new %s", c.what, nextDay, aside, nextDay)
				moved := l.path(aside)
				if how == "rename fails" {
					segment = "20261220-0000000000003.jsonl"
					want = fmt.Sprintf("%s was found at the name of the next segment, %s, and could not be moved out of the way (injected: operation not permitted); the log continues in %s instead, and %s should be inspected and removed",
						c.what, nextDay, segment, nextDay)
					moved = l.path(nextDay)
				}
				notes := s.TakeNotes()
				if fmt.Sprint(notes) != fmt.Sprint([]store.RecoveryNote{{Rule: store.RuleLogCorrupt, Message: want}}) {
					t.Fatalf("notes\n%+v\nwant\n%s", notes, want)
				}
				after, err := os.Lstat(moved)
				if err != nil || !os.SameFile(before, after) {
					t.Fatalf("the squatter is not at %s as it was: %v", moved, err)
				}
				if name == "symlink" {
					if data, err := os.ReadFile(l.path("victim")); err != nil || string(data) != "victim\n" {
						t.Fatalf("the link's target changed: %q %v", data, err)
					}
				}
				fi, err := os.Lstat(l.path(segment))
				if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o640 {
					t.Fatalf("segment %s: %v %v", segment, fi, err)
				}
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
				// A header and the two events of the next day are in the
				// new segment, and the store opens on it again.
				s, opened := l.open()
				if name == "regular file" && how == "rename fails" {
					// The squatter is still a file with a segment's name,
					// which readers report.
					opened = nil
				}
				if len(opened) != 0 {
					t.Fatalf("recovery notes on the next start: %+v", opened)
				}
				l.events(s, 1)
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
				if name == "regular file" && how == "rename fails" {
					return
				}
				rep := l.verify(l.root)
				if !rep.OK() || rep.Entries != 6 || rep.LastSeq != 6 || rep.BadMACCount != 0 {
					t.Fatalf("verify: %+v", rep)
				}
			})
		}
	}
}

// TestOpenDoesNotWriteThroughASwappedSegment: the newest segment is
// replaced by a link, or a FIFO, after Open listed the directory. Open
// neither cuts nor appends to what it then finds there.
func TestOpenDoesNotWriteThroughASwappedSegment(t *testing.T) {
	for _, kind := range []string{"symlink", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			l := newRekeyLog(t)
			s, _ := l.open()
			l.events(s, 2)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			name := l.segment()
			// A file that ends in a torn line is what Open would cut.
			const victim = "first line\ntorn"
			if err := os.WriteFile(l.path("victim"), []byte(victim), 0o600); err != nil {
				t.Fatal(err)
			}
			swapped := false
			store.SetSegmentOpenHook(func(string) {
				if swapped {
					return
				}
				swapped = true
				tmp := l.path("tmp")
				var err error
				if kind == "fifo" {
					err = syscall.Mkfifo(tmp, 0o600)
				} else {
					err = os.Symlink("victim", tmp)
				}
				if err != nil {
					t.Error(err)
				}
				if err := os.Rename(tmp, l.path(name)); err != nil {
					t.Error(err)
				}
			})
			t.Cleanup(func() { store.SetSegmentOpenHook(nil) })

			type result struct {
				s   *store.Store
				err error
			}
			done := make(chan result, 1)
			go func() {
				s, _, err := store.Open(store.Options{Dir: l.dir, Now: func() time.Time { return l.now }})
				done <- result{s, err}
			}()
			var res result
			select {
			case res = <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("Open blocked on the swapped segment")
			}
			if !swapped {
				t.Fatal("the hook did not run")
			}
			if data, err := os.ReadFile(l.path("victim")); err != nil || string(data) != victim {
				t.Fatalf("the victim was written to: %q %v", data, err)
			}
			if res.err == nil {
				_ = res.s.Close()
				t.Fatal("Open succeeded on a segment that was swapped under it")
			}
			if !strings.Contains(res.err.Error(), name+" changed while it was opened") {
				t.Fatalf("Open: %v", res.err)
			}
		})
	}
}

// TestSegmentNameSquattedAgain: the name is taken again right after the
// squatter was renamed aside. Both are on record and the log goes on under
// the wider name.
func TestSegmentNameSquattedAgain(t *testing.T) {
	const nextDay = "20261220-000000000003.jsonl"
	l := newRekeyLog(t)
	s, _ := l.open()
	l.events(s, 2)
	if err := os.WriteFile(l.path(nextDay), []byte("first\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.SetDisplaceRename(func(root *os.Root, from, to string) error {
		if err := root.Rename(from, to); err != nil {
			return err
		}
		return root.Mkdir(from, 0o700)
	}))
	l.now = l.now.Add(24 * time.Hour)
	l.events(s, 1)
	aside := fmt.Sprintf("%s.displaced-%d", nextDay, l.now.UnixNano())
	const wide = "20261220-0000000000003.jsonl"
	want := []store.RecoveryNote{
		{Rule: store.RuleLogCorrupt, Message: fmt.Sprintf("a file the log did not create was found at the name of the next segment, %s; it was renamed to %s and the log continues in a new %s", nextDay, aside, nextDay)},
		{Rule: store.RuleLogCorrupt, Message: fmt.Sprintf("a directory was found at the name of the next segment, %s, and could not be moved out of the way (the name was taken again after it was cleared); the log continues in %s instead, and %s should be inspected and removed", nextDay, wide, nextDay)},
	}
	if got := s.TakeNotes(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("notes\n%+v\nwant\n%+v", got, want)
	}
	if data, err := os.ReadFile(l.path(aside)); err != nil || string(data) != "first\n" {
		t.Fatalf("the first squatter at %s: %q %v", aside, data, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if rep := l.verify(l.root); !rep.OK() || rep.LastSeq != 4 || rep.MACUncheckedFrom != 0 {
		t.Fatalf("verify: %+v", rep)
	}
}

// TestDisplaceNeverReplaces: the name a squatter is moved to may be taken
// between the choice of the name and the rename. What is there is not
// replaced, and the squatter goes to the next free name.
func TestDisplaceNeverReplaces(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	for name, data := range map[string]string{"from": "squatter", "to": "planted"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.DisplaceRename(root, "from", "to"); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("rename onto a name that is taken: %v", err)
	}
	for name, want := range map[string]string{"from": "squatter", "to": "planted"} {
		if data, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(data) != want {
			t.Fatalf("%s holds %q after the refused rename: %v", name, data, err)
		}
	}
	if err := store.DisplaceRename(root, "from", "free"); err != nil {
		t.Fatal(err)
	}

	// Through the store: the first name is planted in the window after the
	// store found it free.
	const nextDay = "20261220-000000000003.jsonl"
	l := newRekeyLog(t)
	s, _ := l.open()
	l.events(s, 2)
	if err := os.WriteFile(l.path(nextDay), []byte("squatter\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	l.now = l.now.Add(24 * time.Hour)
	first := fmt.Sprintf("%s.displaced-%d", nextDay, l.now.UnixNano())
	second := fmt.Sprintf("%s.displaced-%d", nextDay, l.now.UnixNano()+1)
	planted := false
	t.Cleanup(store.SetDisplaceRename(func(root *os.Root, from, to string) error {
		if !planted {
			planted = true
			if err := os.WriteFile(l.path(first), []byte("planted\n"), 0o600); err != nil {
				t.Error(err)
			}
		}
		return store.DefaultDisplaceRename(root, from, to)
	}))
	l.events(s, 1)
	if data, err := os.ReadFile(l.path(first)); err != nil || string(data) != "planted\n" {
		t.Fatalf("what was planted at %s: %q %v", first, data, err)
	}
	if data, err := os.ReadFile(l.path(second)); err != nil || string(data) != "squatter\n" {
		t.Fatalf("the squatter at %s: %q %v", second, data, err)
	}
	notes := s.TakeNotes()
	if len(notes) != 1 || !strings.Contains(notes[0].Message, "it was renamed to "+second+" and") {
		t.Fatalf("notes %+v", notes)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
}
