package store_test

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/entry"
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
	if err := seal.SaveState(l.path(store.KeyFileName), seal.State{Seq: 1, Key: l.root}); err != nil {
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

func (l *rekeyLog) events(s *store.Store, n int) {
	l.t.Helper()
	for i := range n {
		if _, err := s.Append(store.Draft{Kind: entry.KindEvent, Norm: json.RawMessage(fmt.Sprintf(`{"n":%d}`, i))}); err != nil {
			l.t.Fatal(err)
		}
	}
}

func (l *rekeyLog) verify(roots ...seal.Key) verify.Report {
	l.t.Helper()
	rep, err := verify.Run(verify.Options{Dir: l.dir, Roots: roots, Now: func() time.Time { return l.now }})
	if err != nil {
		l.t.Fatal(err)
	}
	return rep
}

func noKeyIn(t *testing.T, notes []store.RecoveryNote, keys ...seal.Key) {
	t.Helper()
	for _, n := range notes {
		for _, k := range keys {
			if strings.Contains(n.Message, hex.EncodeToString(k[:])) || strings.Contains(n.Message, seal.EncodeRoot(k)) {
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

// TestRekeyCrashAfterEachStep stops Rekey after each of its four steps,
// as a crash there would, reopens the log and appends to it. Two events
// come before the rekey, so its entry is seq 3 and the new chain starts at
// seq 4.
func TestRekeyCrashAfterEachStep(t *testing.T) {
	const rekeySeq = 3
	cases := []struct {
		name string
		step int
		// keyFileBehind rewrites the key file as it was before the rekey
		// entry: the write of the old chain's next state did not reach the
		// disk.
		keyFileBehind bool
		wantRule      string
		tookEffect    bool
	}{
		{name: "after the side file", step: 1, wantRule: store.RuleRekeyAbandoned},
		{name: "after the entry", step: 2, wantRule: store.RuleRekeyCompleted, tookEffect: true},
		{name: "after the entry, key file write lost", step: 2, keyFileBehind: true, wantRule: store.RuleRekeyCompleted, tookEffect: true},
		{name: "after the key file", step: 3, wantRule: store.RuleRekeyCompleted, tookEffect: true},
		{name: "after the removal", step: 4, tookEffect: true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := newRekeyLog(t)
			s, _ := l.open()
			l.events(s, 2)
			store.SetRekeyStep(func(step int) error {
				if step == c.step {
					return errCrash
				}
				return nil
			})
			err := s.Rekey(l.next)
			store.SetRekeyStep(nil)
			if !errors.Is(err, errCrash) {
				t.Fatalf("Rekey: %v", err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if c.keyFileBehind {
				if err := seal.SaveState(l.path(store.KeyFileName), seal.State{Seq: rekeySeq, Key: seal.At(l.root, rekeySeq)}); err != nil {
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
			if _, err := os.Lstat(l.path(store.NextKeyFileName)); !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("%s left after recovery: %v", store.NextKeyFileName, err)
			}
			l.events(s, 2)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}

			if rep := l.verify(l.root, l.next); !rep.OK() || rep.MACUncheckedFrom != 0 {
				t.Fatalf("verify with both keys: %+v", rep)
			}
			old := l.verify(l.root)
			if c.tookEffect {
				if old.MACUncheckedFrom != rekeySeq+1 || old.BadMACCount != 0 || len(old.Rekeys) != 1 || old.Rekeys[0] != rekeySeq {
					t.Fatalf("verify with the old key: %+v", old)
				}
			} else if !old.OK() || len(old.Rekeys) != 0 {
				t.Fatalf("verify with the old key after an abandoned rekey: %+v", old)
			}
		})
	}
}

// TestRekeyRecoveryWithAnUnusableSideFile plants a side file Rekey did not
// write next to a log that rekeyed cleanly. It is reported and left alone,
// and a later rekey refuses to start over it; a side file whose seq names
// no rekey entry is a rekey that never wrote one, and is undone.
func TestRekeyRecoveryWithAnUnusableSideFile(t *testing.T) {
	cases := map[string]struct {
		plant func(l *rekeyLog)
		why   string
	}{
		"malformed": {
			plant: func(l *rekeyLog) { l.write([]byte("not a key"), 0o600) },
			why:   "it is 9 bytes, not 44",
		},
		"bad magic": {
			plant: func(l *rekeyLog) { l.write(make([]byte, 44), 0o600) },
			why:   "it is not a valid key file",
		},
		"wrong mode": {
			plant: func(l *rekeyLog) {
				l.save(seal.State{Seq: 4, Key: l.next})
				if err := os.Chmod(l.path(store.NextKeyFileName), 0o644); err != nil {
					l.t.Fatal(err)
				}
			},
			why: "it has mode 0644, not 0600",
		},
		"wrong owner": {
			plant: func(l *rekeyLog) {
				l.save(seal.State{Seq: 4, Key: l.next})
				store.SetProcessUID(func() int { return os.Geteuid() + 1 })
				l.t.Cleanup(func() { store.SetProcessUID(os.Geteuid) })
			},
			why: fmt.Sprintf("it is not owned by uid %d", os.Geteuid()+1),
		},
		"symlink": {
			plant: func(l *rekeyLog) {
				if err := os.Symlink(store.KeyFileName, l.path(store.NextKeyFileName)); err != nil {
					l.t.Fatal(err)
				}
			},
			why: "it is not a regular file",
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			l := newRekeyLog(t)
			s, _ := l.open()
			l.events(s, 2)
			if err := s.Rekey(l.next); err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			c.plant(l)
			before, err := os.Lstat(l.path(store.NextKeyFileName))
			if err != nil {
				t.Fatal(err)
			}

			s, notes := l.open()
			noKeyIn(t, notes, l.root, l.next)
			wantMsg := store.NextKeyFileName + " was found but " + c.why + "; it was left in place for inspection and the current key stays in force"
			if len(notes) != 1 || notes[0].Rule != store.RuleRekeyIncomplete || notes[0].Message != wantMsg {
				t.Fatalf("recovery notes %+v, want %q", notes, wantMsg)
			}
			after, err := os.Lstat(l.path(store.NextKeyFileName))
			if err != nil || !os.SameFile(before, after) {
				t.Fatalf("the side file was not left in place: %v", err)
			}
			l.events(s, 1)
			err = s.Rekey(key(0x33))
			if !errors.Is(err, store.ErrRekeyNotStarted) || !strings.Contains(err.Error(), store.NextKeyFileName+" is left from an interrupted rekey") {
				t.Fatalf("Rekey over the side file: %v", err)
			}
			l.events(s, 1)
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if rep := l.verify(l.root, l.next); !rep.OK() || len(rep.Rekeys) != 1 {
				t.Fatalf("verify: %+v", rep)
			}
		})
	}

	t.Run("stale seq", func(t *testing.T) {
		l := newRekeyLog(t)
		s, _ := l.open()
		l.events(s, 2)
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		l.save(seal.State{Seq: 2, Key: l.next})
		s, notes := l.open()
		if fmt.Sprint(rules(notes)) != fmt.Sprint([]string{store.RuleRekeyAbandoned}) {
			t.Fatalf("recovery notes %+v", notes)
		}
		if _, err := os.Lstat(l.path(store.NextKeyFileName)); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("side file left: %v", err)
		}
		l.events(s, 1)
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if rep := l.verify(l.root); !rep.OK() {
			t.Fatalf("verify with the old key: %+v", rep)
		}
	})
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
