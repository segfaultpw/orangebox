package cli

import (
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/event"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
)

// testLog writes a real sealed log in a temporary directory, with a clock
// the test moves.
type testLog struct {
	t      *testing.T
	dir    string
	root   seal.Key
	st     *store.Store
	now    time.Time
	segMax int64
}

var logStart = time.Date(2026, 12, 19, 14, 2, 11, 0, time.UTC)

func newTestLog(t *testing.T) *testLog {
	t.Helper()
	return newTestLogSized(t, 0)
}

// newTestLogSized rotates segments at segMax bytes; 0 keeps the default.
func newTestLogSized(t *testing.T, segMax int64) *testLog {
	t.Helper()
	l := &testLog{t: t, dir: t.TempDir(), now: logStart, segMax: segMax}
	l.root = seedKey(t, l.dir)
	l.open()
	t.Cleanup(l.close)
	return l
}

// seedKey writes a fresh key file to dir, as init does, and returns its
// root.
func seedKey(t *testing.T, dir string) seal.Key {
	t.Helper()
	root, err := seal.NewRoot()
	if err != nil {
		t.Fatal(err)
	}
	if err := seal.SaveState(filepath.Join(dir, store.KeyFileName), seal.State{Seq: 1, Key: root}); err != nil {
		t.Fatal(err)
	}
	return root
}

func (l *testLog) open() {
	l.t.Helper()
	st, _, err := store.Open(store.Options{Dir: l.dir, SegmentMaxBytes: l.segMax, Now: func() time.Time { return l.now }})
	if err != nil {
		l.t.Fatal(err)
	}
	l.st = st
}

func (l *testLog) close() {
	if l.st != nil {
		if err := l.st.Close(); err != nil {
			l.t.Error(err)
		}
		l.st = nil
	}
}

func (l *testLog) at(d time.Duration) *testLog {
	l.now = logStart.Add(d)
	return l
}

func (l *testLog) appendDraft(d store.Draft) uint64 {
	l.t.Helper()
	b, err := l.st.Append(d)
	if err != nil {
		l.t.Fatal(err)
	}
	return b.Seq
}

func (l *testLog) event(ev event.Event, raw string) uint64 {
	l.t.Helper()
	if ev.Harness == "" {
		ev.Harness = "claude-code"
	}
	norm, err := json.Marshal(ev)
	if err != nil {
		l.t.Fatal(err)
	}
	if raw == "" {
		raw = "{}"
	}
	return l.appendDraft(store.Draft{
		Kind:    entry.KindEvent,
		Peer:    &entry.Peer{UID: 1000, GID: 1000, PID: 4242},
		Harness: ev.Harness,
		Norm:    norm,
		Raw:     json.RawMessage(raw),
	})
}

func (l *testLog) finding(f detect.Finding) uint64 {
	l.t.Helper()
	data, err := json.Marshal(f)
	if err != nil {
		l.t.Fatal(err)
	}
	return l.appendDraft(store.Draft{Kind: entry.KindFinding, Data: data})
}

func (l *testLog) kind(k entry.Kind, data string) uint64 {
	l.t.Helper()
	d := store.Draft{Kind: k}
	if data != "" {
		d.Data = json.RawMessage(data)
	}
	return l.appendDraft(d)
}

func collect(t *testing.T, dir string, f Filter) []Row {
	t.Helper()
	var rows []Row
	for r, err := range Query(dir, f) {
		if err != nil {
			t.Fatalf("query: %v", err)
		}
		rows = append(rows, r)
	}
	return rows
}

func seqs(rows []Row) []uint64 {
	out := make([]uint64, len(rows))
	for i, r := range rows {
		out[i] = r.Event.Body.Seq
	}
	return out
}
