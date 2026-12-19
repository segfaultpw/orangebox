// Package verify checks an audit log written by store: the hash chain and
// seq continuity, which need no key, every entry's MAC when root keys are
// given, and the time gaps between entries.
package verify

import (
	"errors"
	"fmt"
	"time"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
)

// DefaultHeartbeat is the daemon's heartbeat interval, used when
// Options.Heartbeat is not set.
const DefaultHeartbeat = 60 * time.Second

const (
	// maxListed caps Report.Breaks and Report.BadMACs so a log of garbage
	// cannot exhaust memory; the counts stay exact.
	maxListed = 1000
	// checkpointEvery spaces the saved ratchet keys, so an entry whose seq
	// goes backwards costs at most this many steps instead of a walk from
	// the root.
	checkpointEvery = 4096
	// maxJump bounds how far one entry may move the ratchet ahead of the
	// last checked entry. The store never skips more than a crash leaves
	// behind, and an unbounded jump to a forged seq near 2^64 would stall
	// verification.
	maxJump = 1 << 24
)

// Options configures Run.
type Options struct {
	Dir string
	// Roots are the chain roots in order: the one from init, then one for
	// each rekey entry. With none, MACs are not checked.
	Roots     []seal.Key
	Heartbeat time.Duration    // DefaultHeartbeat when zero or negative
	Now       func() time.Time // time.Now when nil
}

// Gap is a pause of more than three heartbeats between consecutive entries.
// Clean means the entry before it is daemon_stop or suspend.
type Gap struct {
	AfterSeq uint64
	From, To time.Time
	Clean    bool
}

// Break is one place where the hash chain does not hold. Seq is the entry
// that does not follow from the one before it; for a line that cannot be
// read it is the seq that should have come next, or 0 when that is unknown.
type Break struct {
	Seq    uint64
	Reason string
}

// Report is the result of Run.
type Report struct {
	Entries         uint64 // readable entries
	FirstSeq        uint64 // where the history starts
	FirstTS, LastTS time.Time
	LastSeq         uint64
	LastAge         time.Duration // Now minus LastTS; negative when LastTS is in the future

	ChainOK       bool
	ChainBreakSeq uint64 // the first break
	ChainBreak    string // its reason
	Breaks        []Break
	BreakCount    uint64

	MACChecked  bool
	MACOK       bool   // meaningful only when MACChecked
	MACBadSeq   uint64 // the first entry whose MAC does not verify
	BadMACs     []uint64
	BadMACCount uint64
	// MACUncheckedFrom is the first seq whose MAC was not checked because
	// the log has more rekeys than Options.Roots supplied, or 0.
	MACUncheckedFrom uint64

	Gaps   []Gap
	Rekeys []uint64 // seqs of rekey entries
}

// OK reports whether the chain holds and, when MACs were checked, all of
// them verify.
func (r Report) OK() bool {
	return r.ChainOK && (!r.MACChecked || r.MACOK)
}

// Run verifies the log in o.Dir. Damage and tampering are described in the
// Report; an error means the log could not be read at all.
func Run(o Options) (Report, error) {
	if o.Dir == "" {
		return Report{}, errors.New("verify: no directory given")
	}
	hb := o.Heartbeat
	if hb <= 0 {
		hb = DefaultHeartbeat
	}
	now := o.Now
	if now == nil {
		now = time.Now
	}
	v := &verifier{maxPause: 3 * hb, r: Report{ChainOK: true}}
	if len(o.Roots) > 0 {
		v.mac = newMACChecker(o.Roots)
		v.r.MACChecked = true
	}
	for rec, err := range store.Read(o.Dir) {
		var le *store.LineError
		switch {
		case errors.As(err, &le):
			v.unreadable(le)
		case err != nil:
			return Report{}, fmt.Errorf("verify %s: %w", o.Dir, err)
		default:
			v.entry(rec)
		}
	}
	if v.r.MACChecked {
		v.r.MACOK = v.r.BadMACCount == 0
	}
	if v.timed {
		v.r.LastAge = now().Sub(v.r.LastTS)
	}
	return v.r, nil
}

type verifier struct {
	maxPause time.Duration
	r        Report
	mac      *macChecker

	// linked is false before the first entry and after an unreadable line,
	// where there is no previous entry to check against.
	linked   bool
	prevSeq  uint64
	prevHash string

	timed    bool
	timeSeq  uint64
	timeKind entry.Kind
}

func (v *verifier) entry(rec store.Record) {
	b := rec.Body
	v.r.Entries++
	if v.r.Entries == 1 {
		v.r.FirstSeq = b.Seq
	}
	v.r.LastSeq = b.Seq
	ts, tsErr := time.Parse(time.RFC3339Nano, b.TS)
	switch {
	case !rec.Line.HashOK():
		v.chainBreak(b.Seq, fmt.Sprintf("entry %d in %s does not match its hash", b.Seq, rec.Segment))
	case b.Seq == 0:
		v.chainBreak(0, fmt.Sprintf("an entry in %s has seq 0", rec.Segment))
	case tsErr != nil:
		v.chainBreak(b.Seq, fmt.Sprintf("entry %d in %s has an invalid time %q", b.Seq, rec.Segment, b.TS))
	case v.linked && b.Seq != v.prevSeq+1:
		v.chainBreak(b.Seq, fmt.Sprintf("seq %d follows seq %d in %s", b.Seq, v.prevSeq, rec.Segment))
	case v.linked && b.Prev != v.prevHash:
		v.chainBreak(b.Seq, fmt.Sprintf("entry %d in %s does not link to entry %d", b.Seq, rec.Segment, v.prevSeq))
	}
	if tsErr == nil {
		v.observeTime(b, ts)
	}
	if b.Kind == entry.KindRekey {
		v.r.Rekeys = append(v.r.Rekeys, b.Seq)
	}
	if v.mac != nil {
		v.checkMAC(rec)
	}
	v.linked, v.prevSeq, v.prevHash = true, b.Seq, rec.Line.Hash
}

func (v *verifier) unreadable(le *store.LineError) {
	if !v.linked {
		v.chainBreak(0, fmt.Sprintf("%s line %d cannot be read: %v", le.Segment, le.Line, le.Err))
		return
	}
	v.chainBreak(v.prevSeq+1, fmt.Sprintf("%s line %d cannot be read after seq %d: %v", le.Segment, le.Line, v.prevSeq, le.Err))
	v.linked = false
}

func (v *verifier) chainBreak(seq uint64, reason string) {
	if v.r.ChainOK {
		v.r.ChainOK, v.r.ChainBreakSeq, v.r.ChainBreak = false, seq, reason
	}
	v.r.BreakCount++
	if len(v.r.Breaks) < maxListed {
		v.r.Breaks = append(v.r.Breaks, Break{Seq: seq, Reason: reason})
	}
}

func (v *verifier) observeTime(b entry.Body, ts time.Time) {
	if !v.timed {
		v.r.FirstTS = ts
	} else if ts.Sub(v.r.LastTS) > v.maxPause {
		v.r.Gaps = append(v.r.Gaps, Gap{
			AfterSeq: v.timeSeq,
			From:     v.r.LastTS,
			To:       ts,
			Clean:    v.timeKind == entry.KindDaemonStop || v.timeKind == entry.KindSuspend,
		})
	}
	v.timed, v.timeSeq, v.timeKind = true, b.Seq, b.Kind
	v.r.LastTS = ts
}

func (v *verifier) checkMAC(rec store.Record) {
	if v.mac.exhausted {
		return
	}
	seq := rec.Body.Seq
	if key, ok := v.mac.keyFor(seq); !ok || !rec.Line.MACOK(key) {
		if v.r.BadMACCount == 0 {
			v.r.MACBadSeq = seq
		}
		v.r.BadMACCount++
		if len(v.r.BadMACs) < maxListed {
			v.r.BadMACs = append(v.r.BadMACs, seq)
		}
	}
	if rec.Body.Kind == entry.KindRekey && !v.mac.rekey(seq+1) {
		v.r.MACUncheckedFrom = seq + 1
	}
}

// macChecker derives the key each entry should be sealed with: the current
// root ratcheted from the seq it starts at.
type macChecker struct {
	roots     []seal.Key
	idx       int
	exhausted bool

	base    uint64     // the seq roots[idx] seals
	marks   []seal.Key // marks[i] seals base + i*checkpointEvery
	cur     seal.Key
	curSeq  uint64
	started bool
}

func newMACChecker(roots []seal.Key) *macChecker {
	m := &macChecker{roots: roots}
	m.start(roots[0], 1)
	return m
}

func (m *macChecker) start(root seal.Key, base uint64) {
	m.base, m.cur, m.curSeq, m.started = base, root, base, false
	m.marks = []seal.Key{root}
}

// keyFor returns the key for seq under the current root, or false when no
// entry the store wrote could hold seq: it lies before the root's first seq,
// or too far past the last checked entry. The first entry under a root may
// be any distance ahead, because history may have been pruned.
func (m *macChecker) keyFor(seq uint64) (seal.Key, bool) {
	if seq < m.base {
		return seal.Key{}, false
	}
	if seq < m.curSeq {
		off := seq - m.base
		k := m.marks[off/checkpointEvery]
		for range off % checkpointEvery {
			k = seal.Next(k)
		}
		return k, true
	}
	if m.started && seq-m.curSeq > maxJump {
		return seal.Key{}, false
	}
	m.started = true
	for m.curSeq < seq {
		m.cur = seal.Next(m.cur)
		m.curSeq++
		if (m.curSeq-m.base)%checkpointEvery == 0 {
			m.marks = append(m.marks, m.cur)
		}
	}
	return m.cur, true
}

// rekey moves to the next root, which seals base onward. It returns false
// when there is no next root.
func (m *macChecker) rekey(base uint64) bool {
	m.idx++
	if m.idx >= len(m.roots) {
		m.exhausted = true
		return false
	}
	m.start(m.roots[m.idx], base)
	return true
}
