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

const (
	// DefaultHeartbeat is the daemon's heartbeat interval, used when
	// Options.Heartbeat is not set.
	DefaultHeartbeat = 60 * time.Second
	// DefaultMaxRatchet is used when Options.MaxRatchet is zero.
	DefaultMaxRatchet uint64 = 1 << 28
)

const (
	// maxListed caps Report.Breaks, Report.BadMACs and Report.ClockSteps so
	// a log of garbage cannot exhaust memory; the counts stay exact.
	maxListed = 1000
	// checkpointEvery is the initial spacing of saved ratchet keys, so an
	// entry whose seq goes backwards costs a bounded number of steps instead
	// of a walk from the root.
	checkpointEvery = 4096
	// maxCheckpoints bounds checkpoint memory; past it every other key is
	// dropped and the spacing doubles.
	maxCheckpoints = 1 << 16
	// maxJump bounds how far one entry may move the ratchet ahead of the
	// last checked entry. The store never skips more than a crash leaves
	// behind, so a longer jump is a forgery, rejected without ratcheting.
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
	// MaxRatchet caps the ratchet steps spent on seqs the log does not hold
	// in order: the start of a pruned history, later jumps ahead, and seqs
	// that go backwards. Consecutive entries cost nothing from it. An honest
	// log verifies when its history starts at or below MaxRatchet + 1 and the
	// seqs it skips (key-ahead recovery after a crash, garbled lines) fit in
	// what remains. A log that needs more fails, because anyone who can write
	// the log could otherwise make verification run for years.
	// DefaultMaxRatchet when zero.
	MaxRatchet uint64
}

// Gap is a pause of more than three heartbeats after the latest time seen so
// far. Clean means the entry before it is daemon_stop or suspend.
type Gap struct {
	AfterSeq uint64
	From, To time.Time
	Clean    bool
}

// ClockStep is a step back in time of more than three heartbeats between two
// consecutive entries: From is the time of the earlier entry, AfterSeq, and To
// the time of the entry after it. Gaps are measured from the latest time seen,
// so one entry with a far-future time, such as after a clock that stepped
// forward and was corrected, hides every gap from To until real time passes
// From. The step marks where that blind window starts.
type ClockStep struct {
	AfterSeq uint64
	From, To time.Time
}

// Break is one place where the hash chain does not hold. Seq is the entry
// that does not follow from the one before it; for a line that cannot be
// read it is the seq that should have come next. Seq is 0 when there is no
// usable seq: a second unreadable line in a row, or an entry with seq 0.
type Break struct {
	Seq    uint64
	Reason string
}

// Report is the result of Run.
//
// The flags and counts (ChainOK, BreakCount, MACOK, BadMACCount,
// SeqZeroEntries, ClockStepCount) are authoritative. A seq field is 0 when
// there is nothing to name: ChainBreakSeq is 0 when the first break has no
// usable seq (see Break). MACBadSeq is never 0 when BadMACCount is not,
// because entries with seq 0 are chain breaks and are not MAC-checked.
type Report struct {
	Entries         uint64 // readable entries, including those with seq 0
	FirstSeq        uint64 // where the history starts
	FirstTS, LastTS time.Time
	LastSeq         uint64
	LastAge         time.Duration // Now minus LastTS; negative when LastTS is in the future
	SeqZeroEntries  uint64

	ChainOK       bool
	ChainBreakSeq uint64 // the first break
	ChainBreak    string // its reason
	Breaks        []Break
	BreakCount    uint64

	MACChecked  bool
	MACOK       bool   // no MAC failed; meaningful only when MACChecked
	MACBadSeq   uint64 // the first entry whose MAC does not verify
	BadMACs     []uint64
	BadMACCount uint64
	// MACUncheckedFrom is the first seq whose MAC was not checked because
	// the log has more rekeys than Options.Roots supplied, or 0.
	MACUncheckedFrom uint64
	// MACBudgetExhaustedAt is the seq at which MaxRatchet ran out and MAC
	// checking stopped, or 0. MACBudgetReason explains it.
	MACBudgetExhaustedAt uint64
	MACBudgetReason      string

	Gaps []Gap
	// ClockSteps lists the backward steps of more than three heartbeats, the
	// first ones up to a limit, and ClockStepCount counts all of them. They
	// do not affect OK.
	ClockSteps     []ClockStep
	ClockStepCount uint64
	Rekeys         []uint64 // seqs of rekey entries
}

// OK reports whether the chain holds and, when MACs were checked, all of
// them verify within the MaxRatchet budget.
func (r Report) OK() bool {
	return r.ChainOK && (!r.MACChecked || (r.MACOK && r.MACBudgetExhaustedAt == 0))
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
	budget := o.MaxRatchet
	if budget == 0 {
		budget = DefaultMaxRatchet
	}
	v := &verifier{maxPause: 3 * hb, r: Report{ChainOK: true}}
	if len(o.Roots) > 0 {
		v.mac = newMACChecker(o.Roots, budget)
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

	// linked is false before the first entry and after an unusable line,
	// where there is no previous entry to check prev and seq against.
	// skipped counts the unusable lines since the last usable entry, so the
	// seq after them can still be checked for missing entries.
	linked   bool
	havePrev bool
	prevSeq  uint64
	prevHash string
	skipped  uint64

	timed    bool
	maxTS    time.Time
	timeSeq  uint64
	timeKind entry.Kind
}

func (v *verifier) entry(rec store.Record) {
	b := rec.Body
	v.r.Entries++
	if b.Seq == 0 {
		v.r.SeqZeroEntries++
		v.chainBreak(0, fmt.Sprintf("an entry in %s has seq 0", rec.Segment))
		v.unusable()
		return
	}
	if v.r.FirstSeq == 0 {
		v.r.FirstSeq = b.Seq
	}
	v.r.LastSeq = b.Seq
	ts, tsErr := time.Parse(time.RFC3339Nano, b.TS)
	switch {
	case !rec.Line.HashOK():
		v.chainBreak(b.Seq, fmt.Sprintf("entry %d in %s does not match its hash", b.Seq, rec.Segment))
	case tsErr != nil:
		v.chainBreak(b.Seq, fmt.Sprintf("entry %d in %s has an invalid time %q", b.Seq, rec.Segment, b.TS))
	case v.linked && b.Seq != v.prevSeq+1:
		v.chainBreak(b.Seq, fmt.Sprintf("seq %d follows seq %d in %s", b.Seq, v.prevSeq, rec.Segment))
	case v.linked && b.Prev != v.prevHash:
		v.chainBreak(b.Seq, fmt.Sprintf("entry %d in %s does not link to entry %d", b.Seq, rec.Segment, v.prevSeq))
	case !v.linked && v.havePrev && b.Seq <= v.prevSeq:
		v.chainBreak(b.Seq, fmt.Sprintf("seq %d follows seq %d and %s in %s", b.Seq, v.prevSeq, unusableLines(v.skipped), rec.Segment))
	case !v.linked && v.havePrev && b.Seq-v.prevSeq-1 > v.skipped:
		v.chainBreak(b.Seq, fmt.Sprintf("seq %d follows seq %d and %s in %s: %s missing",
			b.Seq, v.prevSeq, unusableLines(v.skipped), rec.Segment, missingEntries(b.Seq-v.prevSeq-1-v.skipped)))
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
	v.linked, v.havePrev, v.prevSeq, v.prevHash, v.skipped = true, true, b.Seq, rec.Line.Hash, 0
}

func (v *verifier) unreadable(le *store.LineError) {
	if v.linked {
		v.chainBreak(v.prevSeq+1, fmt.Sprintf("%s line %d cannot be read after seq %d: %v", le.Segment, le.Line, v.prevSeq, le.Err))
	} else {
		v.chainBreak(0, fmt.Sprintf("%s line %d cannot be read: %v", le.Segment, le.Line, le.Err))
	}
	v.unusable()
}

func (v *verifier) unusable() {
	v.linked = false
	v.skipped++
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

// Gaps are measured from the latest time seen, so a clock that steps back
// and is then corrected does not look like lost time. The price is that a
// far-future entry hides gaps until real time passes it, which is why backward
// steps are reported as ClockSteps.
func (v *verifier) observeTime(b entry.Body, ts time.Time) {
	if v.timed && v.r.LastTS.Sub(ts) > v.maxPause {
		v.r.ClockStepCount++
		if len(v.r.ClockSteps) < maxListed {
			v.r.ClockSteps = append(v.r.ClockSteps, ClockStep{AfterSeq: v.timeSeq, From: v.r.LastTS, To: ts})
		}
	}
	switch {
	case !v.timed:
		v.r.FirstTS, v.maxTS = ts, ts
	case ts.Sub(v.maxTS) > v.maxPause:
		v.r.Gaps = append(v.r.Gaps, Gap{
			AfterSeq: v.timeSeq,
			From:     v.maxTS,
			To:       ts,
			Clean:    v.timeKind == entry.KindDaemonStop || v.timeKind == entry.KindSuspend,
		})
	}
	if ts.After(v.maxTS) {
		v.maxTS = ts
	}
	v.timed, v.timeSeq, v.timeKind = true, b.Seq, b.Kind
	v.r.LastTS = ts
}

func (v *verifier) checkMAC(rec store.Record) {
	if v.mac.exhausted || v.r.MACBudgetExhaustedAt != 0 {
		return
	}
	seq := rec.Body.Seq
	key, res := v.mac.keyFor(seq)
	switch {
	case res == keyOverBudget:
		v.r.MACBudgetExhaustedAt = seq
		v.r.MACBudgetReason = fmt.Sprintf(
			"the log claims an implausible sequence jump to seq %d, more than the MaxRatchet budget of %d ratchet steps allows; MACs from seq %d on were not checked",
			seq, v.mac.total, seq)
		return
	case res == keyImpossible || !rec.Line.MACOK(key):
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

type keyResult int

const (
	keyOK keyResult = iota
	keyImpossible
	keyOverBudget
)

type macChecker struct {
	roots     []seal.Key
	idx       int
	exhausted bool
	budget    uint64
	total     uint64

	base     uint64
	every    uint64
	maxMarks int
	marks    []seal.Key // marks[i] seals base + i*every
	cur      seal.Key
	curSeq   uint64
	next     uint64 // seq after the last entry checked, reachable without spending budget
	bounded  bool
}

func newMACChecker(roots []seal.Key, budget uint64) *macChecker {
	m := &macChecker{roots: roots, budget: budget, total: budget, maxMarks: maxCheckpoints}
	m.start(roots[0], 1, false)
	return m
}

// Only the first root may face a long first jump, from pruned history. After
// a rekey the store seals the next entry at exactly base, so maxJump applies
// from the start.
func (m *macChecker) start(root seal.Key, base uint64, bounded bool) {
	m.base, m.cur, m.curSeq, m.next, m.bounded = base, root, base, base, bounded
	m.every = checkpointEvery
	m.marks = append(m.marks[:0], root)
}

func (m *macChecker) keyFor(seq uint64) (seal.Key, keyResult) {
	if seq < m.base {
		return seal.Key{}, keyImpossible
	}
	if seq < m.curSeq {
		off := seq - m.base
		steps := off % m.every
		if !m.spend(steps) {
			return seal.Key{}, keyOverBudget
		}
		k := m.marks[off/m.every]
		for range steps {
			k = seal.Next(k)
		}
		return k, keyOK
	}
	if m.bounded && seq-m.curSeq > maxJump {
		return seal.Key{}, keyImpossible
	}
	if seq > m.next && !m.spend(seq-m.next) {
		return seal.Key{}, keyOverBudget
	}
	for m.curSeq < seq {
		m.cur = seal.Next(m.cur)
		m.curSeq++
		if (m.curSeq-m.base)%m.every == 0 {
			m.mark()
		}
	}
	m.bounded = true
	m.next = seq + 1
	return m.cur, keyOK
}

func (m *macChecker) spend(steps uint64) bool {
	if steps > m.budget {
		return false
	}
	m.budget -= steps
	return true
}

func (m *macChecker) mark() {
	m.marks = append(m.marks, m.cur)
	if len(m.marks) <= m.maxMarks {
		return
	}
	kept := m.marks[:0]
	for i := 0; i < len(m.marks); i += 2 {
		kept = append(kept, m.marks[i])
	}
	m.marks = kept
	m.every *= 2
}

func (m *macChecker) rekey(base uint64) bool {
	m.idx++
	if m.idx >= len(m.roots) {
		m.exhausted = true
		return false
	}
	m.start(m.roots[m.idx], base, true)
	return true
}

func unusableLines(n uint64) string {
	if n == 1 {
		return "1 unusable line"
	}
	return fmt.Sprintf("%d unusable lines", n)
}

func missingEntries(n uint64) string {
	if n == 1 {
		return "1 entry is"
	}
	return fmt.Sprintf("%d entries are", n)
}
