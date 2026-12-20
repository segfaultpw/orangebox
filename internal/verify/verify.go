// Package verify checks an audit log written by store: the hash chain and
// seq continuity, which need no key, every entry's MAC when root keys are
// given, and the time gaps between entries.
package verify

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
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
	// noteWindow is how many entries after a rekey entry are searched for
	// the finding in which orangeboxd records that the rekey did not take
	// effect. The daemon writes it at its next start, a few entries on.
	noteWindow = 16
	// maxHeaderRekeys bounds the rekey entries remembered between two
	// segment headers to check the later header against.
	maxHeaderRekeys = 1024
	// ruleRekeyRejected is the daemon's rule for a key it did not use. The
	// daemon package cannot be imported here: its tests use this package.
	ruleRekeyRejected = "rekey-rejected"
	// maxJump bounds how far one entry may move the ratchet ahead of the
	// last checked entry. The store never skips more than a crash leaves
	// behind, so a longer jump is a forgery, rejected without ratcheting.
	maxJump = 1 << 24
)

// Options configures Run.
type Options struct {
	Dir string
	// Roots are the chain roots, the one from init and one for each rekey,
	// in any order: each chain is matched to the root that verifies it. A
	// root that matches no chain is listed in Report.UnusedRoots, or in
	// Report.PrunedRoots when the log's first segment header accounts for
	// it. With none, MACs are not checked.
	Roots     []seal.Key
	Heartbeat time.Duration    // DefaultHeartbeat when zero or negative
	Now       func() time.Time // time.Now when nil
	// MaxRatchet caps the ratchet steps spent on seqs the log does not hold
	// in order: the start of a pruned history, later jumps ahead, and seqs
	// that go backwards. Consecutive entries cost nothing from it. An honest
	// log verifies when its history starts at most MaxRatchet entries into
	// the key chain its first segment header names, and the seqs it skips
	// (key-ahead recovery after a crash, garbled lines) fit in what remains.
	// Every root tried on a chain pays for its own steps, so a pruned log
	// whose first chain's root is given after others needs that distance
	// once for each root tried before it. A log that needs more fails,
	// because anyone who can write the log could otherwise make
	// verification run for years. DefaultMaxRatchet when zero.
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

// ChainState is what checking the MACs of one key chain came to.
type ChainState string

const (
	// ChainVerified: a supplied root verifies every entry of the chain.
	ChainVerified ChainState = "verified"
	// ChainBad: an entry does not verify under the chain's key.
	ChainBad ChainState = "bad"
	// ChainUnchecked: no supplied root verifies any entry of the chain.
	ChainUnchecked ChainState = "unchecked"
	// ChainContinued: the rekey before the chain did not take effect, and
	// the previous chain's key, ratcheted on, verifies every entry.
	ChainContinued ChainState = "continued"
)

// KeyChain is a run of entries sealed from one root: from the start of the
// log, or the entry after a rekey entry, up to the next rekey entry.
type KeyChain struct {
	// Start is the first seq of the chain: the seq after the rekey entry
	// before it, or for the first chain the first seq the log holds.
	Start uint64
	// End is the last entry checked in it.
	End   uint64
	State ChainState
	// BadSeq is the first entry that does not verify, when State is
	// ChainBad.
	BadSeq uint64
	// NotedSeq is the finding entry in which orangeboxd recorded that the
	// rekey before the chain did not take effect, or 0. It is looked for in
	// the noteWindow entries after the rekey entry. Whoever holds the
	// chain's current key can write such an entry, so it explains a
	// ChainContinued and never excuses it.
	NotedSeq uint64
}

// Report is the result of Run.
//
// The flags and counts (ChainOK, BreakCount, MACOK, BadMACCount,
// SeqZeroEntries, ClockStepCount, KeyChainCount, MACUncheckedFrom,
// RekeyNotInEffect, UnusedRoots, PrunedRoots) are authoritative. A seq field is 0 when
// there is nothing to name: ChainBreakSeq is 0 when the first break has no
// usable seq (see Break). MACBadSeq is never 0 when BadMACCount is not,
// because entries with seq 0 are chain breaks and are not MAC-checked.
type Report struct {
	Entries  uint64 // readable entries, including those with seq 0
	FirstSeq uint64 // where the history starts
	// FirstChainStart and FirstChainOrdinal are the key chain the history
	// starts in, as the segment header that is the first entry of a pruned
	// log names it: the first seq the chain's root sealed, and the number
	// of chains before it, whose entries are all pruned. They are 1 and 0
	// for a log that starts at seq 1, for one whose first header was
	// written before headers named their chain, and when that header is
	// not usable, which is a chain break.
	FirstChainStart   uint64
	FirstChainOrdinal uint64
	FirstTS, LastTS   time.Time
	LastSeq           uint64
	LastAge           time.Duration // Now minus LastTS; negative when LastTS is in the future
	SeqZeroEntries    uint64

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
	// MACUncheckedFrom is the start of the first chain that none of
	// Options.Roots verifies, or 0: its root was not given, or its entries
	// were rewritten from its start on, which looks the same. Only that
	// chain is unchecked: the chains after it are matched to the roots
	// again.
	MACUncheckedFrom uint64
	// KeyChains lists the key chains, the first ones up to a limit, and
	// KeyChainCount counts all of them. A chain is ChainBad exactly when
	// one of the BadMACs is in it.
	KeyChains     []KeyChain
	KeyChainCount uint64
	// UnusedRoots are the indexes in Options.Roots of the roots that verify
	// no chain, in the order given. Copies of a root that does are left
	// out.
	UnusedRoots []int
	// PrunedRoots are the roots that verify no chain and are taken for the
	// roots of chains that were pruned away, in place of UnusedRoots: every
	// chain the log holds verifies, the first segment header says
	// FirstChainOrdinal chains came before it, and no more distinct roots
	// than that are left over. A root carries no mark of the chain it
	// belongs to, so this is a count and not an identification: see OK.
	PrunedRoots []int
	// RekeyNotInEffect is the seq of the first rekey entry that did not
	// take effect (the chain after it is ChainContinued), or 0.
	RekeyNotInEffect uint64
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

// OK reports whether the chain holds and, when MACs were checked, every
// key chain verifies under one of the roots within the MaxRatchet budget:
// none is ChainBad and none is ChainUnchecked.
//
// OK is about the entries the log holds. A caller that was given every key
// of the log must also check UnusedRoots: a root that verifies nothing is
// what a log cut back to before that root's rekey leaves. PrunedRoots need
// no such check when every key of the log was given; a caller that holds
// fewer keys than the log had chains cannot tell a pruned chain's root from
// the root of a chain that was cut off the end. RekeyNotInEffect is for the
// caller to judge as well.
func (r Report) OK() bool {
	return r.ChainOK && (!r.MACChecked || (r.MACOK && r.MACUncheckedFrom == 0 && r.MACBudgetExhaustedAt == 0))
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
	v := &verifier{maxPause: 3 * hb, r: Report{ChainOK: true}, roots: o.Roots, budget: budget}
	v.r.MACChecked = len(o.Roots) > 0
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
		if v.mac != nil {
			v.mac.finish()
		} else {
			// A log with no usable entry has no chain for a root to verify.
			v.r.UnusedRoots = unusedRoots(o.Roots, nil)
		}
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
	// mac is made at the first usable entry, which tells where the first
	// chain starts.
	mac    *keyChains
	roots  []seal.Key
	budget uint64
	hdr    headerCheck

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
	first := v.r.FirstSeq == 0
	if first {
		v.r.FirstSeq = b.Seq
		v.start(rec)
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
	switch {
	case b.Kind == entry.KindRekey:
		v.r.Rekeys = append(v.r.Rekeys, b.Seq)
		v.hdr.rekey(b.Seq)
	case b.Kind == entry.KindSegmentHeader && !first:
		if problem := v.hdr.next(rec); problem != "" {
			v.chainBreak(b.Seq, problem)
		}
	}
	if v.mac != nil {
		v.mac.entry(rec, first)
	}
	v.linked, v.havePrev, v.prevSeq, v.prevHash, v.skipped = true, true, b.Seq, rec.Line.Hash, 0
}

// start reads where the history starts from its first usable entry. A log
// that does not start at seq 1 was pruned, and pruning leaves a segment
// header first, which names the key chain the entries after it are in.
// Anything else at the start means the entries before it were removed some
// other way.
func (v *verifier) start(rec store.Record) {
	seq := rec.Body.Seq
	v.r.FirstChainStart, v.hdr.start = 1, 1
	if rec.Body.Kind != entry.KindSegmentHeader {
		if seq > 1 {
			v.chainBreak(seq, fmt.Sprintf("the log starts at seq %d in %s with an entry that is not a segment header: the entries before it are missing, and pruning does not leave a log that starts like this",
				seq, rec.Segment))
		}
	} else if h, chained, err := store.ParseSegmentHeader(rec.Body.Data); err != nil {
		v.chainBreak(seq, fmt.Sprintf("the segment header at seq %d in %s cannot be read, so the key chain the log starts in is not known", seq, rec.Segment))
	} else if chained {
		if problem := headerProblem(h, seq); problem != "" {
			v.chainBreak(seq, fmt.Sprintf("the segment header at seq %d in %s, the first entry of the log, %s", seq, rec.Segment, problem))
		} else {
			v.r.FirstChainStart, v.r.FirstChainOrdinal = h.ChainStart, h.Chain
			v.hdr = headerCheck{start: h.ChainStart, ord: h.Chain, chained: true}
		}
	}
	if len(v.roots) > 0 {
		v.mac = newKeyChains(v.roots, v.r.FirstChainStart, v.r.FirstChainOrdinal, v.budget, &v.r)
		v.mac.problem = v.chainBreak
	}
}

// headerProblem says what is wrong with a header at seq on its own.
func headerProblem(h store.SegmentHeader, seq uint64) string {
	switch {
	case h.ChainStart == 0 || h.ChainStart > seq:
		return fmt.Sprintf("names seq %d as the start of its key chain, which is not at or before it", h.ChainStart)
	case (h.Chain == 0) != (h.ChainStart == 1):
		return fmt.Sprintf("names key chain %d starting at seq %d: the first chain, and only it, starts at seq 1", h.Chain, h.ChainStart)
	case h.ChainStart <= h.Chain:
		return fmt.Sprintf("names key chain %d starting at seq %d, before that many rekey entries fit", h.Chain, h.ChainStart)
	}
	return ""
}

// headerCheck checks each segment header against the header before it and
// the rekey entries between the two, which needs no key. It cannot tell a
// rekey that took effect from one whose key was lost, so it bounds the
// chain a header may name; keyChains checks it exactly.
type headerCheck struct {
	start, ord uint64
	// chained says a header that names its chain was seen.
	chained bool
	// rekeys are the rekey entries since the last such header, the first
	// maxHeaderRekeys of count.
	rekeys []uint64
	count  uint64
}

func (c *headerCheck) rekey(seq uint64) {
	c.count++
	if len(c.rekeys) < maxHeaderRekeys {
		c.rekeys = append(c.rekeys, seq)
	}
}

// next checks the header rec and returns what is wrong with it, if
// anything.
func (c *headerCheck) next(rec store.Record) string {
	seq := rec.Body.Seq
	h, chained, err := store.ParseSegmentHeader(rec.Body.Data)
	switch {
	case err != nil:
		return fmt.Sprintf("the segment header at seq %d in %s cannot be read", seq, rec.Segment)
	case !chained && c.chained:
		return fmt.Sprintf("the segment header at seq %d in %s does not name its key chain, as the headers before it do", seq, rec.Segment)
	case !chained:
		return ""
	}
	problem := headerProblem(h, seq)
	switch {
	case problem != "":
	case h.Chain < c.ord || h.ChainStart < c.start:
		problem = fmt.Sprintf("names key chain %d starting at seq %d, before chain %d starting at seq %d that the log was in", h.Chain, h.ChainStart, c.ord, c.start)
	case h.Chain-c.ord > c.count:
		problem = fmt.Sprintf("names key chain %d, but only %d rekey entries follow chain %d", h.Chain, c.count, c.ord)
	case h.Chain == c.ord && h.ChainStart != c.start:
		problem = fmt.Sprintf("names seq %d as the start of key chain %d, which started at seq %d", h.ChainStart, h.Chain, c.start)
	case h.Chain > c.ord && uint64(len(c.rekeys)) == c.count && !slices.Contains(c.rekeys, h.ChainStart-1):
		problem = fmt.Sprintf("names seq %d as the start of key chain %d, but no rekey entry is at seq %d", h.ChainStart, h.Chain, h.ChainStart-1)
	}
	if problem != "" {
		return fmt.Sprintf("the segment header at seq %d in %s %s", seq, rec.Segment, problem)
	}
	*c = headerCheck{start: h.ChainStart, ord: h.Chain, chained: true}
	return ""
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

// keyChains checks MACs. It splits the log into key chains at the rekey
// entries and finds each chain's root by trial among the supplied roots no
// earlier chain used, so the order they are given in does not matter and a
// missing root leaves only its own chain unchecked.
//
// The trial is made on every entry of a chain until one verifies, not only
// on its first: one altered entry at the start of a chain must not turn the
// whole chain from checked to unchecked. The entries seen before a root
// verified one are then bad. The previous chain's key, ratcheted on, is
// tried as well: when it verifies, the rekey did not take effect.
type keyChains struct {
	r     *Report
	roots []seal.Key
	// same[i] is the first root equal to roots[i]; a root is tried and
	// marked used under that index only.
	same   []int
	used   []bool
	budget *ratchetBudget

	cur *keyChain
	// nextBase is the first seq of the chain the next entry opens and
	// rekeySeq the rekey entry before it; prev is the ratchet of the chain
	// that entry closed, when its root is known.
	nextBase, rekeySeq uint64
	prev               *macChecker
	// windows are the chains after the rekey entries of the last noteWindow
	// entries.
	windows []*keyChain
	// firstOrd is the ordinal the first segment header gives the first
	// chain, and ord the ordinal of the chain being checked: one more for
	// each rekey whose root verified its chain. ordKnown is false once a
	// chain was left with no root, which leaves the count open.
	firstOrd, ord uint64
	ordKnown      bool
	// problem takes what is wrong with a segment header.
	problem func(seq uint64, reason string)
}

// keyChain is the chain being checked, or one whose rekey can still be
// accounted for.
type keyChain struct {
	KeyChain
	idx   int // in Report.KeyChains, or -1 past the limit
	rekey uint64
	// window counts down the entries after the rekey entry.
	window int

	// m is the ratchet of the root that verified an entry; until then
	// cands are the ratchets still in the trial.
	m         *macChecker
	continued bool
	cands     []candidate
	bad       uint64

	// Entries seen before any root verified one. Those in impossible have
	// a seq no key of this chain can seal and are bad whatever the root;
	// the rest are bad once a root is found and unchecked otherwise.
	unmatched, impossible pendingSeqs
}

type candidate struct {
	root int // index in roots, or -1 for the previous chain's ratchet
	m    *macChecker
}

// pendingSeqs counts seqs and keeps the first ones up to maxListed.
type pendingSeqs struct {
	seqs  []uint64
	count uint64
}

func (p *pendingSeqs) add(seq uint64) {
	p.count++
	if len(p.seqs) < maxListed {
		p.seqs = append(p.seqs, seq)
	}
}

// newKeyChains checks with roots a log whose first chain starts at seq
// firstBase and has firstOrd chains before it.
func newKeyChains(roots []seal.Key, firstBase, firstOrd, budget uint64, r *Report) *keyChains {
	k := &keyChains{
		r:        r,
		roots:    roots,
		same:     make([]int, len(roots)),
		used:     make([]bool, len(roots)),
		budget:   &ratchetBudget{left: budget, total: budget},
		nextBase: firstBase,
		firstOrd: firstOrd,
		ord:      firstOrd,
		ordKnown: true,
		problem:  func(uint64, string) {},
	}
	for i, root := range roots {
		k.same[i] = slices.Index(roots, root)
	}
	return k
}

// entry checks one entry; first says it is the first of the log, whose
// header, if it is one, is where the chains were taken from.
func (k *keyChains) entry(rec store.Record, first bool) {
	if k.r.MACBudgetExhaustedAt != 0 {
		return
	}
	seq := rec.Body.Seq
	if k.cur == nil {
		k.open(seq)
	}
	k.note(rec)
	c := k.cur
	if !k.check(c, rec) {
		k.r.MACBudgetExhaustedAt = seq
		k.r.MACBudgetReason = fmt.Sprintf(
			"the log claims an implausible sequence jump to seq %d, more than the MaxRatchet budget of %d ratchet steps allows; MACs from seq %d on were not checked",
			seq, k.budget.total, seq)
		return
	}
	c.End = seq
	switch {
	case rec.Body.Kind == entry.KindRekey:
		k.close()
		k.nextBase, k.rekeySeq = seq+1, seq
	case rec.Body.Kind == entry.KindSegmentHeader && !first:
		k.header(c, rec)
	}
}

// header checks a segment header against the root that verifies its chain:
// the chain starts where that root's ratchet does, and its ordinal counts
// the rekeys that took effect. Whoever holds only the newest key cannot
// write a header that passes this for an older chain.
func (k *keyChains) header(c *keyChain, rec store.Record) {
	if c.m == nil {
		return
	}
	h, chained, err := store.ParseSegmentHeader(rec.Body.Data)
	if err != nil || !chained {
		return
	}
	seq := rec.Body.Seq
	switch {
	case h.ChainStart != c.m.base:
		k.problem(seq, fmt.Sprintf("the segment header at seq %d in %s names seq %d as the start of its key chain, but the key that seals it started at seq %d",
			seq, rec.Segment, h.ChainStart, c.m.base))
	case k.ordKnown && h.Chain != k.ord:
		k.problem(seq, fmt.Sprintf("the segment header at seq %d in %s names key chain %d, but the keys make it chain %d",
			seq, rec.Segment, h.Chain, k.ord))
	}
}

// open starts the chain whose first entry present has seq. Only the first
// chain may face a long first jump, from pruned history. After a rekey the
// store seals the next entry at exactly the chain's base, so maxJump
// applies from the start.
func (k *keyChains) open(seq uint64) {
	first := k.rekeySeq == 0
	c := &keyChain{KeyChain: KeyChain{Start: k.nextBase}, idx: -1, rekey: k.rekeySeq}
	if first {
		c.Start = seq
	} else {
		c.window = noteWindow
		k.windows = append(k.windows, c)
	}
	for i, root := range k.roots {
		if k.same[i] == i && !k.used[i] {
			c.cands = append(c.cands, candidate{root: i, m: newRatchet(root, k.nextBase, !first, k.budget)})
		}
	}
	if k.prev != nil {
		c.cands = append(c.cands, candidate{root: -1, m: k.prev})
	}
	k.prev = nil
	k.r.KeyChainCount++
	if len(k.r.KeyChains) < maxListed {
		c.idx = len(k.r.KeyChains)
		k.r.KeyChains = append(k.r.KeyChains, c.KeyChain)
	}
	k.cur = c
}

// check verifies one entry of c and reports whether the budget sufficed.
func (k *keyChains) check(c *keyChain, rec store.Record) bool {
	seq := rec.Body.Seq
	// A seq before the chain is impossible for a new root, and for the
	// previous chain's ratchet it must be too: that entry belongs before
	// the rekey entry.
	if c.m != nil {
		if c.continued && seq < c.Start {
			k.badMAC(c, seq)
			return true
		}
		key, res := c.m.keyFor(seq)
		switch {
		case res == keyOverBudget:
			return false
		case res == keyImpossible || !rec.Line.MACOK(key):
			k.badMAC(c, seq)
		}
		return true
	}
	possible := false
	for _, cand := range c.cands {
		if cand.root < 0 && seq < c.Start {
			continue
		}
		key, res := cand.m.keyFor(seq)
		switch res {
		case keyOverBudget:
			return false
		case keyImpossible:
			continue
		}
		possible = true
		if rec.Line.MACOK(key) {
			k.matched(c, cand)
			return true
		}
	}
	c.unmatched.add(seq)
	if !possible && len(c.cands) > 0 {
		c.impossible.add(seq)
	}
	return true
}

// matched makes cand the chain's ratchet. What the chain held before the
// entry that verified is bad.
func (k *keyChains) matched(c *keyChain, cand candidate) {
	c.m, c.cands = cand.m, nil
	if cand.root >= 0 {
		k.used[cand.root] = true
		if c.rekey != 0 {
			k.ord++
		}
	} else {
		c.continued = true
	}
	k.flush(c, &c.unmatched)
	c.impossible = pendingSeqs{}
}

func (k *keyChains) flush(c *keyChain, p *pendingSeqs) {
	for _, seq := range p.seqs {
		k.badMAC(c, seq)
	}
	more := p.count - uint64(len(p.seqs))
	k.r.BadMACCount += more
	c.bad += more
	*p = pendingSeqs{}
}

func (k *keyChains) badMAC(c *keyChain, seq uint64) {
	if k.r.BadMACCount == 0 {
		k.r.MACBadSeq = seq
	}
	k.r.BadMACCount++
	if len(k.r.BadMACs) < maxListed {
		k.r.BadMACs = append(k.r.BadMACs, seq)
	}
	if c.bad == 0 {
		c.BadSeq = seq
	}
	c.bad++
}

// close ends the current chain and settles its state.
func (k *keyChains) close() {
	c := k.cur
	if c == nil {
		return
	}
	k.cur = nil
	if c.End == 0 {
		// The budget ran out on its first entry, which MACBudgetExhaustedAt
		// reports; nothing of the chain was checked or found unmatched.
		k.r.KeyChainCount--
		if c.idx >= 0 {
			k.r.KeyChains = k.r.KeyChains[:c.idx]
		}
		c.idx = -1
		return
	}
	if c.m == nil {
		k.flush(c, &c.impossible)
		k.ordKnown = false
	} else {
		k.prev = c.m
	}
	switch {
	case c.bad > 0:
		c.State = ChainBad
	case c.m == nil:
		c.State = ChainUnchecked
		if k.r.MACUncheckedFrom == 0 {
			k.r.MACUncheckedFrom = c.Start
		}
	case c.continued:
		c.State = ChainContinued
		if k.r.RekeyNotInEffect == 0 {
			k.r.RekeyNotInEffect = c.rekey
		}
	default:
		c.State = ChainVerified
	}
	k.settle(c)
}

// note looks at an entry for a finding about one of the last rekeys, and
// moves their windows on.
func (k *keyChains) note(rec store.Record) {
	if len(k.windows) == 0 {
		return
	}
	var f struct {
		Rule string `json:"rule"`
		Ref  uint64 `json:"ref"`
	}
	accounts := rec.Body.Kind == entry.KindFinding && json.Unmarshal(rec.Body.Data, &f) == nil &&
		(f.Rule == store.RuleRekeyIncomplete || f.Rule == ruleRekeyRejected)
	open := k.windows[:0]
	for _, c := range k.windows {
		if accounts && f.Ref == c.rekey && c.NotedSeq == 0 {
			c.NotedSeq = rec.Body.Seq
		}
		c.window--
		k.settle(c)
		if c.window > 0 {
			open = append(open, c)
		}
	}
	k.windows = open
}

// settle writes c to the report.
func (k *keyChains) settle(c *keyChain) {
	if c.idx >= 0 {
		k.r.KeyChains[c.idx] = c.KeyChain
	}
}

// finish closes what the end of the log leaves open and lists the roots
// that verified nothing.
//
// Those are failures unless the log's first segment header accounts for
// them: it says how many chains were pruned away before it, and each had a
// root. So up to that many distinct roots may be left over, and only when
// every chain the log holds verified and every root was tried on all of
// it. A log cut back to before a rekey leaves one root more than that
// when every key is given, and a header cannot be forged to raise the
// number without the key of the chain the log starts in.
func (k *keyChains) finish() {
	k.close()
	k.windows = nil
	unused := unusedRoots(k.roots, k.used)
	distinct := uint64(0)
	for _, i := range unused {
		if k.same[i] == i {
			distinct++
		}
	}
	accounted := distinct > 0 && distinct <= k.firstOrd &&
		k.r.MACUncheckedFrom == 0 && k.r.BadMACCount == 0 && k.r.MACBudgetExhaustedAt == 0
	if accounted {
		k.r.PrunedRoots = unused
	} else {
		k.r.UnusedRoots = unused
	}
}

// unusedRoots are the indexes of the roots that verified no chain; used is
// by the index of the first copy of each root, and nil when none was used.
func unusedRoots(roots []seal.Key, used []bool) []int {
	var out []int
	for i, root := range roots {
		if first := slices.Index(roots, root); used == nil || !used[first] {
			out = append(out, i)
		}
	}
	return out
}

type keyResult int

const (
	keyOK keyResult = iota
	keyImpossible
	keyOverBudget
)

// ratchetBudget is the MaxRatchet budget, shared by every ratchet of a run.
type ratchetBudget struct {
	left, total uint64
}

// macChecker is the ratchet of one root: the keys of its chain from base
// on.
type macChecker struct {
	budget *ratchetBudget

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
	return newRatchet(roots[0], 1, false, &ratchetBudget{left: budget, total: budget})
}

func newRatchet(root seal.Key, base uint64, bounded bool, budget *ratchetBudget) *macChecker {
	return &macChecker{
		budget: budget, maxMarks: maxCheckpoints,
		base: base, cur: root, curSeq: base, next: base, bounded: bounded,
		every: checkpointEvery, marks: []seal.Key{root},
	}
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
	if steps > m.budget.left {
		return false
	}
	m.budget.left -= steps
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
