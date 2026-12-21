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
	// in any order, each with the ordinal of its chain: a chain is matched
	// to the root that verifies it, and that root must be the one of the
	// ordinal the log gives the chain. A root that matches no chain is
	// listed in Report.UnusedRoots, or in Report.PrunedRoots when it is the
	// root of a chain the log's first segment header lists as pruned. With
	// none, MACs are not checked.
	Roots     []seal.Root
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
// far. Clean means the entry before it is daemon_stop or suspend. Slept
// means the daemon, on a system that does not announce sleep to it, wrote
// right after the gap that its clocks showed the machine asleep for it.
type Gap struct {
	AfterSeq uint64
	From, To time.Time
	Clean    bool
	Slept    bool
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

// PrunedRoot is a supplied root that belongs to a chain whose entries were
// all pruned.
type PrunedRoot struct {
	Root  int    // index in Options.Roots
	Chain uint64 // the chain's ordinal
}

// Prune is what a prune entry says was removed.
type Prune struct {
	Seq               uint64 // of the prune entry
	FirstSeq, LastSeq uint64 // the entries of the segments it lists
	Cutoff            string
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
	// FirstChain is the key chain the history starts in and EarlierChains
	// the chains before it, whose entries are all pruned, as the segment
	// header that is the first entry of the log names them. Both are zero
	// when that header is not usable, which is a chain break.
	FirstChain    store.ChainRef
	EarlierChains []store.ChainRef
	// StartPruned says a prune entry in the log lists the segment that the
	// log's first segment header names as the one before it: retention
	// removed the entries before FirstSeq. A log that starts after seq 1,
	// or after another segment, without one is a chain break.
	StartPruned bool
	// LastPrune is the newest prune entry, or nil.
	LastPrune       *Prune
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
	// PrunedRoots are the roots that verify no chain the log holds and are
	// the roots of chains that were pruned away: each reproduces the tag of
	// one of EarlierChains. They are not in UnusedRoots.
	PrunedRoots []PrunedRoot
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
// what a log cut back to before that root's rekey leaves. PrunedRoots are
// identified by their chain's tag and need no such check. RekeyNotInEffect
// is for the caller to judge as well.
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
	v.accountForStart()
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
	// unexplained are the indexes in r.Gaps of the recent gaps that are
	// neither clean nor slept.
	unexplained []int
	r           Report
	// mac is made at the first usable entry, which tells where the first
	// chain starts.
	mac    *keyChains
	roots  []seal.Root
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

	// startSeg is the segment the history starts in and startPrev the
	// segment its header names as the one before it, when that header is
	// usable.
	startSeg, startPrev string
	startKnown          bool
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
		if problem := v.hdr.rekey(rec); problem != "" {
			v.chainBreak(b.Seq, problem)
		}
	case b.Kind == entry.KindSegmentHeader && !first:
		if problem := v.hdr.next(rec); problem != "" {
			v.chainBreak(b.Seq, problem)
		}
	case b.Kind == entry.KindPrune:
		v.prune(rec)
	}
	if v.mac != nil {
		v.mac.entry(rec, first)
	}
	v.linked, v.havePrev, v.prevSeq, v.prevHash, v.skipped = true, true, b.Seq, rec.Line.Hash, 0
}

// start reads where the history starts from its first usable entry. Every
// segment starts with a segment header, so a log whose first entry is
// anything else lost the entries before it in some other way than by
// retention. The header names the key chain the entries after it are in,
// and the chains before it.
func (v *verifier) start(rec store.Record) {
	seq := rec.Body.Seq
	var chain *store.ChainRef
	switch h, err := store.ParseSegmentHeader(rec.Body.Data); {
	case rec.Body.Kind != entry.KindSegmentHeader:
		v.chainBreak(seq, fmt.Sprintf("the log starts at seq %d in %s with an entry that is not a segment header: every segment starts with one, so the entries before it are missing, and pruning does not leave a log that starts like this",
			seq, rec.Segment))
	case err != nil:
		v.chainBreak(seq, fmt.Sprintf("the segment header at seq %d in %s cannot be read, so the key chain the log starts in is not known", seq, rec.Segment))
	case h.Chain == nil:
		v.chainBreak(seq, fmt.Sprintf("the segment header at seq %d in %s, the first entry of the log, does not name its key chain", seq, rec.Segment))
	default:
		if problem := headerProblem(h, seq); problem != "" {
			v.chainBreak(seq, fmt.Sprintf("the segment header at seq %d in %s, the first entry of the log, %s", seq, rec.Segment, problem))
			break
		}
		chain = h.Chain
		v.startSeg, v.startPrev, v.startKnown = rec.Segment, h.PrevSegment, true
		v.r.FirstChain, v.r.EarlierChains = *h.Chain, h.Earlier
		v.hdr = headerCheck{known: true, chain: *h.Chain, earlier: h.Earlier}
	}
	if len(v.roots) > 0 {
		v.mac = newKeyChains(v.roots, chain, v.r.EarlierChains, v.budget, &v.r)
		v.mac.problem = v.chainBreak
	}
}

// prune keeps what the newest prune entry says was removed.
func (v *verifier) prune(rec store.Record) {
	var d store.PruneData
	if json.Unmarshal(rec.Body.Data, &d) != nil || len(d.Segments) == 0 {
		return
	}
	p := &Prune{Seq: rec.Body.Seq, Cutoff: d.Cutoff, FirstSeq: d.Segments[0].FirstSeq}
	for _, sg := range d.Segments {
		p.FirstSeq, p.LastSeq = min(p.FirstSeq, sg.FirstSeq), max(p.LastSeq, sg.LastSeq)
		if v.startKnown && v.startPrev != "" && sg.Name == v.startPrev {
			v.r.StartPruned = true
		}
	}
	v.r.LastPrune = p
}

// accountForStart checks that a history which does not start at the first
// entry ever written was cut by retention. Retention writes and syncs a
// prune entry that lists the segments it is about to remove, in a segment
// it leaves, and each later run lists the segment that held the entry of
// the one before; so the log always holds a prune entry that lists the
// segment its first header names as the one before it. Every segment starts
// with a sealed header, so without this check removing the oldest files,
// which takes no key, would leave a log that passes.
func (v *verifier) accountForStart() {
	if !v.startKnown || v.r.StartPruned || (v.r.FirstSeq == 1 && v.startPrev == "") {
		return
	}
	before := "which names no segment before its own"
	if v.startPrev != "" {
		before = fmt.Sprintf("after %s, which no prune entry in the log lists", v.startPrev)
	}
	v.chainBreak(v.r.FirstSeq, fmt.Sprintf("the log starts at seq %d in %s, %s: retention records the segments it removes before it removes them, so the entries before seq %d were removed some other way",
		v.r.FirstSeq, v.startSeg, before, v.r.FirstSeq))
}

func validTag(tag string) bool {
	if len(tag) != 64 {
		return false
	}
	for _, c := range tag {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// refProblem says what is wrong with the chain c names, on its own.
func refProblem(c store.ChainRef) string {
	switch {
	case c.Start == 0 || (c.Ordinal == 0) != (c.Start == 1):
		return fmt.Sprintf("names key chain %d starting at seq %d: chain 0, and only it, starts at seq 1", c.Ordinal, c.Start)
	case !validTag(c.Tag):
		return fmt.Sprintf("gives key chain %d a tag that is not 64 hex digits", c.Ordinal)
	}
	return ""
}

// headerProblem says what is wrong with a header at seq on its own: the
// chains before its own must be chains 0 to n-1 for its chain n, each
// starting after the one before it and before its own.
func headerProblem(h store.SegmentHeader, seq uint64) string {
	c := *h.Chain
	switch problem := refProblem(c); {
	case problem != "":
		return problem
	case c.Start > seq:
		return fmt.Sprintf("names seq %d as the start of its key chain, which is not at or before it", c.Start)
	case uint64(len(h.Earlier)) != c.Ordinal:
		return fmt.Sprintf("names key chain %d but lists %d chains before it", c.Ordinal, len(h.Earlier))
	}
	for i, e := range h.Earlier {
		next := c.Start
		if i+1 < len(h.Earlier) {
			next = h.Earlier[i+1].Start
		}
		switch problem := refProblem(e); {
		case problem != "":
			return "lists a chain before its own that " + problem
		case e.Ordinal != uint64(i): //nolint:gosec // an index is not negative
			return fmt.Sprintf("lists key chain %d where chain %d belongs: the chains before its own must be chains 0 to %d in order", e.Ordinal, i, c.Ordinal-1)
		case e.Start >= next:
			return fmt.Sprintf("lists key chain %d as starting at seq %d, which is not before the start of the chain after it, seq %d", e.Ordinal, e.Start, next)
		}
	}
	return ""
}

// headerCheck checks each segment header and rekey entry against the
// header before it and the rekey entries between the two, which needs no
// key: a header names the chain of the header before it or one that a
// rekey entry since then started, and its list of earlier chains extends
// that header's with those chains. It cannot tell a rekey that took effect
// from one whose key was lost; keyChains does.
type headerCheck struct {
	// known says a usable header was read; chain and earlier are its.
	known   bool
	chain   store.ChainRef
	earlier []store.ChainRef
	// rekeys are the chains the rekey entries since that header name, the
	// first maxHeaderRekeys of count.
	rekeys []store.ChainRef
	count  uint64
}

// rekey checks the rekey entry rec and returns what is wrong with it, if
// anything.
func (c *headerCheck) rekey(rec store.Record) string {
	seq := rec.Body.Seq
	c.count++
	d, err := store.ParseRekey(rec.Body.Data)
	var problem string
	switch {
	case err != nil:
		return fmt.Sprintf("the rekey entry at seq %d in %s cannot be read", seq, rec.Segment)
	case d.Chain == nil:
		return fmt.Sprintf("the rekey entry at seq %d in %s does not name the key chain it starts", seq, rec.Segment)
	case d.NextSeq != seq+1 || d.Chain.Start != seq+1:
		problem = fmt.Sprintf("names seq %d as the start of the chain it starts, which is not the seq after it", d.Chain.Start)
	case refProblem(*d.Chain) != "":
		problem = refProblem(*d.Chain)
	case c.known && (d.Chain.Ordinal <= c.chain.Ordinal || d.Chain.Ordinal-c.chain.Ordinal > c.count):
		problem = fmt.Sprintf("names key chain %d, which does not follow chain %d of the segment header before it", d.Chain.Ordinal, c.chain.Ordinal)
	}
	if problem != "" {
		return fmt.Sprintf("the rekey entry at seq %d in %s %s", seq, rec.Segment, problem)
	}
	if len(c.rekeys) < maxHeaderRekeys {
		c.rekeys = append(c.rekeys, *d.Chain)
	}
	return ""
}

// next checks the header rec and returns what is wrong with it, if
// anything.
func (c *headerCheck) next(rec store.Record) string {
	seq := rec.Body.Seq
	h, err := store.ParseSegmentHeader(rec.Body.Data)
	switch {
	case err != nil:
		return fmt.Sprintf("the segment header at seq %d in %s cannot be read", seq, rec.Segment)
	case h.Chain == nil:
		return fmt.Sprintf("the segment header at seq %d in %s does not name its key chain", seq, rec.Segment)
	}
	problem := headerProblem(h, seq)
	complete := uint64(len(c.rekeys)) == c.count
	n := len(c.earlier)
	switch {
	case problem != "" || !c.known:
	case *h.Chain == c.chain:
		if !slices.Equal(h.Earlier, c.earlier) {
			problem = "lists other chains before its own than the segment header before it, for the same chain"
		}
	case complete && !slices.Contains(c.rekeys, *h.Chain):
		problem = fmt.Sprintf("names key chain %d starting at seq %d, which is neither the chain of the segment header before it nor one a rekey entry since then started", h.Chain.Ordinal, h.Chain.Start)
	case len(h.Earlier) <= n || !slices.Equal(h.Earlier[:n], c.earlier) || h.Earlier[n] != c.chain:
		problem = "lists chains before its own that do not continue the list of the segment header before it"
	case complete:
		for _, e := range h.Earlier[n+1:] {
			if !slices.Contains(c.rekeys, e) {
				problem = fmt.Sprintf("lists key chain %d starting at seq %d, which no rekey entry since the segment header before it started", e.Ordinal, e.Start)
				break
			}
		}
	}
	if problem != "" {
		return fmt.Sprintf("the segment header at seq %d in %s %s", seq, rec.Segment, problem)
	}
	*c = headerCheck{known: true, chain: *h.Chain, earlier: h.Earlier}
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
		g := Gap{
			AfterSeq: v.timeSeq,
			From:     v.maxTS,
			To:       ts,
			Clean:    v.timeKind == entry.KindDaemonStop || v.timeKind == entry.KindSuspend,
		}
		if !g.Clean {
			v.unexplained = append(v.unexplained, len(v.r.Gaps))
		}
		v.r.Gaps = append(v.r.Gaps, g)
	}
	if len(v.unexplained) > 0 {
		v.explainGaps(b, ts)
	}
	if ts.After(v.maxTS) {
		v.maxTS = ts
	}
	v.timed, v.timeSeq, v.timeKind = true, b.Seq, b.Kind
	v.r.LastTS = ts
}

// explainGaps takes the entry b, written at ts, to the gaps nothing has
// explained yet. A gap that ended more than maxPause ago stays as it is:
// the daemon says that the machine slept within seconds of the wake. A
// resume entry that carries what the daemon's clocks showed marks a gap
// slept when all of the gap but maxPause, which is no gap by itself, lies
// in the time the clocks account for.
func (v *verifier) explainGaps(b entry.Body, ts time.Time) {
	from, to, slept := clockSleep(b)
	open := v.unexplained[:0]
	for _, i := range v.unexplained {
		g := &v.r.Gaps[i]
		if ts.Sub(g.To) > v.maxPause {
			continue
		}
		if slept && g.To.Sub(g.From)-overlap(g.From, g.To, from, to) <= v.maxPause {
			g.Slept = true
			continue
		}
		open = append(open, i)
	}
	v.unexplained = open
}

// clockSleep reads the time a resume entry says the machine slept, when
// the entry is one the daemon wrote from its clocks.
func clockSleep(b entry.Body) (from, to time.Time, ok bool) {
	if b.Kind != entry.KindResume || len(b.Data) == 0 {
		return from, to, false
	}
	var d entry.ResumeData
	if json.Unmarshal(b.Data, &d) != nil || d.Source != entry.ResumeSourceClock {
		return from, to, false
	}
	from, ferr := time.Parse(time.RFC3339Nano, d.From)
	to, terr := time.Parse(time.RFC3339Nano, d.To)
	return from, to, ferr == nil && terr == nil && from.Before(to)
}

// overlap is how much of the time from a0 to a1 lies between b0 and b1.
func overlap(a0, a1, b0, b1 time.Time) time.Duration {
	start, end := a0, a1
	if b0.After(start) {
		start = b0
	}
	if b1.Before(end) {
		end = b1
	}
	return max(end.Sub(start), 0)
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
	roots []seal.Root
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
	// earlier are the pruned chains the first segment header lists. claim
	// is the chain the log names for the chain the next entry opens: the
	// first header's, then each rekey entry's; nil when it names none. eff
	// is the chain whose root is in force, once a root verified it; nil
	// when no root verified the chain before.
	earlier    []store.ChainRef
	claim, eff *store.ChainRef
	// problem takes what is wrong with a segment header or a rekey entry.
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

	// claim is the chain the log names for this one, or nil, and ref the
	// chain whose root verifies it, once that is known: claim itself, or
	// the chain before when the rekey did not take effect.
	claim, ref *store.ChainRef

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

// newKeyChains checks with roots a log whose first segment header names
// first as its chain, or nil when it names none, and earlier as the chains
// that were pruned.
func newKeyChains(roots []seal.Root, first *store.ChainRef, earlier []store.ChainRef, budget uint64, r *Report) *keyChains {
	k := &keyChains{
		r:        r,
		roots:    roots,
		same:     make([]int, len(roots)),
		used:     make([]bool, len(roots)),
		budget:   &ratchetBudget{left: budget, total: budget},
		nextBase: 1,
		earlier:  earlier,
		claim:    first,
		problem:  func(uint64, string) {},
	}
	if first != nil {
		k.nextBase = first.Start
	}
	for i, root := range roots {
		k.same[i] = slices.Index(roots, root)
	}
	return k
}

// entry checks one entry; first says it is the first of the log, whose
// header is where the chains were taken from.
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
		k.claim = nil
		if d, err := store.ParseRekey(rec.Body.Data); err == nil {
			k.claim = d.Chain
		}
	case rec.Body.Kind == entry.KindSegmentHeader && !first:
		k.header(c, rec)
	}
}

// header checks a segment header against the root that verifies its chain:
// it must name the very chain that root was found to be the root of.
// Whoever holds only a chain's current key cannot make a header name
// another chain than the one that key is of.
func (k *keyChains) header(c *keyChain, rec store.Record) {
	if c.m == nil || c.ref == nil {
		return
	}
	h, err := store.ParseSegmentHeader(rec.Body.Data)
	if err != nil || h.Chain == nil || *h.Chain == *c.ref {
		return
	}
	seq := rec.Body.Seq
	k.problem(seq, fmt.Sprintf("the segment header at seq %d in %s names key chain %d starting at seq %d, but the key that seals it is that of chain %d starting at seq %d%s",
		seq, rec.Segment, h.Chain.Ordinal, h.Chain.Start, c.ref.Ordinal, c.ref.Start, tagNote(*h.Chain, *c.ref)))
}

// tagNote says that only the tag differs, when that is so.
func tagNote(a, b store.ChainRef) string {
	if a.Ordinal == b.Ordinal && a.Start == b.Start {
		return ", with another tag"
	}
	return ""
}

// open starts the chain whose first entry present has seq. Only the first
// chain may face a long first jump, from pruned history. After a rekey the
// store seals the next entry at exactly the chain's base, so maxJump
// applies from the start.
func (k *keyChains) open(seq uint64) {
	first := k.rekeySeq == 0
	c := &keyChain{KeyChain: KeyChain{Start: k.nextBase}, idx: -1, rekey: k.rekeySeq, claim: k.claim}
	k.claim = nil
	if first {
		c.Start = seq
	} else {
		c.window = noteWindow
		k.windows = append(k.windows, c)
	}
	for i, root := range k.roots {
		if k.same[i] == i && !k.used[i] {
			c.cands = append(c.cands, candidate{root: i, m: newRatchet(root.Key, k.nextBase, !first, k.budget)})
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
			k.matched(c, cand, seq)
			return true
		}
	}
	c.unmatched.add(seq)
	if !possible && len(c.cands) > 0 {
		c.impossible.add(seq)
	}
	return true
}

// matched makes cand the chain's ratchet; seq is the entry that verified.
// What the chain held before that entry is bad.
//
// A root that verifies the chain must also be the root the log names for
// it: the tag the first segment header or the rekey entry gives the chain
// is the one computed from that root. A chain sealed by a key state that
// was copied before a later rekey verifies entry by entry, and this is
// where it fails once its header claims to be another chain.
//
// The root must be the root of that ordinal as its owner holds it, too. A
// root computes its own tag for any ordinal, so without this a root that
// leaked could seal a new log as a chain after the newest, with the real
// later chains listed as pruned, and every key given would be accounted
// for.
func (k *keyChains) matched(c *keyChain, cand candidate, seq uint64) {
	c.m, c.cands = cand.m, nil
	switch {
	case cand.root < 0:
		c.continued = true
		c.ref = k.eff
	case c.claim == nil:
		k.used[cand.root] = true
		k.eff = nil
	default:
		k.used[cand.root] = true
		switch claim, root := *c.claim, k.roots[cand.root]; {
		case store.ChainTag(root.Key, claim.Ordinal) != claim.Tag:
			k.problem(seq, fmt.Sprintf("key number %d verifies the entries from seq %d on, but it is not the key of chain %d, which the log says they are in: the chain's tag does not come from that key",
				cand.root+1, c.Start, claim.Ordinal))
		case uint64(root.Chain) != claim.Ordinal:
			k.problem(seq, fmt.Sprintf("key number %d verifies the entries from seq %d on, which the log says are in chain %d, but it is the key of chain %d: a key seals its own chain only, so these entries were not written by orangeboxd under the key it was given for chain %d",
				cand.root+1, c.Start, claim.Ordinal, root.Chain, claim.Ordinal))
		case k.eff != nil && claim.Ordinal != k.eff.Ordinal+1:
			k.problem(seq, fmt.Sprintf("the rekey entry at seq %d names key chain %d, but the keys make the chain it starts chain %d", c.rekey, claim.Ordinal, k.eff.Ordinal+1))
		}
		k.eff, c.ref = c.claim, c.claim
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
		k.eff = nil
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

// finish closes what the end of the log leaves open and sorts the roots
// that verified nothing.
//
// Such a root is a failure unless it is the root of a chain that was
// pruned: the first segment header lists those chains with their tags, and
// the root reproduces the tag of the one with its own ordinal. A count
// would not do: the root of a chain that was cut off the end of the log, or
// of another log, could pass for a pruned one.
func (k *keyChains) finish() {
	k.close()
	k.windows = nil
	k.r.UnusedRoots, k.r.PrunedRoots = sortUnused(k.roots, k.used, k.earlier)
}

// sortUnused splits the roots that verified no chain into those that are
// the root of one of the pruned chains and the rest.
func sortUnused(roots []seal.Root, used []bool, pruned []store.ChainRef) (unused []int, of []PrunedRoot) {
	for _, i := range unusedRoots(roots, used) {
		at := slices.IndexFunc(pruned, func(e store.ChainRef) bool {
			return e.Ordinal == uint64(roots[i].Chain) && store.ChainTag(roots[i].Key, e.Ordinal) == e.Tag
		})
		if at < 0 {
			unused = append(unused, i)
		} else {
			of = append(of, PrunedRoot{Root: i, Chain: pruned[at].Ordinal})
		}
	}
	return unused, of
}

// unusedRoots are the indexes of the roots that verified no chain; used is
// by the index of the first copy of each root, and nil when none was used.
func unusedRoots(roots []seal.Root, used []bool) []int {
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

// newRatchet is the ratchet of the chain whose root key is root and whose
// first entry is base. It runs from the root's seal start state: the root
// itself seals nothing.
func newRatchet(root seal.Key, base uint64, bounded bool, budget *ratchetBudget) *macChecker {
	start := seal.Start(root)
	return &macChecker{
		budget: budget, maxMarks: maxCheckpoints,
		base: base, cur: start, curSeq: base, next: base, bounded: bounded,
		every: checkpointEvery, marks: []seal.Key{start},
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
