package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
	"github.com/segfaultpw/orangebox/internal/verify"
)

const (
	// slowStartSeq is the first seq above which checking signatures from
	// the root key takes long enough to warn about: the ratchet has to be
	// stepped once for every entry before it.
	slowStartSeq = 10_000_000
	// listLimit caps the breaks and bad seqs printed one by one; the counts
	// are always printed in full.
	listLimit = 20
	labelCol  = 13
)

// Terminal access, replaced in tests.
var (
	stdinTerminal = func(r io.Reader) (int, bool) {
		f, ok := r.(*os.File)
		if !ok {
			return 0, false
		}
		fd := int(f.Fd()) //nolint:gosec // descriptors fit in an int
		return fd, term.IsTerminal(fd)
	}
	readSecret = term.ReadPassword
)

// keySet is the root keys verify checks signatures with.
type keySet struct {
	roots  []seal.Root
	source string // where they came from, for the Signatures line
}

// keysIntro is said before the keys are asked for on a terminal.
const keysIntro = "Enter every key you hold for this log, one per line; press Enter on an empty line to finish."

func (k *keySet) describe() string {
	switch len(k.roots) {
	case 0:
		return "no key"
	case 1:
		return "key from " + k.source
	}
	return fmt.Sprintf("%d keys from %s", len(k.roots), k.source)
}

func runVerify(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := newFlagSet("verify", stderr)
	c := addCommon(fs)
	keyFile := fs.String("key-file", "", "file with the recovery codes, one per line: every key you hold for this log, in any order")
	noKey := fs.Bool("no-key", false, "check the hash chain only, not the signatures")
	headsFile := fs.String("heads", "", "file of saved orangebox head lines: each must be in the log with the hash it was saved with")
	maxRatchet := fs.Uint64("max-ratchet", 0, fmt.Sprintf("ratchet steps allowed for seqs the log does not hold in order (default %d)", verify.DefaultMaxRatchet))
	// Exit status 2 means the log passed with unclean gaps, so usage errors
	// exit 1 to keep a mistyped flag from reading as a pass.
	pos, err := parseArgs(fs, args)
	if err != nil {
		return usageStatus(err, 1)
	}
	if len(pos) > 0 {
		_, _ = fmt.Fprintf(stderr, "orangebox verify: unexpected argument %q\n", pos[0])
		return 1
	}
	if *keyFile != "" && *noKey {
		_, _ = fmt.Fprintln(stderr, "orangebox verify: --key-file and --no-key cannot be used together")
		return 1
	}
	cfg, dir, err := c.load()
	if err != nil {
		return fail(stderr, "%v", err)
	}
	var heads []savedHead
	if *headsFile != "" {
		if heads, err = headsFromFile(*headsFile); err != nil {
			return fail(stderr, "%v", err)
		}
	}
	// Reading the log before asking for a key spares the user typing one
	// in for a directory that cannot be read.
	first, err := firstSeq(dir)
	if err != nil {
		return failRead(stderr, dir, err)
	}
	var ks keySet
	switch fd, isTerm := stdinTerminal(stdin); {
	case *keyFile != "":
		if ks, err = keysFromFile(*keyFile); err != nil {
			return fail(stderr, "%v", err)
		}
	case *noKey:
	case !isTerm:
		// Checking the chain alone must be asked for: a job that forgot its
		// key file would otherwise pass without one signature checked.
		_, _ = fmt.Fprintln(stderr, "orangebox verify: no key given and no terminal to ask on; pass --key-file <path>, or --no-key to check the hash chain only")
		return 1
	default:
		if ks, err = promptKeys(fd, stderr); err != nil {
			return fail(stderr, "%v", err)
		}
	}
	if len(ks.roots) > 0 && first > slowStartSeq {
		_, _ = fmt.Fprintf(stderr, "orangebox: the log starts at seq %s, so checking signatures from the root key takes that many ratchet steps and may take a while\n", thousands(first))
	}
	opts := verify.Options{
		Dir: dir, Roots: ks.roots, MaxRatchet: *maxRatchet,
		Heartbeat: time.Duration(cfg.HeartbeatSeconds) * time.Second,
	}
	rep, err := verify.Run(opts)
	if err != nil {
		return failRead(stderr, dir, err)
	}
	before, err := gapKinds(dir, rep.Gaps)
	if err != nil {
		return failRead(stderr, dir, err)
	}
	var saved headsResult
	if heads != nil {
		if saved, err = checkHeads(dir, *headsFile, heads, rep); err != nil {
			return failRead(stderr, dir, err)
		}
	}
	out := bufio.NewWriter(stdout)
	code := writeVerify(out, rep, ks.describe(), time.Local, before)
	if heads != nil {
		line := func(label, text string) { _, _ = fmt.Fprintf(out, "%-*s%s\n", labelCol, label, text) }
		if !writeHeads(line, saved) {
			code = 1
		}
	}
	if err := out.Flush(); err != nil {
		return fail(stderr, "write output: %s", rootCause(err))
	}
	return code
}

// gapKinds returns the kind of the entry before each clean gap, which says
// whether the daemon stopped or the machine suspended.
func gapKinds(dir string, gaps []verify.Gap) (map[uint64]entry.Kind, error) {
	want := map[uint64]bool{}
	for _, g := range gaps {
		if g.Clean {
			want[g.AfterSeq] = true
		}
	}
	kinds := map[uint64]entry.Kind{}
	if len(want) == 0 {
		return kinds, nil
	}
	for rec, err := range store.Read(dir) {
		if err != nil {
			if recoverable(err) {
				continue
			}
			return nil, err
		}
		if want[rec.Body.Seq] {
			kinds[rec.Body.Seq] = rec.Body.Kind
		}
	}
	return kinds, nil
}

// gapLabel names a gap for the report: suspend or stop for a clean gap,
// by the entry before it, slept for one the daemon reported as sleep when
// the machine woke, and unclean otherwise.
func gapLabel(g verify.Gap, before map[uint64]entry.Kind) string {
	switch {
	case g.Slept:
		return "slept"
	case !g.Clean:
		return "unclean"
	}
	switch before[g.AfterSeq] {
	case entry.KindSuspend:
		return "suspend"
	case entry.KindDaemonStop:
		return "stop"
	}
	return "clean"
}

// firstSeq returns the seq of the first readable entry, or 0.
func firstSeq(dir string) (uint64, error) {
	for rec, err := range store.Read(dir) {
		if err != nil {
			if recoverable(err) {
				continue
			}
			return 0, err
		}
		if rec.Body.Seq != 0 {
			return rec.Body.Seq, nil
		}
	}
	return 0, nil
}

func keysFromFile(path string) (keySet, error) {
	data, err := os.ReadFile(path) //nolint:gosec // the user names the key file to read
	if err != nil {
		return keySet{}, fmt.Errorf("cannot read key file %s: %s", path, rootCause(err))
	}
	ks := keySet{source: path}
	for i, line := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		k, err := seal.DecodeRoot(line)
		if err != nil {
			return keySet{}, fmt.Errorf("key file %s line %d: %s", path, i+1, rootCause(err))
		}
		ks.roots = append(ks.roots, k)
	}
	if len(ks.roots) == 0 {
		return keySet{}, fmt.Errorf("key file %s holds no recovery code", path)
	}
	return ks, nil
}

// promptKeys asks on the terminal fd, without echo, for every key the user
// holds, until an empty line.
//
// All of them are taken before the log is verified. Asking only until
// everything verifies would stop at the first key for a log that was cut
// back to before a rekey, and the key that then matches nothing, which is
// what gives the cut away, would never be entered. A code that cannot be
// read is said and asked for again; it does not count as a key.
func promptKeys(fd int, stderr io.Writer) (keySet, error) {
	ks := keySet{source: "prompt"}
	_, _ = fmt.Fprintln(stderr, keysIntro)
	for {
		_, _ = fmt.Fprintf(stderr, "Recovery code %d: ", len(ks.roots)+1)
		text, err := readSecret(fd)
		_, _ = io.WriteString(stderr, "\n")
		if err != nil {
			return keySet{}, fmt.Errorf("read recovery code: %s", rootCause(err))
		}
		if strings.TrimSpace(string(text)) == "" {
			if len(ks.roots) == 0 {
				return keySet{}, errors.New("no recovery code entered; use --no-key to check the hash chain only")
			}
			return ks, nil
		}
		k, err := seal.DecodeRoot(string(text))
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "orangebox: %s; enter it again\n", rootCause(err))
			continue
		}
		ks.roots = append(ks.roots, k)
	}
}

// writeVerify prints the report in the layout of the spec and returns the
// exit status: 0 when it passed, 1 when it failed, 2 when it passed with
// unclean gaps. Errors surface at the caller's Flush.
//
// Signatures fail when an entry does not verify, when no key given verifies
// a key chain, and when a key given verifies nothing: every key the user
// holds must have its chain in the log, or the log was cut back to before
// that key's rekey. The keys of chains that were pruned are the exception:
// the log's first segment header lists those chains with a tag only their
// key reproduces, see verify.Report.PrunedRoots. A rekey that did not take effect is a warning, status 2,
// whatever the log says about it: whoever holds the current key can write a
// rekey entry and the finding the daemon would record.
func writeVerify(w io.Writer, rep verify.Report, keys string, loc *time.Location, before map[uint64]entry.Kind) int {
	line := func(label, text string) { _, _ = fmt.Fprintf(w, "%-*s%s\n", labelCol, label, text) }
	more := func(text string) { _, _ = fmt.Fprintf(w, "%*s%s\n", labelCol, "", text) }
	failed := false

	switch {
	case rep.ChainOK && rep.Entries == 0:
		line("Hash chain:", "OK (no entries)")
	case rep.ChainOK:
		line("Hash chain:", fmt.Sprintf("OK (%s%s)", count(rep.Entries, "entry", "entries"), span(rep, loc)))
	default:
		failed = true
		line("Hash chain:", fmt.Sprintf("FAILED (%s in %s)", count(rep.BreakCount, "break", "breaks"), count(rep.Entries, "entry", "entries")))
		shown := min(len(rep.Breaks), listLimit)
		for _, br := range rep.Breaks[:shown] {
			more(clean(br.Reason))
		}
		if rep.BreakCount > uint64(shown) {
			more("and " + thousands(rep.BreakCount-uint64(shown)) + " more")
		}
	}
	if rep.FirstSeq > 0 {
		h := "starts at seq " + thousands(rep.FirstSeq)
		switch {
		case rep.StartPruned:
			h += " (earlier entries were pruned)"
		case rep.FirstSeq > 1:
			h += " (earlier entries are missing)"
		}
		line("History:", h)
		if p := rep.LastPrune; p != nil {
			more(fmt.Sprintf("the newest prune entry, seq %s, removed entries %s to %s, older than %s",
				thousands(p.Seq), thousands(p.FirstSeq), thousands(p.LastSeq), clean(p.Cutoff)))
		}
	}

	if !rep.MACChecked {
		line("Signatures:", "not checked (no key supplied)")
	} else if rep.MACOK && rep.MACBudgetExhaustedAt == 0 && rep.MACUncheckedFrom == 0 && len(rep.UnusedRoots) == 0 {
		line("Signatures:", fmt.Sprintf("OK (%s) using %s", count(rep.Entries-rep.SeqZeroEntries, "entry", "entries"), keys))
		prunedKeys(more, rep)
	} else {
		failed = true
		line("Signatures:", "FAILED using "+keys)
		if rep.BadMACCount > 0 {
			more(fmt.Sprintf("%s not verify, the first at seq %s", count(rep.BadMACCount, "entry does", "entries do"), thousands(rep.MACBadSeq)))
			shown := min(len(rep.BadMACs), listLimit)
			list := make([]string, shown)
			for i, s := range rep.BadMACs[:shown] {
				list[i] = thousands(s)
			}
			text := "bad: seq " + strings.Join(list, ", ")
			if rep.BadMACCount > uint64(shown) {
				text += " and " + thousands(rep.BadMACCount-uint64(shown)) + " more"
			}
			more(text)
		}
		for _, text := range uncheckedLines(rep) {
			more(text)
		}
		prunedKeys(more, rep)
		switch n := uint64(len(rep.UnusedRoots)); {
		case n == 0:
		case rep.MACBudgetExhaustedAt != 0:
			// Checking stopped before the end of the log, so nothing is
			// known of these keys and the entries after that.
			more(fmt.Sprintf("%s nothing up to seq %s, where checking stopped; they were not tried on the entries from there on.",
				count(n, "of the keys given verified", "of the keys given verified"), thousands(rep.MACBudgetExhaustedAt)))
		default:
			if rep.MACUncheckedFrom != 0 {
				more(count(n, "of the keys given matches", "of the keys given match") + " nothing in this log.")
			}
			why := "the log may have been cut back to before that key's rekey, or the key belongs to another log."
			if rep.RekeyNotInEffect != 0 {
				why = fmt.Sprintf("it may be the key printed for the rekey at seq %s, which did not take effect and so seals nothing; or %s", thousands(rep.RekeyNotInEffect), why)
			}
			shown := min(len(rep.UnusedRoots), listLimit)
			for _, i := range rep.UnusedRoots[:shown] {
				more(fmt.Sprintf("key number %d matches nothing in this log: %s", i+1, why))
			}
			if n > uint64(shown) {
				more("and " + count(n-uint64(shown), "more key matches", "more keys match") + " nothing in this log")
			}
		}
		if rep.MACBudgetExhaustedAt != 0 {
			more(clean(rep.MACBudgetReason))
			more("raise --max-ratchet to check further, if the log is expected to start that late")
		}
	}

	warned := false
	if rep.MACChecked && rep.RekeyNotInEffect != 0 {
		warned = true
		listed := false
		for _, c := range rep.KeyChains {
			if c.State != verify.ChainContinued {
				continue
			}
			listed = true
			more(fmt.Sprintf("the rekey at seq %s did not take effect; the previous key continued", thousands(c.Start-1)))
			if c.NotedSeq != 0 {
				more("the daemon recorded this at seq " + thousands(c.NotedSeq))
			}
		}
		if !listed {
			more(fmt.Sprintf("the rekey at seq %s did not take effect; the previous key continued", thousands(rep.RekeyNotInEffect)))
		}
	}
	if rep.KeyChainCount > 1 {
		shown := min(len(rep.KeyChains), listLimit)
		for i, c := range rep.KeyChains[:shown] {
			text := fmt.Sprintf("seq %s to %s: %s", thousands(c.Start), thousands(c.End), chainText(c))
			if i == 0 {
				line("Key chains:", text)
			} else {
				more(text)
			}
		}
		if rep.KeyChainCount > uint64(shown) {
			more("and " + thousands(rep.KeyChainCount-uint64(shown)) + " more")
		}
	}

	var uncleanGaps int
	cleanBy := map[string]int{}
	for _, g := range rep.Gaps {
		if g.Clean || g.Slept {
			cleanBy[gapLabel(g, before)]++
		} else {
			uncleanGaps++
		}
	}
	if len(rep.Gaps) == 0 {
		line("Gaps:", "none")
	} else {
		line("Gaps:", fmt.Sprintf("%s, %d unclean", cleanSummary(cleanBy), uncleanGaps))
		for _, g := range rep.Gaps {
			text := fmt.Sprintf("%-7s after seq %s: %s to %s (%s)", gapLabel(g, before), thousands(g.AfterSeq),
				g.From.In(loc).Format(time.DateTime), g.To.In(loc).Format(time.DateTime), g.To.Sub(g.From).Round(time.Second))
			if g.Slept {
				// Nothing was on record before this sleep, unlike a suspend.
				text += ", reported on wake"
			}
			more(text)
		}
	}
	if rep.ClockStepCount > 0 {
		line("Clock:", fmt.Sprintf("stepped back %s; informational, but a gap after a step can stay hidden", count(rep.ClockStepCount, "time", "times")))
		if len(rep.ClockSteps) > 0 {
			s := rep.ClockSteps[0]
			more(fmt.Sprintf("first after seq %s: from %s to %s", thousands(s.AfterSeq),
				s.From.In(loc).Format(time.DateTime), s.To.In(loc).Format(time.DateTime)))
		}
	}
	if len(rep.Rekeys) > 0 {
		list := make([]string, len(rep.Rekeys))
		for i, s := range rep.Rekeys {
			list[i] = thousands(s)
		}
		line("Rekeys:", "at seq "+strings.Join(list, ", "))
	}
	if rep.Entries == 0 || rep.LastTS.IsZero() {
		line("Last entry:", "none")
	} else {
		line("Last entry:", ago(rep.LastAge))
	}

	switch {
	case failed:
		return 1
	case uncleanGaps > 0 || warned:
		return 2
	}
	return 0
}

// prunedKeys names the keys given that are the keys of chains retention
// removed: each reproduces the tag the log's first segment header gives
// such a chain.
func prunedKeys(more func(string), rep verify.Report) {
	shown := min(len(rep.PrunedRoots), listLimit)
	for _, p := range rep.PrunedRoots[:shown] {
		more(fmt.Sprintf("key number %d is the key of chain %d, which was pruned", p.Root+1, p.Chain))
	}
	if n := len(rep.PrunedRoots) - shown; n > 0 {
		more("and " + count(uint64(n), "more key is the key", "more keys are the keys") + " of pruned chains") //nolint:gosec // not negative
	}
}

// uncheckedLines names the chains no key given verifies. Their key may be
// missing, or they were rewritten from their first entry on with the hash
// chain recomputed: the two look the same, so neither is stated as fact.
func uncheckedLines(rep verify.Report) []string {
	const either = "either their key is missing, or they were altered."
	var lines []string
	listed := 0
	for _, c := range rep.KeyChains {
		if c.State != verify.ChainUnchecked {
			continue
		}
		listed++
		if listed <= listLimit {
			lines = append(lines, fmt.Sprintf("entries %s to %s do not verify with any key given: %s", thousands(c.Start), thousands(c.End), either))
		}
	}
	switch {
	case listed > listLimit:
		lines = append(lines, "and "+count(uint64(listed-listLimit), "more chain does", "more chains do")+" not verify with any key given")
	case listed == 0 && rep.MACUncheckedFrom != 0:
		// The chain is past the ones the report lists.
		lines = append(lines, fmt.Sprintf("entries from seq %s on do not verify with any key given: %s", thousands(rep.MACUncheckedFrom), either))
	}
	return lines
}

func chainText(c verify.KeyChain) string {
	switch c.State {
	case verify.ChainBad:
		return "FAILED, the first bad entry is seq " + thousands(c.BadSeq)
	case verify.ChainUnchecked:
		return "not verified by any key given"
	case verify.ChainContinued:
		return fmt.Sprintf("verified with the previous key, the rekey at seq %s did not take effect", thousands(c.Start-1))
	}
	return "verified"
}

// cleanSummary counts clean gaps as the spec sketch does, "2 clean
// (suspend)", splitting the count when the causes differ.
func cleanSummary(by map[string]int) string {
	total := 0
	var parts []string
	for _, label := range []string{"suspend", "stop", "slept", "clean"} {
		if n := by[label]; n > 0 {
			total += n
			if label != "clean" {
				parts = append(parts, fmt.Sprintf("%d %s", n, label))
			} else {
				parts = append(parts, fmt.Sprintf("%d other", n))
			}
		}
	}
	switch {
	case total == 0:
		return "0 clean"
	case len(parts) == 1 && by["clean"] == 0:
		return fmt.Sprintf("%d clean (%s)", total, strings.SplitN(parts[0], " ", 2)[1])
	case len(parts) == 1:
		return fmt.Sprintf("%d clean", total)
	}
	return fmt.Sprintf("%d clean (%s)", total, strings.Join(parts, ", "))
}

func span(rep verify.Report, loc *time.Location) string {
	if rep.FirstTS.IsZero() || rep.LastTS.IsZero() {
		return ""
	}
	return ", " + rep.FirstTS.In(loc).Format(dayLayout) + " to " + rep.LastTS.In(loc).Format(dayLayout)
}

func count(n uint64, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return thousands(n) + " " + many
}

// ago says how long ago an entry was written; a negative age is an entry
// time ahead of this machine's clock. Less than a second ahead is now: an
// entry written while the log is read can carry a time just past the
// reader's clock.
func ago(d time.Duration) string {
	switch {
	case d > -time.Second && d < time.Second:
		return "just now"
	case d < 0:
		return amount(-d) + " in the future, ahead of this machine's clock"
	}
	return amount(d) + " ago"
}

func amount(d time.Duration) string {
	n, one, many := int64(d/(24*time.Hour)), "day", "days"
	switch {
	case d < time.Minute:
		n, one, many = int64(d/time.Second), "second", "seconds"
	case d < time.Hour:
		n, one, many = int64(d/time.Minute), "minute", "minutes"
	case d < 48*time.Hour:
		n, one, many = int64(d/time.Hour), "hour", "hours"
	}
	if n == 1 {
		return "1 " + one
	}
	return strconv.FormatInt(n, 10) + " " + many
}
