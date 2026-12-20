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
	roots  []seal.Key
	source string // where they came from, for the Signatures line
	// fd is the terminal to ask for more keys on when the log turns out to
	// have more rekeys than keys were given; -1 when there is none.
	fd int
}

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
	keyFile := fs.String("key-file", "", "file with the recovery codes, one per line, oldest first")
	noKey := fs.Bool("no-key", false, "check the hash chain only, not the signatures")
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
	// Reading the log before asking for a key spares the user typing one
	// in for a directory that cannot be read.
	first, err := firstSeq(dir)
	if err != nil {
		return failRead(stderr, dir, err)
	}
	ks := keySet{fd: -1}
	switch fd, isTerm := stdinTerminal(stdin); {
	case *keyFile != "":
		if ks, err = keysFromFile(*keyFile); err != nil {
			return fail(stderr, "%v", err)
		}
	case *noKey || !isTerm:
	default:
		k, ok, err := promptKey(fd, stderr, "Recovery code: ", false)
		if err != nil {
			return fail(stderr, "%v", err)
		}
		if ok {
			ks = keySet{roots: []seal.Key{k}, source: "prompt", fd: fd}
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
	for ks.fd >= 0 && rep.MACUncheckedFrom != 0 {
		k, ok, err := promptKey(ks.fd, stderr,
			fmt.Sprintf("The log was rekeyed. Recovery code for the chain from seq %d (Enter to stop): ", rep.MACUncheckedFrom), true)
		if err != nil {
			return fail(stderr, "%v", err)
		}
		if !ok {
			break
		}
		ks.roots = append(ks.roots, k)
		opts.Roots = ks.roots
		if rep, err = verify.Run(opts); err != nil {
			return failRead(stderr, dir, err)
		}
	}
	out := bufio.NewWriter(stdout)
	code := writeVerify(out, rep, ks.describe(), time.Local)
	if err := out.Flush(); err != nil {
		return fail(stderr, "write output: %s", rootCause(err))
	}
	return code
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
	ks := keySet{source: path, fd: -1}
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

// promptKey asks for a recovery code on the terminal fd without echoing it.
// ok is false when optional is set and nothing was entered.
func promptKey(fd int, stderr io.Writer, prompt string, optional bool) (seal.Key, bool, error) {
	_, _ = io.WriteString(stderr, prompt)
	text, err := readSecret(fd)
	_, _ = io.WriteString(stderr, "\n")
	if err != nil {
		return seal.Key{}, false, fmt.Errorf("read recovery code: %s", rootCause(err))
	}
	if strings.TrimSpace(string(text)) == "" {
		if optional {
			return seal.Key{}, false, nil
		}
		return seal.Key{}, false, errors.New("no recovery code entered; use --no-key to check the hash chain only")
	}
	k, err := seal.DecodeRoot(string(text))
	if err != nil {
		return seal.Key{}, false, errors.New(rootCause(err))
	}
	return k, true, nil
}

// writeVerify prints the report in the layout of the spec and returns the
// exit status: 0 when it passed, 1 when it failed, 2 when it passed with
// unclean gaps. Errors surface at the caller's Flush.
func writeVerify(w io.Writer, rep verify.Report, keys string, loc *time.Location) int {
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
		if rep.FirstSeq > 1 {
			h += " (earlier entries were pruned or are missing)"
		}
		line("History:", h)
	}

	if !rep.MACChecked {
		line("Signatures:", "not checked (no key supplied)")
	} else if rep.MACOK && rep.MACBudgetExhaustedAt == 0 && rep.MACUncheckedFrom == 0 {
		line("Signatures:", fmt.Sprintf("OK (%s) using %s", count(rep.Entries-rep.SeqZeroEntries, "entry", "entries"), keys))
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
		if rep.MACUncheckedFrom != 0 {
			more(fmt.Sprintf("signatures from seq %s on could not be checked: the log was rekeyed and a key is missing (give every key, oldest first)", thousands(rep.MACUncheckedFrom)))
		}
		if rep.MACBudgetExhaustedAt != 0 {
			more(clean(rep.MACBudgetReason))
			more("raise --max-ratchet to check further, if the log is expected to start that late")
		}
	}

	var cleanGaps, uncleanGaps int
	for _, g := range rep.Gaps {
		if g.Clean {
			cleanGaps++
		} else {
			uncleanGaps++
		}
	}
	if len(rep.Gaps) == 0 {
		line("Gaps:", "none")
	} else {
		line("Gaps:", fmt.Sprintf("%d clean, %d unclean", cleanGaps, uncleanGaps))
		for _, g := range rep.Gaps {
			kind := "unclean"
			if g.Clean {
				kind = "clean"
			}
			more(fmt.Sprintf("%-7s after seq %s: %s to %s (%s)", kind, thousands(g.AfterSeq),
				g.From.In(loc).Format(time.DateTime), g.To.In(loc).Format(time.DateTime), g.To.Sub(g.From).Round(time.Second)))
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
	case uncleanGaps > 0:
		return 2
	}
	return 0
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
// time ahead of this machine's clock.
func ago(d time.Duration) string {
	switch {
	case d < 0:
		return amount(-d) + " in the future, ahead of this machine's clock"
	case d < time.Second:
		return "just now"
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
