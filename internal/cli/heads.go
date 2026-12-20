package cli

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/segfaultpw/orangebox/internal/store"
	"github.com/segfaultpw/orangebox/internal/verify"
)

// savedHead is one line of orangebox head output kept off the machine.
type savedHead struct {
	line int
	seq  uint64
	hash string
}

// headsResult is what checking the saved heads against the log gave.
type headsResult struct {
	file     string
	total    int
	matched  int
	before   int      // older than the start of the log, so not checkable
	failures []string // one line for each saved head the log contradicts
}

// headsFromFile reads saved orangebox head lines: seq=N and hash=H fields
// among the words of a line. Empty lines and lines starting with # are
// skipped; any other line that is not a head line is an error, since a
// line that cannot be read is a copy that checks nothing.
func headsFromFile(path string) ([]savedHead, error) {
	data, err := os.ReadFile(path) //nolint:gosec // the user names the file of saved heads
	if err != nil {
		return nil, fmt.Errorf("cannot read heads file %s: %s", path, rootCause(err))
	}
	var heads []savedHead
	for i, line := range strings.Split(string(data), "\n") {
		text := strings.TrimSpace(line)
		if text == "" || text[0] == '#' {
			continue
		}
		h := savedHead{line: i + 1}
		for _, word := range strings.Fields(text) {
			if v, ok := strings.CutPrefix(word, "seq="); ok {
				h.seq, _ = strconv.ParseUint(v, 10, 64)
			}
			if v, ok := strings.CutPrefix(word, "hash="); ok {
				h.hash = v
			}
		}
		if h.seq == 0 || h.hash == "" {
			return nil, fmt.Errorf("heads file %s line %d is not a line of orangebox head output (seq=N ts=T hash=H)", path, i+1)
		}
		heads = append(heads, h)
	}
	if len(heads) == 0 {
		return nil, fmt.Errorf("heads file %s holds no line of orangebox head output", path)
	}
	return heads, nil
}

// checkHeads compares the saved heads with the log in dir. A saved head
// must be in the log with the hash it was saved with: one that is missing
// means the log was cut back or replaced, and another hash means it was
// rewritten. Heads older than the start of the log cannot be checked, and
// when that leaves none, nothing ties the log to the copies, which fails.
func checkHeads(dir, file string, heads []savedHead, rep verify.Report) (headsResult, error) {
	res := headsResult{file: file, total: len(heads)}
	want := map[uint64]bool{}
	for _, h := range heads {
		if h.seq >= rep.FirstSeq {
			want[h.seq] = true
		}
	}
	got := map[uint64]string{}
	if len(want) > 0 {
		for rec, err := range store.Read(dir) {
			if err != nil {
				if recoverable(err) {
					continue
				}
				return res, err
			}
			if want[rec.Body.Seq] {
				got[rec.Body.Seq] = rec.Line.Hash
			}
		}
	}
	for _, h := range heads {
		hash, found := got[h.seq]
		switch {
		case h.seq < rep.FirstSeq:
			res.before++
		case !found && h.seq > rep.LastSeq:
			res.failures = append(res.failures, fmt.Sprintf("line %d: seq %s was saved, and the log ends at seq %s: it was cut back or replaced",
				h.line, thousands(h.seq), thousands(rep.LastSeq)))
		case !found:
			res.failures = append(res.failures, fmt.Sprintf("line %d: seq %s was saved, and the log holds no readable entry with that seq", h.line, thousands(h.seq)))
		case hash != h.hash:
			res.failures = append(res.failures, fmt.Sprintf("line %d: seq %s has another hash in the log than the one saved: the log was rewritten", h.line, thousands(h.seq)))
		default:
			res.matched++
		}
	}
	if res.matched == 0 && len(res.failures) == 0 {
		res.failures = append(res.failures, fmt.Sprintf("every saved head is older than the start of the log at seq %s, so nothing ties this log to the copies", thousands(rep.FirstSeq)))
	}
	return res, nil
}

// writeHeads prints the Heads lines and reports whether the saved heads
// passed.
func writeHeads(line func(label, text string), res headsResult) bool {
	if len(res.failures) > 0 {
		line("Heads:", fmt.Sprintf("FAILED (%d of %s from %s)", len(res.failures), count(uint64(res.total), "saved head", "saved heads"), clean(res.file))) //nolint:gosec // not negative
		shown := min(len(res.failures), listLimit)
		for _, f := range res.failures[:shown] {
			line("", clean(f))
		}
		if n := len(res.failures) - shown; n > 0 {
			line("", "and "+thousands(uint64(n))+" more") //nolint:gosec // not negative
		}
		return false
	}
	verb := "match"
	if res.matched == 1 {
		verb = "matches"
	}
	line("Heads:", fmt.Sprintf("OK (%s from %s %s the log)", count(uint64(res.matched), "saved head", "saved heads"), clean(res.file), verb)) //nolint:gosec // not negative
	if res.before > 0 {
		line("", count(uint64(res.before), "older saved head is", "older saved heads are")+" from before the start of the log and could not be checked") //nolint:gosec // not negative
	}
	return true
}
