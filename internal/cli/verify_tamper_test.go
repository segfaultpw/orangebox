package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/event"
	"github.com/segfaultpw/orangebox/internal/keytest"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
	"github.com/segfaultpw/orangebox/internal/verify"
)

// threeChains is a log of 17 entries in three key chains, each in a
// segment of its own: seq 1 to 6, the first segment's header and four
// events with a rekey at 6; seq 7 to 13, the chain's header and five events
// with a rekey at 13; and seq 14 to 17, the chain's header and three events.
type threeChains struct {
	*testLog
	keys  [3]seal.Key
	paths []string
}

// chainSizes are the entries of each of the three segments.
var chainSizes = []int{6, 7, 4}

func newThreeChains(t *testing.T) *threeChains {
	t.Helper()
	l := newTestLog(t)
	c := &threeChains{testLog: l}
	c.keys[0] = l.root
	next := 1
	for _, n := range []int{4, 5, 3} {
		for range n {
			l.event(event.Event{SessionID: "s1", Event: event.Prompt}, "")
		}
		if next == len(c.keys) {
			break
		}
		k, err := seal.NewRoot()
		if err != nil {
			t.Fatal(err)
		}
		if err := l.st.Rekey(store.OfferNext(l.st, k)); err != nil {
			t.Fatal(err)
		}
		c.keys[next] = k
		next++
	}
	l.close()
	segs, err := store.ListSegments(l.dir)
	if err != nil || len(segs) != len(chainSizes) {
		t.Fatalf("segments %v %v", segs, err)
	}
	for _, sg := range segs {
		c.paths = append(c.paths, filepath.Join(l.dir, sg.Name))
	}
	return c
}

// lines are the 17 entries, in order, from the three segments.
func (c *threeChains) lines() [][]byte {
	c.t.Helper()
	var lines [][]byte
	for i, path := range c.paths {
		raw, err := os.ReadFile(path)
		if err != nil {
			c.t.Fatal(err)
		}
		in := bytes.Split(bytes.TrimSuffix(raw, []byte("\n")), []byte("\n"))
		if len(in) != chainSizes[i] {
			c.t.Fatalf("%d entries in segment %d, want %d", len(in), i, chainSizes[i])
		}
		lines = append(lines, in...)
	}
	return lines
}

// write puts lines back into the segments they came from. A segment none
// of them belongs to is removed, as a log that was cut back has it.
func (c *threeChains) write(lines [][]byte) {
	c.t.Helper()
	for i, path := range c.paths {
		n := min(chainSizes[i], len(lines))
		if n == 0 {
			if err := os.Remove(path); err != nil {
				c.t.Fatal(err)
			}
			continue
		}
		if err := os.WriteFile(path, append(bytes.Join(lines[:n], []byte("\n")), '\n'), 0o640); err != nil {
			c.t.Fatal(err)
		}
		lines = lines[n:]
	}
}

// rewrite alters the entries with seq from to to and seals them again with
// a key the attacker made up, then recomputes the hash chain through seq
// rechain: those entries keep their bodies and get a prev that links.
func (c *threeChains) rewrite(from, to, rechain int) {
	c.t.Helper()
	lines := c.lines()
	var attacker seal.Key
	for i := range attacker {
		attacker[i] = 0x66
	}
	prev := ""
	if from > 1 {
		prev = c.decode(lines[from-2]).Hash
	}
	for seq := from; seq <= rechain; seq++ {
		l := c.decode(lines[seq-1])
		b, err := l.Decode()
		if err != nil {
			c.t.Fatal(err)
		}
		b.Prev = prev
		if seq <= to {
			b.Harness = "altered"
		}
		sealed, err := entry.Seal(b, attacker)
		if err != nil {
			c.t.Fatal(err)
		}
		attacker = seal.Next(attacker)
		lines[seq-1] = sealed.Encode()
		prev = sealed.Hash
	}
	c.write(lines)
}

func (c *threeChains) decode(line []byte) entry.Line {
	c.t.Helper()
	var l entry.Line
	if err := json.Unmarshal(line, &l); err != nil {
		c.t.Fatal(err)
	}
	return l
}

func (c *threeChains) keyFile(order ...int) string {
	c.t.Helper()
	var keys []seal.Key
	for _, i := range order {
		keys = append(keys, c.keys[i])
	}
	return keyFile(c.t, keytest.Codes(c.dir, keys...)...)
}

func (c *threeChains) report(order ...int) verify.Report {
	c.t.Helper()
	var roots []seal.Key
	for _, i := range order {
		roots = append(roots, c.keys[i])
	}
	rep, err := verify.Run(verify.Options{Dir: c.dir, Roots: keytest.Held(c.dir, roots...)})
	if err != nil {
		c.t.Fatal(err)
	}
	return rep
}

const (
	notMissing   = "either their key is missing, or they were altered."
	cutOrForeign = " matches nothing in this log: the log may have been cut back to before that key's rekey, or the key belongs to another log.\n"
)

// TestVerifyRewrittenChainIsNotCalledAMissingKey: a log altered from a
// chain's first entry on, with the hash chain recomputed, verifies with no
// key. The report must say that it may have been altered, never that a key
// is missing, and it must fail.
func TestVerifyRewrittenChainIsNotCalledAMissingKey(t *testing.T) {
	for _, tc := range []struct {
		name              string
		from, to, rechain int
		unchecked         []string
		unusedKeys        int
	}{
		{"entry 1", 1, 1, 17, []string{"entries 1 to 6", "entries 7 to 13", "entries 14 to 17"}, 3},
		{"entry 7", 7, 7, 17, []string{"entries 7 to 13", "entries 14 to 17"}, 2},
		{"entry 14", 14, 14, 17, []string{"entries 14 to 17"}, 1},
		{"bodies 7 to 9", 7, 9, 17, []string{"entries 7 to 13", "entries 14 to 17"}, 2},
		{"a whole chain with the attacker's MACs", 7, 13, 13, []string{"entries 7 to 13"}, 1},
	} {
		for _, order := range [][]int{{0, 1, 2}, {2, 1, 0}} {
			t.Run(fmt.Sprintf("%s, keys %v", tc.name, order), func(t *testing.T) {
				c := newThreeChains(t)
				c.rewrite(tc.from, tc.to, tc.rechain)
				rep := c.report(order...)
				if rep.OK() || rep.MACUncheckedFrom != uint64(tc.from) || len(rep.UnusedRoots) != tc.unusedKeys {
					t.Fatalf("OK %v, unchecked from %d, unused keys %v; want a failed report, unchecked from %d, %d unused keys",
						rep.OK(), rep.MACUncheckedFrom, rep.UnusedRoots, tc.from, tc.unusedKeys)
				}
				code, out, errs := runMain([]string{"verify", "--dir", c.dir, "--key-file", c.keyFile(order...)}, nil)
				if code != 1 || errs != "" {
					t.Fatalf("exit %d %q\n%s", code, errs, out)
				}
				for _, u := range tc.unchecked {
					want := "             " + u + " do not verify with any key given: " + notMissing + "\n"
					if !strings.Contains(out, want) {
						t.Fatalf("output lacks %q:\n%s", want, out)
					}
				}
				keys := fmt.Sprintf("             %d of the keys given match nothing in this log.\n", tc.unusedKeys)
				if tc.unusedKeys == 1 {
					keys = "             1 of the keys given matches nothing in this log.\n"
				}
				if !strings.Contains(out, keys) || strings.Count(out, cutOrForeign) != tc.unusedKeys {
					t.Fatalf("output does not count %d unmatched keys:\n%s", tc.unusedKeys, out)
				}
				for _, never := range []string{"a key is missing", "the log was rekeyed and", "Signatures:  OK"} {
					if strings.Contains(out, never) {
						t.Fatalf("output says %q:\n%s", never, out)
					}
				}
			})
		}
	}
}

// TestVerifyEveryKeyGivenMustMatch: a key that matches no chain fails the
// run, because that is what a log cut back to before the key's rekey looks
// like.
func TestVerifyEveryKeyGivenMustMatch(t *testing.T) {
	t.Run("cut back to before a rekey", func(t *testing.T) {
		c := newThreeChains(t)
		c.write(c.lines()[:12])
		for order, number := range map[*[3]int]int{{0, 1, 2}: 3, {2, 0, 1}: 1} {
			rep := c.report(order[:]...)
			if !rep.OK() || fmt.Sprint(rep.UnusedRoots) != fmt.Sprint([]int{number - 1}) {
				t.Fatalf("keys %v: OK %v unused %v; want every entry verified and key %d unused", order, rep.OK(), rep.UnusedRoots, number)
			}
			code, out, errs := runMain([]string{"verify", "--dir", c.dir, "--key-file", c.keyFile(order[:]...)}, nil)
			want := "Signatures:  FAILED using 3 keys from "
			line := fmt.Sprintf("             key number %d%s", number, cutOrForeign)
			if code != 1 || errs != "" || !strings.Contains(out, want) || !strings.Contains(out, line) || strings.Count(out, cutOrForeign) != 1 {
				t.Fatalf("keys %v: exit %d %q\n%s", order, code, errs, out)
			}
		}
		// With the keys of the chains that are left the cut is not seen,
		// as before a rekey.
		if code, out, _ := runMain([]string{"verify", "--dir", c.dir, "--key-file", c.keyFile(1, 0)}, nil); code != 0 {
			t.Fatalf("the two keys of what is left: exit %d\n%s", code, out)
		}
	})

	t.Run("junk keys", func(t *testing.T) {
		c := newThreeChains(t)
		codes := []string{}
		for i := range 6 {
			junk, err := seal.NewRoot()
			if err != nil {
				t.Fatal(err)
			}
			codes = append(codes, seal.EncodeRoot(junk, 0))
			if i < len(c.keys) {
				codes = append(codes, keytest.Codes(c.dir, c.keys[i])...)
			}
		}
		code, out, errs := runMain([]string{"verify", "--dir", c.dir, "--key-file", keyFile(t, codes...)}, nil)
		if code != 1 || errs != "" || strings.Count(out, cutOrForeign) != 6 {
			t.Fatalf("six junk keys among the real ones: exit %d %q\n%s", code, errs, out)
		}
		for _, n := range []int{1, 3, 5, 7, 8, 9} {
			if !strings.Contains(out, fmt.Sprintf("             key number %d%s", n, cutOrForeign)) {
				t.Fatalf("key number %d is not reported:\n%s", n, out)
			}
		}
		if strings.Contains(out, "do not verify") {
			t.Fatalf("entries are reported for keys that match nothing:\n%s", out)
		}
	})

	t.Run("duplicates of real keys", func(t *testing.T) {
		c := newThreeChains(t)
		code, out, errs := runMain([]string{"verify", "--dir", c.dir, "--key-file", c.keyFile(2, 0, 1, 1, 0, 2, 2)}, nil)
		if code != 0 || errs != "" || !strings.Contains(out, "Signatures:  OK (17 entries) using 7 keys from ") {
			t.Fatalf("exit %d %q\n%s", code, errs, out)
		}
		if rep := c.report(2, 0, 1, 1, 0, 2, 2); !rep.OK() || len(rep.UnusedRoots) != 0 {
			t.Fatalf("report: OK %v unused %v", rep.OK(), rep.UnusedRoots)
		}
	})
}

// TestVerifyNeverPassesARekeyThatDidNotTakeEffect: whoever holds the
// current key can append a rekey entry, go on with the old key and write
// the finding the daemon would. That is a warning at best, never a pass.
func TestVerifyNeverPassesARekeyThatDidNotTakeEffect(t *testing.T) {
	for _, noted := range []bool{true, false} {
		l := lostKeyLog(t, noted)
		code, out, errs := runMain([]string{"verify", "--dir", l.dir, "--key-file", keyFile(t, seal.EncodeRoot(l.root, 0))}, nil)
		want := "Signatures:  OK (6 entries) using key from "
		warning := "             the rekey at seq 3 did not take effect; the previous key continued\n"
		chain := "             seq 4 to 6: verified with the previous key, the rekey at seq 3 did not take effect\n"
		if noted {
			want = "Signatures:  OK (7 entries) using key from "
			warning += "             the daemon recorded this at seq 6\n"
			chain = "             seq 4 to 7: verified with the previous key, the rekey at seq 3 did not take effect\n"
		}
		if code != 2 || errs != "" || !strings.Contains(out, want) || !strings.Contains(out, warning) || !strings.Contains(out, chain) {
			t.Fatalf("finding recorded %v: exit %d %q\n%s", noted, code, errs, out)
		}
		if !noted && strings.Contains(out, "the daemon recorded this") {
			t.Fatalf("a finding is reported that the log does not hold:\n%s", out)
		}
	}

	// A rekey entry and a finding that someone without the key appended.
	l := newTestLog(t)
	l.event(event.Event{SessionID: "s1", Event: event.Prompt}, "")
	_, hash, _ := l.st.Last()
	l.close()
	segs, err := filepath.Glob(filepath.Join(l.dir, "*.jsonl"))
	if err != nil || len(segs) != 1 {
		t.Fatalf("segments %v %v", segs, err)
	}
	var attacker seal.Key
	finding, err := json.Marshal(detect.Finding{Rule: store.RuleRekeyIncomplete, Severity: detect.Critical, Message: "forged", Ref: 3})
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(segs[0], os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	for i, b := range []entry.Body{
		{Seq: 3, Kind: entry.KindRekey, Data: json.RawMessage(`{"next_seq":4}`)},
		{Seq: 4, Kind: entry.KindFinding, Data: finding},
		{Seq: 5, Kind: entry.KindHeartbeat},
	} {
		b.TS, b.Prev = fmt.Sprintf("2026-12-19T14:03:%02d.000000000Z", i), hash
		line, err := entry.Seal(b, attacker)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.Write(append(line.Encode(), '\n')); err != nil {
			t.Fatal(err)
		}
		hash = line.Hash
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runMain([]string{"verify", "--dir", l.dir, "--key-file", keyFile(t, seal.EncodeRoot(l.root, 0))}, nil)
	if code != 1 || errs != "" || !strings.Contains(out, "Signatures:  FAILED using key from ") {
		t.Fatalf("a forged rekey and finding: exit %d %q\n%s", code, errs, out)
	}
}
