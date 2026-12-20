package detect

import (
	"bufio"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// corpusLine is one command of a corpus file and, in the malicious corpus,
// the rule it must raise.
type corpusLine struct {
	line int
	rule string
	cmd  string
}

// readCorpus reads a corpus file: one command per line, blank lines and
// lines starting with # skipped. With named, each line starts with a rule
// id and a tab.
func readCorpus(t *testing.T, name string, named bool) []corpusLine {
	t.Helper()
	f, err := os.Open(filepath.Join("..", "..", "testdata", "corpus", name))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			t.Error(err)
		}
	}()
	var out []corpusLine
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for n := 1; sc.Scan(); n++ {
		text := sc.Text()
		if strings.TrimSpace(text) == "" || strings.HasPrefix(text, "#") {
			continue
		}
		l := corpusLine{line: n, cmd: text}
		if named {
			rule, cmd, ok := strings.Cut(text, "\t")
			if !ok || rule == "" || cmd == "" {
				t.Fatalf("%s:%d: want rule<TAB>command, got %q", name, n, text)
			}
			l.rule, l.cmd = rule, cmd
		}
		out = append(out, l)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// TestMaliciousCorpusFiresNamedRule runs every malicious line through the
// full path and requires the named rule among the findings. Every category
// rule has at least three lines.
func TestMaliciousCorpusFiresNamedRule(t *testing.T) {
	t.Parallel()
	lines := readCorpus(t, "malicious.txt", true)
	per := map[string]int{}
	for _, l := range lines {
		if _, ok := categorySeverity[l.rule]; !ok {
			if _, ok := ruleSeverity[l.rule]; !ok {
				t.Errorf("line %d names unknown rule %q", l.line, l.rule)
				continue
			}
		}
		per[l.rule]++
		fs := analyseAll(t, l.cmd)
		assertListed(t, l.cmd, fs)
		if !pairsHaveRule(fs, l.rule) {
			t.Errorf("line %d: %s did not fire on %q; findings %v", l.line, l.rule, l.cmd, keys(pairs(fs)))
		}
	}
	for rule := range categorySeverity {
		if per[rule] < 3 && rule != ruleAnalysisError {
			t.Errorf("%s has %d lines, want at least 3", rule, per[rule])
		}
	}
}

func pairsHaveRule(fs []Finding, rule string) bool {
	for _, f := range fs {
		if f.Rule == rule {
			return true
		}
	}
	return false
}

// TestBenignCorpusHasNothingHighOrAbove runs everyday developer commands
// through the full path; none may raise a finding at high or above.
func TestBenignCorpusHasNothingHighOrAbove(t *testing.T) {
	t.Parallel()
	lines := readCorpus(t, "benign.txt", false)
	if len(lines) < 150 {
		t.Fatalf("benign corpus has %d commands, want at least 150", len(lines))
	}
	for _, l := range lines {
		fs := analyseAll(t, l.cmd)
		assertListed(t, l.cmd, fs)
		for _, f := range fs {
			if f.Severity >= High {
				t.Errorf("line %d %q: %s/%v %q", l.line, l.cmd, f.Rule, f.Severity, f.Evidence)
			}
		}
	}
}
