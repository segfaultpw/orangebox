package detect

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"strings"
	"unicode/utf8"

	"github.com/BurntSushi/toml"

	"github.com/segfaultpw/orangebox/internal/event"
)

// RuleSet is what the user adds to the built-in rules: rules of their
// own, suppressions, and entries for the indicator list.
type RuleSet struct {
	Rules        []UserRule
	Suppressions []Suppression
	// Indicators extend the built-in list: an entry that reads as a host
	// name or an IP address matches that host and its subdomains, any
	// other matches as text anywhere.
	Indicators []string
}

// UserRule raises a finding when Regex matches a field of a tool call. In
// a rules file it is a [[rule]] table with the keys id, severity,
// tool_kind, field, regex, message and any_layer.
type UserRule struct {
	// ID is the rule id of the finding: lower-case letters, digits and
	// hyphens, and none of the built-in ids.
	ID string `toml:"id"`
	// Severity is info, low, medium, high or critical.
	Severity string `toml:"severity"`
	// ToolKind limits the rule to tools of one kind: shell, file_write,
	// file_edit, file_read, web, mcp or other. Empty means every kind.
	ToolKind string `toml:"tool_kind"`
	// Field says what Regex is matched against: command, path (each path
	// the tool names), url (each URL), content (the text written), or any
	// (all of those and every other string of the tool's input).
	Field string `toml:"field"`
	// Regex is the pattern, in Go's RE2 syntax, at most maxRegexBytes
	// long.
	Regex string `toml:"regex"`
	// Message is the finding's message; empty gives a default one.
	Message string `toml:"message"`
	// AnyLayer has the pattern matched against every decoded layer of the
	// command too. It needs Field command or any.
	AnyLayer bool `toml:"any_layer"`
}

// Suppression drops the findings of one rule, for every event or for
// those whose path or command matches. In a rules file it is a
// [[suppress]] table with the keys rule, path_regex and command_regex.
type Suppression struct {
	// Rule is the id of the rule, built in or the user's.
	Rule string `toml:"rule"`
	// PathRegex, when set, must match one of the paths the tool names, and
	// CommandRegex, when set, the command as it was received. With both set
	// both must match.
	PathRegex    string `toml:"path_regex"`
	CommandRegex string `toml:"command_regex"`
}

const (
	// maxRegexBytes bounds one regular expression of a rules file.
	maxRegexBytes = 1024
	// maxUserRules bounds the rules of all files together, and
	// maxSuppressions and maxUserIndicators the suppressions and the
	// indicator entries.
	maxUserRules      = 256
	maxSuppressions   = 256
	maxUserIndicators = 256
	// minIndicatorBytes and maxIndicatorBytes bound one indicator entry: a
	// shorter text would match in ordinary words.
	minIndicatorBytes = 4
	maxIndicatorBytes = 253
	// maxRulesFileBytes bounds one rules file.
	maxRulesFileBytes = 1 << 20
	// maxRegexInsts bounds the compiled program of one pattern, in
	// instructions. The matcher's work on a text is at worst its length
	// times that number, and a counted repetition makes many instructions
	// of few bytes: `[^!]{1000}!` is 11 bytes and 1,003 instructions.
	maxRegexInsts = 2000
)

// directWork is the work, text bytes times instructions, up to which a
// pattern is matched against the whole text at once, which cannot be
// stopped: at about 5 ns for each unit at worst, a millisecond or two.
// Past it the text is read through the clock of the event. A variable so
// that the tests can take either way.
var directWork = 256 << 10

// unsuppressible are the rules no suppression drops: the ones that say
// the record itself or the analysis is at stake.
var unsuppressible = map[string]bool{
	ruleOversightTamper: true, RuleAnalysisLimit: true, ruleAnalysisError: true, RuleRulesLoadError: true,
}

// Values of UserRule.Field.
const (
	fieldCommand = "command"
	fieldPath    = "path"
	fieldURL     = "url"
	fieldContent = "content"
	fieldAny     = "any"
)

var toolKinds = map[string]bool{
	"": true, event.KindShell: true, event.KindFileWrite: true, event.KindFileEdit: true, event.KindFileRead: true,
	event.KindWeb: true, event.KindMCP: true, event.KindOther: true,
}

// userRule is a UserRule ready to match.
type userRule struct {
	id          string
	sev         Severity
	kind, field string
	m           *matcher
	msg         string
	anyLayer    bool
}

// suppression is a Suppression ready to match; path and cmd are nil when
// not set.
type suppression struct {
	rule      string
	path, cmd *matcher
}

// compiled is a RuleSet ready for the engine.
type compiled struct {
	rules      []userRule
	supp       []suppression
	indicators []string
}

func validID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for i := 0; i < len(id); i++ {
		if c := id[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// matcher is one regular expression of a rules file, ready to be matched
// against texts of any size under the clock of an event.
//
// RE2 has no backtracking, but a match cannot be stopped once it has
// started, and on a text of megabytes it may take seconds. So a text past
// directWork is read by the pattern through a reader that ends when the
// event's time is up. Read so, the pattern cannot jump to the places a
// match may start at, which is what makes a pattern that starts with a
// literal fast; the matcher does that itself: every match starts with one
// of lits, or with the one of them skip runes into it, and the pattern is
// tried at each place one of them stands. A pattern without any may have
// need, a literal every match holds somewhere: a text without it is not
// read at all.
type matcher struct {
	re *regexp.Regexp
	// at is the pattern matched only at the start of what it reads, and
	// atCtx the same after one rune of any kind, which gives \b and ^ at
	// the start of the pattern the character before the match.
	at, atCtx *regexp.Regexp
	lits      []string
	skip      int
	need      string
	// fold says lit and need are in lower case and match any case.
	fold  bool
	insts int
}

// compilePattern compiles one regular expression of a rules file. key
// names it in an error.
func compilePattern(key, expr string) (*matcher, error) {
	if len(expr) > maxRegexBytes {
		return nil, fmt.Errorf("%s is %d bytes long, the limit is %d", key, len(expr), maxRegexBytes)
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", key, err)
	}
	tree, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", key, err)
	}
	tree = tree.Simplify()
	prog, err := syntax.Compile(tree)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", key, err)
	}
	m := &matcher{re: re, insts: len(prog.Inst)}
	if m.insts > maxRegexInsts {
		return nil, fmt.Errorf("%s is too expensive: its compiled program has %d instructions, the limit is %d", key, m.insts, maxRegexInsts)
	}
	m.lits, m.skip, m.fold = searchable(leadLiterals(tree))
	if m.lits == nil {
		m.need, m.fold = neededLiteral(tree)
	} else {
		// Both compile if expr does: the group keeps its flags and its
		// alternatives to itself.
		if m.at, err = regexp.Compile(`\A(?:` + expr + `)`); err == nil {
			m.atCtx, err = regexp.Compile(`\A(?s:.)(?:` + expr + `)`)
		}
		if err != nil {
			m.lits, m.skip, m.at, m.atCtx = nil, 0, nil, nil
		}
	}
	return m, nil
}

// maxLeadLiterals bounds the literals a pattern is searched by.
const maxLeadLiterals = 16

// lead is a literal a match may start with, and whether it matches in any
// case.
type lead struct {
	runes []rune
	fold  bool
}

// leadLiterals is the literals of which every match of re starts with
// one, after assertions that take no text; nil when that cannot be said:
// the literal a pattern starts with, those of each alternative, and a
// literal followed by alternatives joined with theirs, which is how the
// parser writes alternatives with a common start.
func leadLiterals(re *syntax.Regexp) []lead {
	switch re.Op {
	case syntax.OpLiteral:
		return []lead{{re.Rune, re.Flags&syntax.FoldCase != 0}}
	case syntax.OpCapture:
		return leadLiterals(re.Sub[0])
	case syntax.OpAlternate:
		var out []lead
		for _, sub := range re.Sub {
			ls := leadLiterals(sub)
			if ls == nil || len(out)+len(ls) > maxLeadLiterals {
				return nil
			}
			out = append(out, ls...)
		}
		return out
	case syntax.OpConcat:
		for i, sub := range re.Sub {
			switch sub.Op {
			case syntax.OpBeginLine, syntax.OpBeginText, syntax.OpWordBoundary, syntax.OpNoWordBoundary, syntax.OpEmptyMatch:
				continue
			}
			first := leadLiterals(sub)
			if sub.Op != syntax.OpLiteral || i+1 >= len(re.Sub) {
				return first
			}
			// What follows a literal makes it longer where it starts with
			// literals too, in the same case.
			rest := leadLiterals(&syntax.Regexp{Op: syntax.OpConcat, Sub: re.Sub[i+1:]})
			if rest == nil {
				return first
			}
			out := make([]lead, 0, len(rest))
			for _, r := range rest {
				if r.fold != first[0].fold {
					return first
				}
				out = append(out, lead{append(append([]rune(nil), first[0].runes...), r.runes...), r.fold})
			}
			return out
		}
	}
	return nil
}

// searchable turns the literals a match starts with into what the text is
// searched for, see literalRun. One literal may be searched for by a part
// of it that starts skip runes in; of several each is searched for from
// its first rune, so that the places found are in the order the matches
// would start in. nil when one of them cannot be searched for, or they
// differ in case.
func searchable(leads []lead) (lits []string, skip int, fold bool) {
	if len(leads) == 0 {
		return nil, 0, false
	}
	fold = leads[0].fold
	if len(leads) == 1 {
		run, skip := literalRun(leads[0].runes, fold, 2)
		if run == "" {
			return nil, 0, false
		}
		return []string{run}, skip, fold
	}
	for _, l := range leads {
		run, skip := literalRun(l.runes, l.fold, 2)
		if l.fold != fold || run == "" || skip != 0 {
			return nil, 0, false
		}
		lits = append(lits, run)
	}
	return lits, 0, fold
}

// neededLiteral is the longest literal, of three bytes at least, that
// every match of re holds: one of the parts of the pattern that follow
// one another at its top.
func neededLiteral(re *syntax.Regexp) (need string, fold bool) {
	for re.Op == syntax.OpCapture {
		re = re.Sub[0]
	}
	if re.Op != syntax.OpConcat {
		return "", false
	}
	for _, sub := range re.Sub {
		for sub.Op == syntax.OpCapture {
			sub = sub.Sub[0]
		}
		if sub.Op != syntax.OpLiteral {
			continue
		}
		f := sub.Flags&syntax.FoldCase != 0
		if run, _ := literalRun(sub.Rune, f, 3); len(run) > len(need) {
			need, fold = run, f
		}
	}
	return need, fold
}

// literalRun is the longest part of the literal lit that can be searched
// for as bytes, of at least min bytes, and the number of runes before it.
// A literal that matches as written is searched for whole. One that
// matches in any case is searched for in lower case among the ASCII
// letters only, so it may hold no other character, and neither k nor s:
// in any case those also match the Kelvin sign and the long s, which are
// not ASCII.
func literalRun(lit []rune, fold bool, min int) (run string, skip int) {
	if !fold {
		if s := string(lit); len(s) >= min {
			return s, 0
		}
		return "", 0
	}
	start := 0
	for i := 0; i <= len(lit); i++ {
		if i < len(lit) {
			if r := lit[i] | 0x20; lit[i] < utf8.RuneSelf && r != 'k' && r != 's' {
				continue
			}
		}
		if i-start > len(run) && i-start >= min {
			run, skip = strings.ToLower(string(lit[start:i])), start
		}
		start = i + 1
	}
	return run, skip
}

// matching is what the matches of one event share: its clock, and the
// lower-case form of each text that a pattern searched in any case.
type matching struct {
	clk   *clock
	lower map[string]string
}

// folded is text with its ASCII letters in lower case, byte for byte.
func (mc *matching) folded(text string) string {
	if low, ok := mc.lower[text]; ok {
		return low
	}
	b := []byte(text)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 0x20
		}
	}
	if mc.lower == nil {
		mc.lower = map[string]string{}
	}
	low := string(b)
	mc.lower[text] = low
	return low
}

// clockReader gives a text to a pattern rune by rune and ends it when the
// time of the event is up, which it asks every few KiB. cut says that is
// how it ended.
type clockReader struct {
	s    string
	i    int
	clk  *clock
	next int
	cut  bool
}

func (r *clockReader) ReadRune() (rune, int, error) {
	if r.i >= r.next {
		if r.clk.over() {
			r.cut = true
			return 0, 0, io.EOF
		}
		r.next = r.i + 4<<10
	}
	if r.i >= len(r.s) {
		return 0, 0, io.EOF
	}
	if c := r.s[r.i]; c < utf8.RuneSelf {
		r.i++
		return rune(c), 1, nil
	}
	c, n := utf8.DecodeRuneInString(r.s[r.i:])
	r.i += n
	return c, n, nil
}

// find is the first match of the pattern in text, as FindStringIndex
// gives it, or nil. cut reports that the time of the event ran out before
// the answer was known; nothing is then said of the text.
func (m *matcher) find(text string, mc *matching) (loc []int, cut bool) {
	if mc.clk.over() {
		return nil, true
	}
	if len(text)*m.insts <= directWork {
		return m.re.FindStringIndex(text), false
	}
	if m.lits != nil {
		return m.findAtLiteral(text, mc)
	}
	if m.need != "" {
		hay := text
		if m.fold {
			hay = mc.folded(text)
		}
		if !strings.Contains(hay, m.need) {
			return nil, false
		}
	}
	return m.scan(text, mc)
}

// scan reads the whole text through the clock.
func (m *matcher) scan(text string, mc *matching) (loc []int, cut bool) {
	r := &clockReader{s: text, clk: mc.clk}
	loc = m.re.FindReaderIndex(r)
	if r.cut {
		return nil, true
	}
	return loc, false
}

// findAtLiteral tries the pattern at every place one of its literals
// stands, the first first, which is where the first match starts if there
// is one. A text made to hold a literal everywhere would cost more this
// way than read once from end to end, so past that much work it is.
func (m *matcher) findAtLiteral(text string, mc *matching) (loc []int, cut bool) {
	hay := text
	if m.fold {
		hay = mc.folded(text)
	}
	// next holds, for each literal, the next place it stands at, -1 for
	// none.
	next := make([]int, len(m.lits))
	for k, lit := range m.lits {
		next[k] = strings.Index(hay, lit)
	}
	spent := 0
	for {
		at := -1
		for k, n := range next {
			if n >= 0 && (at < 0 || n < next[at]) {
				at = k
			}
		}
		if at < 0 {
			return nil, false
		}
		p := next[at]
		if i := strings.Index(hay[p+1:], m.lits[at]); i >= 0 {
			next[at] = p + 1 + i
		} else {
			next[at] = -1
		}
		// The match starts skip runes before the literal.
		start, ok := p, true
		for k := 0; k < m.skip && ok; k++ {
			_, n := utf8.DecodeLastRuneInString(text[:start])
			start, ok = start-n, n > 0
		}
		if !ok {
			continue
		}
		re, begin := m.at, start
		if start > 0 {
			_, n := utf8.DecodeLastRuneInString(text[:start])
			re, begin = m.atCtx, start-n
		}
		r := &clockReader{s: text, i: begin, clk: mc.clk}
		got := re.FindReaderIndex(r)
		if r.cut {
			return nil, true
		}
		if got != nil {
			return []int{start, begin + got[1]}, false
		}
		if spent += r.i - begin + 64; spent > len(text) {
			return m.scan(text, mc)
		}
	}
}

func (r UserRule) compile() (userRule, error) {
	out := userRule{id: r.ID, kind: r.ToolKind, field: r.Field, msg: r.Message, anyLayer: r.AnyLayer}
	switch {
	case !validID(r.ID):
		return out, fmt.Errorf("rule id %q: want 1 to 64 lower-case letters, digits and hyphens", r.ID)
	case builtinRuleIDs[r.ID]:
		return out, fmt.Errorf("rule id %q is the id of a built-in rule", r.ID)
	case !toolKinds[r.ToolKind]:
		return out, fmt.Errorf("rule %s: unknown tool_kind %q", r.ID, r.ToolKind)
	case r.Regex == "":
		return out, fmt.Errorf("rule %s: regex is empty", r.ID)
	}
	switch r.Field {
	case fieldCommand, fieldAny:
	case fieldPath, fieldURL, fieldContent:
		if r.AnyLayer {
			return out, fmt.Errorf("rule %s: any_layer needs field command or any, got %q", r.ID, r.Field)
		}
	default:
		return out, fmt.Errorf("rule %s: field must be command, path, url, content or any, got %q", r.ID, r.Field)
	}
	var err error
	if out.sev, err = ParseSeverity(r.Severity); err != nil {
		return out, fmt.Errorf("rule %s: %w", r.ID, err)
	}
	if out.m, err = compilePattern("regex", r.Regex); err != nil {
		return out, fmt.Errorf("rule %s: %w", r.ID, err)
	}
	if out.msg == "" {
		out.msg = "the user rule " + r.ID + " matched"
	}
	return out, nil
}

// errUnsuppressible marks a suppression that names a rule which cannot be
// suppressed: it is left out, and the rest of its file still loads.
var errUnsuppressible = errors.New("cannot be suppressed")

func (s Suppression) compile() (suppression, error) {
	out := suppression{rule: s.Rule}
	switch {
	case s.Rule == "":
		return out, errors.New("suppress: rule is empty")
	case unsuppressible[s.Rule]:
		return out, fmt.Errorf("suppress: the rule %s %w; the suppression is ignored", s.Rule, errUnsuppressible)
	}
	var err error
	if s.PathRegex != "" {
		if out.path, err = compilePattern("path_regex", s.PathRegex); err != nil {
			return out, fmt.Errorf("suppress %s: %w", s.Rule, err)
		}
	}
	if s.CommandRegex != "" {
		if out.cmd, err = compilePattern("command_regex", s.CommandRegex); err != nil {
			return out, fmt.Errorf("suppress %s: %w", s.Rule, err)
		}
	}
	return out, nil
}

func validIndicator(e string) error {
	if n := len(strings.TrimSpace(e)); n < minIndicatorBytes || n > maxIndicatorBytes {
		return fmt.Errorf("indicator %q: want %d to %d bytes", evidence(e), minIndicatorBytes, maxIndicatorBytes)
	}
	return nil
}

// compile readies rs for the engine. An entry that is not valid, or is
// past the limit on its kind, is left out and named in the errors.
func (rs RuleSet) compile() (compiled, []error) {
	var c compiled
	var errs []error
	seen := map[string]bool{}
	for _, r := range rs.Rules {
		cr, err := r.compile()
		switch {
		case err != nil:
			errs = append(errs, err)
		case seen[cr.id]:
			errs = append(errs, fmt.Errorf("rule id %q is used twice", cr.id))
		case len(c.rules) >= maxUserRules:
			errs = append(errs, fmt.Errorf("rule %s: more than %d rules", cr.id, maxUserRules))
		default:
			seen[cr.id] = true
			c.rules = append(c.rules, cr)
		}
	}
	for _, s := range rs.Suppressions {
		cs, err := s.compile()
		switch {
		case err != nil:
			errs = append(errs, err)
		case len(c.supp) >= maxSuppressions:
			errs = append(errs, fmt.Errorf("suppress %s: more than %d suppressions", cs.rule, maxSuppressions))
		default:
			c.supp = append(c.supp, cs)
		}
	}
	for _, e := range rs.Indicators {
		switch err := validIndicator(e); {
		case err != nil:
			errs = append(errs, err)
		case len(c.indicators) >= maxUserIndicators:
			errs = append(errs, fmt.Errorf("indicator %q: more than %d indicators", e, maxUserIndicators))
		default:
			c.indicators = append(c.indicators, e)
		}
	}
	return c, errs
}

// LoadProblem is one thing LoadRules did not load.
type LoadProblem struct {
	// File is the name of the rules file, without its directory.
	File string
	Err  string
	// Skipped says the whole file was left out; otherwise one entry of it
	// was, and the rest of the file is in force.
	Skipped bool
}

// LoadError is the error of LoadRules: every file and entry it left out.
type LoadError struct {
	Problems []LoadProblem
	// Dir says the directory itself could not be read, so that nothing is
	// known of the rules in it.
	Dir bool
}

func (e *LoadError) Error() string {
	parts := make([]string, len(e.Problems))
	for i, p := range e.Problems {
		parts[i] = p.File + ": " + p.Err
	}
	return "rules not loaded: " + strings.Join(parts, "; ")
}

// Skipped reports that a whole file was left out.
func (e *LoadError) Skipped() bool {
	for _, p := range e.Problems {
		if p.Skipped {
			return true
		}
	}
	return false
}

// ruleFile is the shape of one rules file.
type ruleFile struct {
	Indicators []string      `toml:"indicators"`
	Rule       []UserRule    `toml:"rule"`
	Suppress   []Suppression `toml:"suppress"`
}

// LoadRules reads every *.toml file of dir, in the order of their names,
// into one rule set. The hash is the SHA-256 over the names and contents
// of the files that loaded, in that order, which is the rule set in
// force; a directory that does not exist gives no rules and the hash of no
// files, as an empty one does.
//
// A file that cannot be read, is not valid TOML, has a key that is not
// known, or holds a rule, suppression or indicator that is not valid, is
// left out whole: a rule set with a hole in it would be a guess at what
// its author meant. So is a file that would take the rules, suppressions
// or indicators of all files past their limits, or repeats the id of a
// rule of an earlier file. A suppression that names a rule which cannot
// be suppressed is the one entry left out alone, the rest of its file
// being as its author meant it. The files that loaded are returned
// together with a *LoadError that names every file and entry left out;
// the error is nil when there is none.
func LoadRules(dir string) (RuleSet, [32]byte, error) {
	var rs RuleSet
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return rs, sha256.Sum256(nil), nil
	}
	if err != nil {
		return rs, sha256.Sum256(nil), &LoadError{Dir: true, Problems: []LoadProblem{{File: filepath.Base(dir), Err: err.Error(), Skipped: true}}}
	}
	h := sha256.New()
	var problems []LoadProblem
	ids := map[string]bool{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".toml") {
			continue
		}
		var data []byte
		var rerr error
		// A link could name a file outside the directory, which the daemon
		// does not read.
		if !e.Type().IsRegular() {
			rerr = errors.New("not a regular file")
		} else {
			data, rerr = readCapped(filepath.Join(dir, name))
		}
		if rerr != nil {
			problems = append(problems, LoadProblem{File: name, Err: rerr.Error(), Skipped: true})
			continue
		}
		part, dropped, err := parseRules(data, &rs, ids)
		for _, d := range dropped {
			problems = append(problems, LoadProblem{File: name, Err: d.Error()})
		}
		if err != nil {
			problems = append(problems, LoadProblem{File: name, Err: err.Error(), Skipped: true})
			continue
		}
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(data)))
		_, _ = io.WriteString(h, name) // a hash never fails to write
		_, _ = h.Write([]byte{0})
		_, _ = h.Write(size[:])
		_, _ = h.Write(data)
		for _, r := range part.Rules {
			ids[r.ID] = true
		}
		rs.Rules = append(rs.Rules, part.Rules...)
		rs.Suppressions = append(rs.Suppressions, part.Suppressions...)
		rs.Indicators = append(rs.Indicators, part.Indicators...)
	}
	var sum [32]byte
	h.Sum(sum[:0])
	if len(problems) > 0 {
		return rs, sum, &LoadError{Problems: problems}
	}
	return rs, sum, nil
}

// readCapped reads a rules file of at most maxRulesFileBytes.
func readCapped(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // a file of the rules directory, named by its listing
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxRulesFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxRulesFileBytes {
		return nil, fmt.Errorf("larger than %d bytes", maxRulesFileBytes)
	}
	return data, nil
}

// parseRules reads one rules file. sofar and ids are the rule set and the
// rule ids of the files before it. dropped holds the suppressions left
// out alone, see LoadRules; any other fault is the error, and the file is
// then left out whole.
func parseRules(data []byte, sofar *RuleSet, ids map[string]bool) (part RuleSet, dropped []error, err error) {
	var f ruleFile
	md, err := toml.Decode(string(data), &f)
	if err != nil {
		return part, nil, err
	}
	if undec := md.Undecoded(); len(undec) > 0 {
		keys := make([]string, len(undec))
		for i, k := range undec {
			keys[i] = k.String()
		}
		return part, nil, fmt.Errorf("unknown key %s", strings.Join(keys, ", "))
	}
	own := map[string]bool{}
	for _, r := range f.Rule {
		if _, err := r.compile(); err != nil {
			return part, nil, err
		}
		if ids[r.ID] || own[r.ID] {
			return part, nil, fmt.Errorf("rule id %q is used twice", r.ID)
		}
		own[r.ID] = true
	}
	for _, s := range f.Suppress {
		switch _, err := s.compile(); {
		case errors.Is(err, errUnsuppressible):
			dropped = append(dropped, err)
		case err != nil:
			return part, nil, err
		default:
			part.Suppressions = append(part.Suppressions, s)
		}
	}
	for _, e := range f.Indicators {
		if err := validIndicator(e); err != nil {
			return part, nil, err
		}
	}
	switch {
	case len(sofar.Rules)+len(f.Rule) > maxUserRules:
		return RuleSet{}, dropped, fmt.Errorf("more than %d rules in all files", maxUserRules)
	case len(sofar.Suppressions)+len(part.Suppressions) > maxSuppressions:
		return RuleSet{}, dropped, fmt.Errorf("more than %d suppressions in all files", maxSuppressions)
	case len(sofar.Indicators)+len(f.Indicators) > maxUserIndicators:
		return RuleSet{}, dropped, fmt.Errorf("more than %d indicators in all files", maxUserIndicators)
	}
	part.Rules, part.Indicators = f.Rule, f.Indicators
	return part, dropped, nil
}

// userRules applies the user's rules to a tool_pre event whose command
// has the layers given, nil for none. A rule gives one finding, for the
// first text it matches: the command and its layers in order, then the
// paths, the URLs, the content and the other strings, as its field says.
// When the time of the event runs out the rule being matched and those
// after it are left, and limits names the rule.
func (e *Engine) userRules(ev event.Event, layers []Layer, clk *clock) (out []Finding, limits []string) {
	if ev.Event != event.ToolPre {
		return nil, nil
	}
	type text struct {
		s     string
		layer int
	}
	var command, deep, paths, urls, content, strs []text
	if ev.Command != "" {
		command = []text{{ev.Command, 0}}
	}
	for _, l := range layers {
		if l.Depth > 0 {
			deep = append(deep, text{l.Text, l.Depth})
		}
	}
	for _, p := range ev.Paths {
		paths = append(paths, text{p, 0})
	}
	for _, u := range ev.URLs {
		urls = append(urls, text{u, 0})
	}
	if ev.Content != "" {
		content = []text{{ev.Content, 0}}
	}
	for _, s := range ev.Strings {
		if s != ev.Command && s != ev.Content {
			strs = append(strs, text{s, 0})
		}
	}
	mc := &matching{clk: clk}
	for i := range e.rules {
		r := &e.rules[i]
		if r.kind != "" && r.kind != ev.ToolKind {
			continue
		}
		var groups [][]text
		switch r.field {
		case fieldCommand:
			groups = [][]text{command}
		case fieldPath:
			groups = [][]text{paths}
		case fieldURL:
			groups = [][]text{urls}
		case fieldContent:
			groups = [][]text{content}
		case fieldAny:
			groups = [][]text{command, paths, urls, content, strs}
		}
		if r.anyLayer {
			groups = append([][]text{groups[0], deep}, groups[1:]...)
		}
	texts:
		for _, g := range groups {
			for _, t := range g {
				loc, cut := r.m.find(t.s, mc)
				if cut {
					why := "the user rule " + r.id + " was stopped when the " + eventBudget.String() + " allowed for one event ran out"
					if left := len(e.rules) - i - 1; left > 0 {
						why += ", and the " + plural(left, "user rule") + " after it did not run"
					}
					return out, []string{why}
				}
				if loc != nil {
					out = append(out, Finding{Rule: r.id, Severity: r.sev, Message: r.msg, Layer: t.layer, Evidence: evidence(t.s[loc[0]:loc[1]])})
					break texts
				}
			}
		}
	}
	return out, nil
}

// suppress drops the findings the user's suppressions cover. A pattern
// that the time of the event does not let read a whole text does not
// match it: a finding is not dropped on a guess.
func (e *Engine) suppress(ev event.Event, fs []Finding, clk *clock) []Finding {
	if len(e.supp) == 0 || len(fs) == 0 {
		return fs
	}
	mc := &matching{clk: clk}
	matches := func(m *matcher, texts ...string) bool {
		for _, t := range texts {
			if loc, cut := m.find(t, mc); !cut && loc != nil {
				return true
			}
		}
		return false
	}
	// A suppression is tried once for the event, when the first finding of
	// its rule comes up.
	tried := make([]int8, len(e.supp))
	covered := func(rule string) bool {
		for i := range e.supp {
			s := &e.supp[i]
			if s.rule != rule {
				continue
			}
			if tried[i] == 0 {
				tried[i] = -1
				if (s.path == nil || matches(s.path, ev.Paths...)) && (s.cmd == nil || matches(s.cmd, ev.Command)) {
					tried[i] = 1
				}
			}
			if tried[i] > 0 {
				return true
			}
		}
		return false
	}
	kept := fs[:0]
	for _, f := range fs {
		if unsuppressible[f.Rule] || !covered(f.Rule) {
			kept = append(kept, f)
		}
	}
	return kept
}
