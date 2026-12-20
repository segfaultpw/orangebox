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
	"strconv"
	"strings"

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
	// maxRuleWork bounds one match of a pattern against a text, as the
	// product of their lengths in bytes: RE2 takes time linear in that
	// product at worst, about 5 ns for each unit as measured, and a match
	// cannot be stopped once it has started. So one match takes under
	// 100 ms. A pattern of 16 bytes reads 1 MiB of text, the most a tool
	// input holds by default, one of 64 bytes 256 KiB, and the longest, of
	// 1,024 bytes, 16 KiB.
	maxRuleWork = 16 << 20
)

// unsuppressible are the rules no suppression drops: the ones that say
// the record itself or the analysis is at stake.
var unsuppressible = map[string]bool{
	ruleOversightTamper: true, ruleAnalysisLimit: true, ruleAnalysisError: true, RuleRulesLoadError: true,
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
	re          *regexp.Regexp
	msg         string
	anyLayer    bool
}

// suppression is a Suppression ready to match; path and cmd are nil when
// not set.
type suppression struct {
	rule      string
	path, cmd *regexp.Regexp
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

// pattern compiles one regular expression of a rules file. RE2 has no
// backtracking: a match takes time linear in the text.
func pattern(key, expr string) (*regexp.Regexp, error) {
	if len(expr) > maxRegexBytes {
		return nil, fmt.Errorf("%s is %d bytes long, the limit is %d", key, len(expr), maxRegexBytes)
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", key, err)
	}
	return re, nil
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
	if out.re, err = pattern("regex", r.Regex); err != nil {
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
		if out.path, err = pattern("path_regex", s.PathRegex); err != nil {
			return out, fmt.Errorf("suppress %s: %w", s.Rule, err)
		}
	}
	if s.CommandRegex != "" {
		if out.cmd, err = pattern("command_regex", s.CommandRegex); err != nil {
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
// of those files, in that order; a directory that does not exist gives no
// rules and a zero hash.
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
		return rs, [32]byte{}, nil
	}
	if err != nil {
		return rs, [32]byte{}, &LoadError{Problems: []LoadProblem{{File: filepath.Base(dir), Err: err.Error(), Skipped: true}}}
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
		var size [8]byte
		binary.BigEndian.PutUint64(size[:], uint64(len(data)))
		_, _ = io.WriteString(h, name) // a hash never fails to write
		_, _ = h.Write([]byte{0})
		_, _ = h.Write(size[:])
		_, _ = h.Write(data)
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

// bounded is text cut to what the pattern re may read of it within
// maxRuleWork; cut reports that it was cut.
func bounded(re *regexp.Regexp, text string) (head string, cut bool) {
	if limit := maxRuleWork / max(len(re.String()), 1); len(text) > limit {
		return text[:limit], true
	}
	return text, false
}

// userRules applies the user's rules to a tool_pre event whose command
// has the layers given, nil for none. A rule gives one finding, for the
// first text it matches: the command and its layers in order, then the
// paths, the URLs, the content and the other strings, as its field says.
// A text too long to match within maxRuleWork is matched up to there, and
// limits says so, as it does for the rules the clock left out.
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
	short := false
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
				if clk.expired(cutUserRules) {
					return out, limits
				}
				head, cut := bounded(r.re, t.s)
				if cut && !short {
					short = true
					limits = append(limits, "the user rule "+r.id+" read only the first "+strconv.Itoa(len(head))+" bytes of a text of "+strconv.Itoa(len(t.s)))
				}
				if loc := r.re.FindStringIndex(head); loc != nil {
					out = append(out, Finding{Rule: r.id, Severity: r.sev, Message: r.msg, Layer: t.layer, Evidence: evidence(head[loc[0]:loc[1]])})
					break texts
				}
			}
		}
	}
	return out, limits
}

// suppress drops the findings the user's suppressions cover. A pattern
// that cannot read a whole text within maxRuleWork does not match it: a
// finding is not dropped on a guess.
func (e *Engine) suppress(ev event.Event, fs []Finding) []Finding {
	if len(e.supp) == 0 || len(fs) == 0 {
		return fs
	}
	matches := func(re *regexp.Regexp, texts ...string) bool {
		for _, t := range texts {
			if _, cut := bounded(re, t); !cut && re.MatchString(t) {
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
