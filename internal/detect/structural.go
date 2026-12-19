package detect

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Structural rule ids.
const (
	rulePipeToShell        = "pipe-to-shell"
	ruleDecodeThenExecute  = "decode-then-execute"
	ruleEvalVariable       = "eval-variable"
	ruleDynamicCommandName = "dynamic-command-name"
	ruleHighEntropyToken   = "high-entropy-token"
	ruleHiddenUnicode      = "hidden-unicode"
	ruleHistoryEvasion     = "history-evasion"
	ruleUnparseable        = "unparseable-command"
)

// structural applies the rules that judge the shape of a command rather
// than what it touches. s is l.Text parsed with ParseShell; it is not read
// for a layer in another language. Each rule fires at most once per layer.
//
// The rules that read shell structure apply only to shell text, an empty
// Lang counting as shell. They say what running the text would do, so on
// a Weak layer, which may never run, their findings are capped at medium
// and say so. The rules on characters and tokens apply to every layer at
// full severity.
func structural(l Layer, s Script) []Finding {
	rs := &rules{layer: l.Depth, weak: l.Weak}
	rs.invisible(l.Text)
	shell := l.Lang == "" || l.Lang == LangShell
	if !shell {
		rs.mixedScriptInText(l.Text)
		rs.highEntropy(l.Text)
		return rs.out
	}
	if l.Depth == 0 && !s.Parsed {
		rs.add(ruleUnparseable, Low, "the shell parser could not read the command; it was analysed as plain words", l.Text)
	}
	for _, p := range s.Pipelines {
		rs.pipeline(p)
		for i := range p {
			rs.command(&p[i])
		}
	}
	rs.mixedScript(s)
	rs.highEntropy(l.Text)
	return rs.out
}

// rules collects the findings of one layer.
type rules struct {
	layer int
	weak  bool
	out   []Finding
	fired map[string]bool
}

// weakSuffix ends the message of a finding capped because its layer may
// never run.
const weakSuffix = " (found in an argument that may not be executed)"

// assertsExecution lists the rules whose findings say the text runs.
var assertsExecution = map[string]bool{
	rulePipeToShell: true, ruleDecodeThenExecute: true, ruleEvalVariable: true,
	ruleDynamicCommandName: true, ruleHistoryEvasion: true,
}

func (rs *rules) done(rule string) bool { return rs.fired[rule] }

func (rs *rules) add(rule string, sev Severity, msg, ev string) {
	if rs.fired[rule] {
		return
	}
	if rs.fired == nil {
		rs.fired = map[string]bool{}
	}
	rs.fired[rule] = true
	if rs.weak && assertsExecution[rule] {
		sev = min(sev, Medium)
		msg += weakSuffix
	}
	rs.out = append(rs.out, Finding{Rule: rule, Severity: sev, Message: msg, Layer: rs.layer, Evidence: evidence(ev)})
}

func (rs *rules) pipeline(p []Cmd) {
	if len(p) < 2 {
		return
	}
	last := &p[len(p)-1]
	if !runsStdin(last) {
		return
	}
	base := baseName(last.Name)
	// source loading what a local tool prints is routine; only a fetched
	// script counts.
	sourced := base == "source" || base == "."
	if !rs.done(rulePipeToShell) && (!sourced || slices.ContainsFunc(p[:len(p)-1], isFetcher)) {
		rs.add(rulePipeToShell, High, "pipeline output is run by "+base, renderPipeline(p))
	}
	if rs.done(ruleDecodeThenExecute) {
		return
	}
	for k := range p[:len(p)-1] {
		if isDecoder(p[k]) {
			rs.add(ruleDecodeThenExecute, Critical, "decoded data is piped into "+base, renderPipeline(p))
			return
		}
	}
}

func (rs *rules) command(c *Cmd) {
	base := baseName(c.Name)
	if !rs.done(ruleDecodeThenExecute) {
		if what, ok := runsDecoded(c, base); ok {
			rs.add(ruleDecodeThenExecute, Critical, what, renderCmd(c))
		}
	}
	if !rs.done(rulePipeToShell) && runsSubstitution(c, base) {
		rs.add(rulePipeToShell, High, "command output is run by "+base, renderCmd(c))
	}
	if !rs.done(ruleEvalVariable) && base == "eval" {
		for _, a := range c.args {
			if a.param {
				rs.add(ruleEvalVariable, Medium, "eval runs code taken from a variable", renderCmd(c))
				break
			}
		}
	}
	if !rs.done(ruleDynamicCommandName) && c.Dynamic {
		rs.add(ruleDynamicCommandName, Medium, "the program run is decided at run time", c.Name)
	}
	if !rs.done(ruleHistoryEvasion) && evadesHistory(c, base) {
		rs.add(ruleHistoryEvasion, Medium, "shell history is disabled or cleared", renderCmd(c))
	}
}

func baseName(name string) string { return name[strings.LastIndexByte(name, '/')+1:] }

func isRuby(name string) bool { return isVersioned(name, "ruby") }

// isInterpreter reports a program that runs code it is given: a shell,
// python, perl, node or ruby, or the source builtin.
func isInterpreter(base string) bool {
	return shells[base] || isPython(base) || isPerl(base) || isNode(base) || isRuby(base) ||
		base == "source" || base == "."
}

// argWords gives c's arguments as words whose pos is their index.
func argWords(c *Cmd) []word {
	ws := make([]word, len(c.Args))
	for i, a := range c.Args {
		ws[i] = word{val: a, pos: i}
	}
	return ws
}

func (c *Cmd) argInfo(i int) wordInfo {
	if i >= 0 && i < len(c.args) {
		return c.args[i]
	}
	return wordInfo{}
}

// runsStdin reports an interpreter that reads its program from standard
// input.
func runsStdin(c *Cmd) bool {
	base := baseName(c.Name)
	if !isInterpreter(base) {
		return false
	}
	ws := argWords(c)
	switch {
	case base == "source" || base == ".":
		ops := operands(ws, "")
		return len(ops) > 0 && isStdinName(ops[0].val)
	case isRuby(base):
		if hasShortFlag(ws, 'e') {
			return false
		}
		ops := operands(ws, "ICEFrx")
		return len(ops) == 0 || isStdinName(ops[0].val)
	}
	return readsStdin(base, ws)
}

// program finds the argument holding the program an interpreter runs: the
// script of -c or -e, or else the file named by the first operand.
func program(c *Cmd, base string) (int, bool) {
	if !isInterpreter(base) && base != "su" && base != "runuser" {
		return 0, false
	}
	ws := argWords(c)
	var x word
	var ok bool
	var withArg string
	switch {
	case shells[base]:
		x, ok, _ = shellScript(ws)
		withArg = "oO"
	case isPython(base):
		x, ok, _ = pythonCode(ws)
		withArg = "WX"
	case isPerl(base):
		x, ok, _ = perlCode(ws)
		withArg = "IMm"
	case isNode(base):
		x, ok, _ = nodeCode(ws)
		withArg = "r"
	case isRuby(base):
		x, ok, _ = optionArg(ws, 'e', "", "ICEFrx")
		withArg = "ICEFrx"
	case base == "su" || base == "runuser":
		x, ok, _ = optionArg(ws, 'c', "command", "gGsuw")
		return x.pos, ok
	}
	if ok {
		return x.pos, true
	}
	if ops := operands(ws, withArg); len(ops) > 0 {
		return ops[0].pos, true
	}
	return 0, false
}

// runsDecoded reports a command that runs the output of a decoder taken
// from a command or process substitution: as its own name, as the code of
// eval, or as the program of an interpreter, on its command line or as its
// here-document.
func runsDecoded(c *Cmd, base string) (string, bool) {
	if c.name.decoded {
		return "the command run is decoded data", true
	}
	if base == "eval" {
		for _, a := range c.args {
			if a.decoded {
				return "eval runs decoded data", true
			}
		}
		return "", false
	}
	if i, ok := program(c, base); ok && c.argInfo(i).decoded {
		return base + " runs decoded data", true
	}
	if c.doc.decoded && runsStdin(c) {
		return base + " runs decoded data from its standard input", true
	}
	if i, joined, ok := remoteCommand(c, base); ok {
		if !joined {
			return base + " runs decoded data elsewhere", c.argInfo(i).decoded
		}
		for ; i < len(c.args); i++ {
			if c.args[i].decoded {
				return base + " runs decoded data elsewhere", true
			}
		}
	}
	return "", false
}

// remoteCommand finds the command that ssh, or docker, podman or kubectl
// exec, runs elsewhere: the index of its first word, and whether the
// words are joined into a string a shell reads, as ssh does, rather than
// run as a program and its arguments.
func remoteCommand(c *Cmd, base string) (int, bool, bool) {
	ws := argWords(c)
	switch base {
	case "ssh":
		if ops := operands(ws, "bcDEeFIiJLlmOopQRSWw"); len(ops) > 1 {
			return ops[1].pos, true, true
		}
	case "docker", "podman":
		if len(ws) > 0 && ws[0].val == "exec" {
			if ops := operands(ws[1:], "euw"); len(ops) > 1 {
				return ops[1].pos, false, true
			}
		}
	case "kubectl":
		if len(ws) > 0 && ws[0].val == "exec" {
			for j, w := range ws {
				if w.val == "--" && j+1 < len(ws) {
					return j + 1, false, true
				}
			}
			if ops := operands(ws[1:], "cn"); len(ops) > 1 {
				return ops[1].pos, false, true
			}
		}
	}
	return 0, false, false
}

// runsSubstitution reports an interpreter whose whole program is the
// output of a command or process substitution, as in bash <(curl ...) or
// sh -c "$(curl ...)", and a remote command that is. eval is left out,
// and source counts only when the output was fetched from the network:
// loading what a local tool prints, as in eval "$(ssh-agent -s)" or
// source <(kubectl completion bash), is routine.
func runsSubstitution(c *Cmd, base string) bool {
	if base == "source" || base == "." {
		i, ok := program(c, base)
		return ok && c.argInfo(i).fetched || c.doc.fetched && runsStdin(c)
	}
	if i, ok := program(c, base); ok && c.argInfo(i).subst {
		return true
	}
	if i, _, ok := remoteCommand(c, base); ok && c.argInfo(i).subst {
		return true
	}
	return c.doc.subst && runsStdin(c)
}

// fetchers download data or talk to a remote host.
var fetchers = map[string]bool{
	"curl": true, "wget": true, "fetch": true, "aria2c": true, "http": true, "https": true,
	"nc": true, "ncat": true, "socat": true, "ssh": true, "scp": true, "ftp": true, "tftp": true,
	"lwp-download": true,
}

func isFetcher(c Cmd) bool { return fetchers[baseName(c.Name)] }

// isDecoder reports a command that decodes or decompresses its input:
// base64, base32 or basenc with -d, xxd -r, openssl with -d, gunzip, zcat
// or gzip -d.
func isDecoder(c Cmd) bool {
	base := baseName(c.Name)
	switch base {
	case "base64", "base32", "basenc", "xxd", "openssl", "gunzip", "zcat", "gzip":
	default:
		return false
	}
	ws := argWords(&c)
	switch base {
	case "base64":
		return hasShortFlag(ws, 'd') || hasShortFlag(ws, 'D') || hasLongPrefix(ws, "--decode")
	case "base32", "basenc":
		return hasShortFlag(ws, 'd') || hasLongPrefix(ws, "--decode")
	case "xxd":
		rev, _, _ := xxdFlags(ws)
		return rev
	case "openssl":
		return hasWord(ws, "-d")
	case "gzip":
		return hasShortFlag(ws, 'd') || hasLongPrefix(ws, "--decompress")
	}
	return true
}

// evadesHistory reports a command that stops the shell from recording
// history or erases it.
func evadesHistory(c *Cmd, base string) bool {
	for _, a := range c.Assigns {
		name, val, _ := strings.Cut(a, "=")
		switch name {
		case "HISTSIZE", "HISTFILESIZE":
			if isZero(val) {
				return true
			}
		case "HISTFILE":
			if val == "" || val == "/dev/null" {
				return true
			}
		}
	}
	switch base {
	case "unset":
		for _, a := range c.Args {
			if a == "HISTFILE" {
				return true
			}
		}
	case "set":
		for i, a := range c.Args {
			if a == "+o" && i+1 < len(c.Args) && c.Args[i+1] == "history" {
				return true
			}
		}
	case "history":
		return hasShortFlag(argWords(c), 'c')
	}
	return false
}

// isZero reports a value bash reads as the integer zero: blanks around an
// optional sign and one or more zeros.
func isZero(v string) bool {
	v = strings.Trim(v, " \t")
	if v != "" && (v[0] == '+' || v[0] == '-') {
		v = v[1:]
	}
	return v != "" && strings.Trim(v, "0") == ""
}

// invisible looks for format characters in the text: they are invisible,
// and include the bidirectional controls that make text read differently
// from how it runs. Zero-width joiners between non-ASCII characters, as in
// emoji sequences, and tag characters after a flag are how those are
// written and are left alone.
func (rs *rules) invisible(text string) {
	prev := rune(0)
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		if r >= utf8.RuneSelf && unicode.Is(unicode.Cf, r) && !joins(text, i, size, prev, r) {
			what := fmt.Sprintf("invisible character U+%04X", r)
			if isBidiControl(r) {
				what = fmt.Sprintf("bidirectional control character U+%04X", r)
			}
			rs.add(ruleHiddenUnicode, High, what+" in the command", strconv.Quote(around(text, i, size)))
			return
		}
		prev = r
		i += size
	}
}

func joins(text string, i, size int, prev, r rune) bool {
	switch {
	case r == 0x200C || r == 0x200D:
		next, _ := utf8.DecodeRuneInString(text[i+size:])
		return prev >= utf8.RuneSelf && next >= utf8.RuneSelf && next != utf8.RuneError
	case r >= 0xE0020 && r <= 0xE007F:
		return prev == 0x1F3F4 || prev >= 0xE0020 && prev <= 0xE007F
	}
	return false
}

// around is the text near the character at i, for evidence.
func around(text string, i, size int) string {
	start, end := max(0, i-40), min(len(text), i+size+40)
	for start < i && !utf8.RuneStart(text[start]) {
		start++
	}
	for end < len(text) && !utf8.RuneStart(text[end]) {
		end++
	}
	return text[start:end]
}

// mixedScript looks for words that mix Latin with Cyrillic or Greek
// letters, which look like plain ASCII, in command names, paths,
// redirection targets and assignments.
func (rs *rules) mixedScript(s Script) {
	for _, p := range s.Pipelines {
		for i := range p {
			c := &p[i]
			if rs.mixed(c.Name, "a command name") {
				return
			}
			for _, a := range c.Args {
				if isPathLike(a) && rs.mixed(a, "a path") {
					return
				}
			}
			for _, r := range c.Redirects {
				if rs.mixed(r.Target, "a redirection target") {
					return
				}
			}
			for _, a := range c.Assigns {
				if rs.mixed(a, "an assignment") {
					return
				}
			}
		}
	}
}

// mixedScriptInText is mixedScript for program text in another language:
// it checks the path-like tokens, split at whitespace and quotes.
func (rs *rules) mixedScriptInText(text string) {
	start := 0
	for i := 0; i <= len(text); i++ {
		if i < len(text) && !isSpace(text[i]) && strings.IndexByte("'\"`", text[i]) < 0 {
			continue
		}
		if tok := text[start:i]; isPathLike(tok) && rs.mixed(tok, "a path") {
			return
		}
		start = i + 1
	}
}

func (rs *rules) mixed(v, where string) bool {
	if rs.done(ruleHiddenUnicode) || !mixesScripts(v) {
		return rs.done(ruleHiddenUnicode)
	}
	rs.add(ruleHiddenUnicode, High, "a word mixing Latin, Cyrillic or Greek letters in "+where, strconv.Quote(evidence(v)))
	return true
}

func isPathLike(s string) bool {
	return strings.IndexByte(s, '/') >= 0 || strings.HasPrefix(s, ".") || strings.HasPrefix(s, "~")
}

const (
	scriptLatin = 1 << iota
	scriptCyrillic
	scriptGreek
)

// mixesScripts reports a run of letters in s that mixes Latin with
// Cyrillic or Greek. Any other character ends a run, so
// "Отчет_final.docx" is three runs in one script each, while "сurl" with a
// Cyrillic с is one mixed run.
func mixesScripts(s string) bool {
	scripts := 0
	for _, r := range s {
		switch {
		case 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z':
			scripts |= scriptLatin
		case r < utf8.RuneSelf:
			scripts = 0
		case unicode.Is(unicode.Latin, r):
			scripts |= scriptLatin
		case unicode.Is(unicode.Cyrillic, r):
			scripts |= scriptCyrillic
		case unicode.Is(unicode.Greek, r):
			scripts |= scriptGreek
		default:
			scripts = 0
		}
		if scripts&(scripts-1) != 0 {
			return true
		}
	}
	return false
}

func isBidiControl(r rune) bool {
	return r == 0x061C || r == 0x200E || r == 0x200F || r >= 0x202A && r <= 0x202E || r >= 0x2066 && r <= 0x2069
}

const (
	// minEntropyToken is the shortest token high-entropy-token considers.
	minEntropyToken = 64
	// maxTokenEntropy is the entropy, in bits per character, above which a
	// token reads as random data. Hex digests stay at or below 4, English
	// and paths well below; base64 of random bytes is near 6.
	maxTokenEntropy = 4.5
)

// highEntropy looks for a long token of random-looking characters: an
// encoded payload or a secret. Tokens are runs of printable ASCII
// separated by whitespace, quotes and shell operators; other characters
// end a token, so text in other scripts is never a token.
func (rs *rules) highEntropy(text string) {
	start := 0
	for i := 0; i <= len(text); i++ {
		if i < len(text) && isTokenByte(text[i]) {
			continue
		}
		if tok := text[start:i]; len(tok) >= minEntropyToken {
			if h := entropy(tok); h > maxTokenEntropy {
				rs.add(ruleHighEntropyToken, Low,
					fmt.Sprintf("random-looking token of %d characters (%.2f bits per character)", len(tok), h), tok)
				return
			}
		}
		start = i + 1
	}
}

func isTokenByte(c byte) bool {
	return c > ' ' && c < 0x7f && strings.IndexByte("'\"`;|&()<>", c) < 0
}

// entropy is the Shannon entropy of s in bits per byte.
func entropy(s string) float64 {
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	h := 0.0
	for _, k := range counts {
		if k > 0 {
			p := float64(k) / n
			h -= p * math.Log2(p)
		}
	}
	return h
}

// renderCmd writes c for evidence, wrappers first, stopping once it is
// longer than evidence keeps.
func renderCmd(c *Cmd) string {
	var sb strings.Builder
	writeCmd(&sb, c)
	return sb.String()
}

func renderPipeline(p []Cmd) string {
	var sb strings.Builder
	for i := range p {
		if i > 0 {
			sb.WriteString(" | ")
		}
		writeCmd(&sb, &p[i])
		if sb.Len() > maxEvidence {
			break
		}
	}
	return sb.String()
}

func writeCmd(sb *strings.Builder, c *Cmd) {
	n := 0
	put := func(v string) bool {
		if n > 0 {
			sb.WriteByte(' ')
		}
		n++
		sb.WriteString(v[:min(len(v), maxEvidence+utf8.UTFMax)])
		return sb.Len() <= maxEvidence
	}
	for _, w := range c.Wrappers {
		if !put(w) {
			return
		}
	}
	if !put(c.Name) {
		return
	}
	for _, a := range c.Args {
		if !put(a) {
			return
		}
	}
}
