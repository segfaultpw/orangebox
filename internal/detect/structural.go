package detect

import (
	"fmt"
	"math"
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
// Lang counting as shell, that is not Weak: they say what running the
// text would do, and a weak layer may never run. The rules on characters
// and tokens apply to every layer.
func structural(l Layer, s Script) []Finding {
	rs := &rules{layer: l.Depth}
	shell := l.Lang == "" || l.Lang == LangShell
	if !shell {
		rs.hiddenInText(l.Text)
		rs.highEntropy(l.Text)
		return rs.out
	}
	if l.Depth == 0 && !s.Parsed {
		rs.add(ruleUnparseable, Low, "the shell parser could not read the command; it was analysed as plain words", l.Text)
	}
	if !l.Weak {
		for _, p := range s.Pipelines {
			rs.pipeline(p)
			for i := range p {
				rs.command(&p[i])
			}
		}
	}
	rs.hiddenUnicode(s)
	rs.highEntropy(l.Text)
	return rs.out
}

// rules collects the findings of one layer.
type rules struct {
	layer int
	out   []Finding
	fired map[string]bool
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
	if !rs.done(rulePipeToShell) {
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
		return base + " runs decoded data from a here-document", true
	}
	return "", false
}

// runsSubstitution reports an interpreter whose whole program is the
// output of a command or process substitution, as in bash <(curl ...) or
// sh -c "$(curl ...)". source and eval are left out: loading what a tool
// prints, as in source <(kubectl completion bash), is routine.
func runsSubstitution(c *Cmd, base string) bool {
	if base == "source" || base == "." {
		return false
	}
	if i, ok := program(c, base); ok && c.argInfo(i).subst {
		return true
	}
	return c.doc.subst && runsStdin(c)
}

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
		switch strings.TrimSuffix(name, "+") {
		case "HISTSIZE", "HISTFILESIZE":
			if val != "" && strings.Trim(val, "0") == "" {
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

// hiddenUnicode looks for characters that hide what a command name, path
// or assignment says: format characters, which are invisible and include
// the bidirectional controls, and runs of letters that mix Latin with
// Cyrillic or Greek, which look like plain ASCII.
func (rs *rules) hiddenUnicode(s Script) {
	for _, p := range s.Pipelines {
		for i := range p {
			c := &p[i]
			if rs.hidden(c.Name, "a command name") {
				return
			}
			for _, a := range c.Args {
				if isPathLike(a) && rs.hidden(a, "a path") {
					return
				}
			}
			for _, r := range c.Redirects {
				if rs.hidden(r.Target, "a redirection target") {
					return
				}
			}
			for _, a := range c.Assigns {
				if rs.hidden(a, "an assignment") {
					return
				}
			}
		}
	}
}

// hiddenInText is hiddenUnicode for program text in another language: it
// checks the path-like tokens, split at whitespace and quotes.
func (rs *rules) hiddenInText(text string) {
	start := 0
	for i := 0; i <= len(text); i++ {
		if i < len(text) && !isSpace(text[i]) && strings.IndexByte("'\"`", text[i]) < 0 {
			continue
		}
		if tok := text[start:i]; isPathLike(tok) && rs.hidden(tok, "a path") {
			return
		}
		start = i + 1
	}
}

func (rs *rules) hidden(v, where string) bool {
	what, ok := hiddenChars(v)
	if ok {
		rs.add(ruleHiddenUnicode, High, what+" in "+where, strconv.Quote(evidence(v)))
	}
	return ok
}

func isPathLike(s string) bool {
	return strings.IndexByte(s, '/') >= 0 || strings.HasPrefix(s, ".") || strings.HasPrefix(s, "~")
}

const (
	scriptLatin = 1 << iota
	scriptCyrillic
	scriptGreek
)

// hiddenChars describes the first hiding character or mixed-script run
// of letters in s. Any other character ends a run, so "Отчет_final.docx"
// is three runs in one script each, while "сurl" with a Cyrillic с is one
// mixed run.
func hiddenChars(s string) (string, bool) {
	scripts := 0
	for _, r := range s {
		switch {
		case 'a' <= r && r <= 'z' || 'A' <= r && r <= 'Z':
			scripts |= scriptLatin
		case r < utf8.RuneSelf:
			scripts = 0
		case unicode.Is(unicode.Cf, r):
			if isBidiControl(r) {
				return fmt.Sprintf("bidirectional control character U+%04X", r), true
			}
			return fmt.Sprintf("invisible character U+%04X", r), true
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
			return "a word mixing Latin, Cyrillic or Greek letters", true
		}
	}
	return "", false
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
