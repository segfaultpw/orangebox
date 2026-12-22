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
// The rules that read shell structure apply only to shell text that is not
// Data, an empty Lang counting as shell: decoded output that nothing runs
// is no command, whatever it looks like when read as one. They say what
// running the text would do, so on a Weak layer, which may never run, their
// findings are capped at medium and say so. The rules on characters and
// tokens apply to every layer at full severity.
func structural(l Layer, s Script) []Finding { return structuralTimed(l, s, nil) }

// structuralTimed is structural under the clock of an event: once it has
// run out the pipelines not yet read are left out, and the clock says so.
func structuralTimed(l Layer, s Script, clk *clock) []Finding {
	rs := &rules{layer: l.Depth, weak: l.Weak}
	rs.invisible(l.Text)
	if !isShellCode(l) {
		rs.pathTokens(l.Text, true)
		rs.highEntropy(l.Text)
		return rs.out
	}
	switch {
	case l.Depth != 0 || s.Parsed:
	case len(l.Text) > maxParseBytes:
		// Length is the one cause the sender chooses freely: padding a
		// command past the bound takes the values of its variables, and
		// with them findings such as a delete of /, out of the analysis.
		rs.add(ruleUnparseable, Medium, "the command is longer than the 256 KiB the shell parser reads; it was analysed as plain words, without the values of variables, loops or functions", l.Text)
	default:
		rs.add(ruleUnparseable, Low, "the shell parser could not read the command; it was analysed as plain words", l.Text)
	}
	for _, p := range s.Pipelines {
		if clk.tick(cutStructural) {
			break
		}
		rs.pipeline(p)
		for i := range p {
			rs.command(&p[i])
		}
	}
	rs.mixedScript(s)
	rs.pathTokens(l.Text, false)
	rs.highEntropy(l.Text)
	return rs.out
}

// isShellCode reports a layer whose text is a shell command that may run.
func isShellCode(l Layer) bool {
	return (l.Lang == "" || l.Lang == LangShell) && !l.Data
}

// rules collects the findings of one layer, or of one tool event.
type rules struct {
	layer int
	weak  bool
	// data marks a layer that is decoded text nothing is seen to run.
	data bool
	// category marks the collector of the category rules, every one of
	// which is capped on a Weak or Data layer.
	category bool
	out      []Finding
	// fired maps a rule to the index of its finding in out.
	fired map[string]int
}

// weakSuffix ends the message of a finding capped because its layer may
// never run.
const weakSuffix = " (found in an argument that may not be executed)"

// dataSuffix ends the message of a finding capped because its layer is
// decoded text that nothing is seen to run.
const dataSuffix = " (found in decoded data that nothing is seen to run)"

// assertsExecution lists the rules whose findings say the text runs.
var assertsExecution = map[string]bool{
	rulePipeToShell: true, ruleDecodeThenExecute: true, ruleEvalVariable: true,
	ruleDynamicCommandName: true, ruleHistoryEvasion: true,
}

func (rs *rules) done(rule string) bool {
	_, ok := rs.fired[rule]
	return ok
}

// add records a finding. A rule fires once per layer: a later match
// replaces the finding only when it is more severe after capping.
// oversight-tamper is never capped: touching the recorder is the one thing
// worth an alert wherever it is found.
func (rs *rules) add(rule string, sev Severity, msg, ev string) {
	switch {
	case rule == ruleOversightTamper:
	case rs.weak && (rs.category || assertsExecution[rule]):
		sev = min(sev, Medium)
		msg += weakSuffix
	case rs.data && rs.category:
		sev = min(sev, Medium)
		msg += dataSuffix
	}
	if i, ok := rs.fired[rule]; ok {
		if sev > rs.out[i].Severity {
			rs.out[i] = Finding{Rule: rule, Severity: sev, Message: msg, Layer: rs.layer, Evidence: evidence(ev)}
		}
		return
	}
	if rs.fired == nil {
		rs.fired = map[string]int{}
	}
	rs.fired[rule] = len(rs.out)
	rs.out = append(rs.out, Finding{Rule: rule, Severity: sev, Message: msg, Layer: rs.layer, Evidence: evidence(ev)})
}

func (rs *rules) pipeline(p []Cmd) {
	// The stage that runs its input need not be the last: what a shell
	// prints is often piped on, as in curl ... | bash | tee log.
	at := -1
	for k := 1; k < len(p); k++ {
		if runsStdin(&p[k]) {
			at = k
			break
		}
	}
	if at < 0 {
		return
	}
	base := baseName(p[at].Name)
	// source loading what a local tool prints is routine; only a fetched
	// script counts.
	sourced := base == "source" || base == "."
	if !rs.done(rulePipeToShell) && (!sourced || slices.ContainsFunc(p[:at], isFetcher)) {
		rs.add(rulePipeToShell, High, "pipeline output is run by "+base, renderPipeline(p))
	}
	if rs.done(ruleDecodeThenExecute) {
		return
	}
	for k := range p[:at] {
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
	if !rs.done(rulePipeToShell) && runsFetched(c, base) {
		msg := "data fetched from the network is run by " + base
		if c.name.fetched {
			msg = "data fetched from the network is run directly as a command"
		}
		rs.add(rulePipeToShell, High, msg, renderCmd(c))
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
// python, perl, node, ruby or osascript, or the source builtin.
func isInterpreter(base string) bool {
	return shells[base] || isPython(base) || isPerl(base) || isNode(base) || isRuby(base) ||
		isAppleScript(base) || base == "source" || base == "."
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
	case isAppleScript(base):
		x, ok, _ = osaCode(ws)
		withArg = "ls"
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
	var ops []word
	const n = 2
	switch base {
	case "ssh":
		_, rest := sshParse(argWords(c))
		if len(rest) == 0 {
			return 0, false, false
		}
		return rest[0].pos, true, true
	case "docker", "podman":
		ops = remoteOperands(argWords(c), "euw", containerLong)
	case "kubectl":
		ops = remoteOperands(argWords(c), "cn", kubectlLong)
	default:
		return 0, false, false
	}
	if len(ops) <= n || ops[0].val != "exec" {
		return 0, false, false
	}
	return ops[n].pos, false, true
}

var (
	containerLong = map[string]bool{"--user": true, "--workdir": true, "--env": true, "--env-file": true, "--detach-keys": true}
	kubectlLong   = map[string]bool{"--namespace": true, "--container": true, "--context": true, "--kubeconfig": true}
)

// remoteOperands returns the operands of args: an option given as
// --name=value is one word, and the value of a short option in withArg or
// a long option in long is skipped. Everything after "--" is an operand.
func remoteOperands(args []word, withArg string, long map[string]bool) []word {
	var out []word
	for i := 0; i < len(args); i++ {
		v := args[i].val
		switch {
		case v == "--":
			return append(out, args[i+1:]...)
		case strings.HasPrefix(v, "--"):
			if long[v] {
				i++
			}
		case len(v) > 1 && v[0] == '-':
			if len(v) == 2 && strings.IndexByte(withArg, v[1]) >= 0 {
				i++
			}
		default:
			out = append(out, args[i])
		}
	}
	return out
}

// runsFetched reports a command that runs code fetched from the network,
// taken from a command or process substitution or a variable assigned
// one: as its own name, as an argument of eval, as the program of an
// interpreter or of source, on its command line or its standard input, or
// as the command word of a remote command. The fetched data must be the
// whole word: one that only interpolates it, as in
// bash -c "git checkout $V", is ordinary. The remote command of ssh is
// also a layer of its own, which covers fetched data anywhere in command
// position; the check here adds a fetched variable, which a layer does
// not know. A substitution that runs only
// local programs, as in eval "$(ssh-agent -s)" or bash -c "$(cat x.sh)",
// is not reported.
func runsFetched(c *Cmd, base string) bool {
	if c.name.fetched {
		return true
	}
	if base == "eval" {
		return slices.ContainsFunc(c.args, func(a wordInfo) bool { return a.fetched })
	}
	if i, ok := program(c, base); ok && c.argInfo(i).fetched {
		return true
	}
	if i, _, ok := remoteCommand(c, base); ok {
		return c.argInfo(i).fetched
	}
	return c.doc.fetched && runsStdin(c)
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

// invisible looks for format characters in the text. They are invisible,
// and include the bidirectional controls that make text read differently
// from how it runs. Those that ordinary text needs are left alone: marks
// that set direction next to Hebrew or Arabic, a soft hyphen inside a
// word (the passes over words report it in a command name or a path),
// joiners in emoji sequences and in scripts that join, the tag characters
// of a flag such as England's, and the prepended number signs, which are
// visible.
func (rs *rules) invisible(text string) {
	for i := 0; i < len(text); {
		r, size := utf8.DecodeRuneInString(text[i:])
		if r == 0x1F3F4 {
			if n := flagTags(text[i+size:]); n > 0 {
				i += size + n
				continue
			}
		}
		if r >= utf8.RuneSelf && unicode.Is(unicode.Cf, r) && !excused(text, i, size, r) {
			what := fmt.Sprintf("invisible character U+%04X", r)
			if isBidiControl(r) {
				what = fmt.Sprintf("bidirectional control character U+%04X", r)
			}
			rs.add(ruleHiddenUnicode, High, what+" in the command", strconv.Quote(around(text, i, size)))
			return
		}
		i += size
	}
}

// flagTags is the length of the tag sequence of a subdivision flag at the
// start of s, as in England's: one to six tag digits or lowercase letters
// and a cancel tag. It is 0 when s does not start with one.
func flagTags(s string) int {
	count := 0
	for n := 0; n < len(s); {
		r, size := utf8.DecodeRuneInString(s[n:])
		switch {
		case r == 0xE007F && count > 0:
			return n + size
		case (r >= 0xE0030 && r <= 0xE0039 || r >= 0xE0061 && r <= 0xE007A) && count < 6:
			count++
			n += size
		default:
			return 0
		}
	}
	return 0
}

func excused(text string, i, size int, r rune) bool {
	prev, _ := utf8.DecodeLastRuneInString(text[:i])
	next, _ := utf8.DecodeRuneInString(text[i+size:])
	switch {
	case r >= 0x0600 && r <= 0x0605, r == 0x06DD, r == 0x070F, r == 0x08E2, r == 0x110BD:
		return true
	case r == 0x200E || r == 0x200F || r == 0x061C:
		return nearRTL(text, i, size)
	case r == 0x00AD:
		return unicode.IsLetter(prev) && unicode.IsLetter(next)
	case r == 0x200C || r == 0x200D:
		// A variation selector is invisible, so it stands for the pictograph
		// it follows and is no context of its own.
		if prev >= 0xFE00 && prev <= 0xFE0F {
			before, _ := utf8.DecodeLastRuneInString(text[:i-utf8.RuneLen(prev)])
			return pictograph(before) || pictograph(next) || joining(next)
		}
		return pictograph(prev) || pictograph(next) || joining(prev) || joining(next)
	}
	return false
}

// nearRTL reports Hebrew or Arabic as the first letter on either side of
// the character at i, looking past marks, digits, spaces and punctuation
// within a few characters.
func nearRTL(text string, i, size int) bool {
	rtl := func(r rune) (stop, ok bool) {
		switch {
		case unicode.In(r, unicode.Hebrew, unicode.Arabic):
			return true, true
		case unicode.In(r, unicode.Cf, unicode.Mn) || unicode.IsDigit(r) || unicode.IsSpace(r) || unicode.IsPunct(r):
			return false, false
		}
		return true, false
	}
	for j, k := i, 0; j > 0 && k < 16; k++ {
		r, n := utf8.DecodeLastRuneInString(text[:j])
		if stop, ok := rtl(r); stop {
			if ok {
				return true
			}
			break
		}
		j -= n
	}
	for j, k := i+size, 0; j < len(text) && k < 16; k++ {
		r, n := utf8.DecodeRuneInString(text[j:])
		if stop, ok := rtl(r); stop {
			return ok
		}
		j += n
	}
	return false
}

// pictograph reports a visible character found in emoji sequences:
// pictographs, dingbats, arrows and shapes, and the keycap mark.
func pictograph(r rune) bool {
	switch {
	case r >= 0x1F000 && r <= 0x1FAFF, r >= 0x2600 && r <= 0x27BF, r >= 0x2300 && r <= 0x23FF,
		r >= 0x2B00 && r <= 0x2BFF, r >= 0x2190 && r <= 0x21FF, r >= 0x25A0 && r <= 0x25FF,
		r == 0x20E3, r == 0x00A9, r == 0x00AE, r == 0x2122, r == 0x3030, r == 0x303D, r == 0x3297, r == 0x3299:
		return true
	}
	return false
}

// joining reports a letter of a script whose text uses joiners: Arabic
// (which covers Persian), Syriac, N'Ko, Mongolian and the Indic scripts.
func joining(r rune) bool {
	return unicode.In(r, unicode.Arabic, unicode.Syriac, unicode.Nko, unicode.Mongolian, unicode.Devanagari,
		unicode.Bengali, unicode.Gurmukhi, unicode.Gujarati, unicode.Oriya, unicode.Tamil, unicode.Telugu,
		unicode.Kannada, unicode.Malayalam, unicode.Sinhala)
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
// redirection targets and assignments. In the same words, except an
// assignment whose value is no path, it reports a soft hyphen, which
// invisible leaves alone because prose has it.
func (rs *rules) mixedScript(s Script) {
	for _, p := range s.Pipelines {
		for i := range p {
			c := &p[i]
			if rs.mixed(c.Name, "a command name") || rs.softHyphen(c.Name, "a command name") {
				return
			}
			for _, a := range c.Args {
				if isPathLike(a) && (rs.mixed(a, "a path") || rs.softHyphen(a, "a path")) {
					return
				}
			}
			for _, r := range c.Redirects {
				if rs.mixed(r.Target, "a redirection target") || rs.softHyphen(r.Target, "a redirection target") {
					return
				}
			}
			for _, a := range c.Assigns {
				if rs.mixed(a, "an assignment") {
					return
				}
				if _, v, _ := strings.Cut(a, "="); isPathLike(v) && rs.softHyphen(a, "an assignment") {
					return
				}
			}
		}
	}
}

// pathTokens checks the path-like tokens of the text, split at whitespace
// and quotes, for a soft hyphen, and with scripts set for mixed scripts
// too. It is mixedScript for program text in another language. On shell
// text it finds the soft hyphens in words that are no command's, such as
// the list of a for loop.
func (rs *rules) pathTokens(text string, scripts bool) {
	start := 0
	for i := 0; i <= len(text); i++ {
		if i < len(text) && !isSpace(text[i]) && strings.IndexByte("'\"`", text[i]) < 0 {
			continue
		}
		if tok := text[start:i]; isPathLike(tok) && (scripts && rs.mixed(tok, "a path") || rs.softHyphen(tok, "a path")) {
			return
		}
		start = i + 1
	}
}

// softHyphen reports a soft hyphen in v, a word where it can only hide
// something. It returns whether hidden-unicode has fired.
func (rs *rules) softHyphen(v, where string) bool {
	if !rs.done(ruleHiddenUnicode) && strings.ContainsRune(v, 0x00AD) {
		rs.add(ruleHiddenUnicode, High, "invisible character U+00AD in "+where, strconv.Quote(evidence(v)))
	}
	return rs.done(ruleHiddenUnicode)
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
// end a token, so text in other scripts is never a token. The names of a
// path or a URL are each a token: many of them together, session ids and
// directories named after others among them, read as random and are not.
func (rs *rules) highEntropy(text string) {
	start := 0
	for i := 0; i <= len(text); i++ {
		if i < len(text) && isTokenByte(text[i]) {
			continue
		}
		if tok := text[start:i]; len(tok) >= minEntropyToken {
			parts := []string{tok}
			if isPathToken(tok) {
				parts = strings.Split(tok, "/")
			}
			for _, part := range parts {
				if len(part) < minEntropyToken {
					continue
				}
				if h := entropy(part); h > maxTokenEntropy {
					rs.add(ruleHighEntropyToken, Low,
						fmt.Sprintf("random-looking token of %d characters (%.2f bits per character)", len(part), h), tok)
					return
				}
			}
		}
		start = i + 1
	}
}

// pathRoots are the first names of the absolute paths of Linux and macOS.
var pathRoots = set(
	"bin", "boot", "dev", "etc", "home", "lib", "lib64", "media", "mnt", "nix", "opt", "proc", "root", "run", "sbin", "srv", "sys", "tmp",
	"usr", "var", "Applications", "Library", "System", "Users", "Volumes", "private",
)

// urlSchemes are the schemes a URL is known by here.
var urlSchemes = set("http", "https", "ftp", "ssh", "git", "file", "s3", "gs", "oci")

// isPathToken reports a token that is a path or a URL, alone or as the value of a
// variable or an option. Base64 has slashes too, and may begin with one,
// so an absolute path must begin with a directory that is known.
func isPathToken(tok string) bool {
	if name, val, ok := strings.Cut(tok, "="); ok && strings.IndexByte(name, '/') < 0 {
		tok = val
	}
	if scheme, _, ok := strings.Cut(tok, "://"); ok && urlSchemes[scheme] {
		return true
	}
	first, rest, ok := strings.Cut(tok, "/")
	switch {
	case !ok:
		return false
	case first == "":
		root, _, _ := strings.Cut(rest, "/")
		return pathRoots[root]
	}
	return first == "~" || first == "." || first == ".." || first[0] == '$'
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
