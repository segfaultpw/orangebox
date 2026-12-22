// Package detect looks for dangerous and obfuscated activity in agent
// events. Unwrap is its first stage: it peels a shell command into the
// layers hidden inside it, so every later rule sees the decoded text too.
package detect

import (
	"fmt"
	"path"
	"strconv"
	"strings"
	"time"
)

// Via values say how a layer was obtained from its parent. These are all
// the values Unwrap emits; rules and findings key on them.
//
//   - original: layer 0, the command as received.
//   - sh -c: the script of sh, bash, zsh, dash, ksh, mksh, ash, fish or
//     rbash -c, or of su, runuser or script -c.
//   - eval: the arguments of eval, joined by spaces.
//   - ssh: the command ssh runs on the remote host, its words joined by
//     spaces as ssh joins them. Substitutions and variables in it are kept
//     as written: the local shell expands them before the remote one reads
//     the text.
//   - ssh -o: the value of an ssh -o ProxyCommand, LocalCommand or
//     KnownHostsCommand option, which ssh gives to the user's shell on this
//     machine.
//   - python -c, perl -e, node -e: a program given on the command line.
//   - osascript -e: an AppleScript or JavaScript for Automation program
//     given on the command line.
//   - do shell script: a command such a program hands to a shell.
//   - heredoc: a here-document or here-string read by a shell or
//     interpreter as its program, directly or through cat.
//   - pipe: echo or printf output piped into a shell or interpreter as its
//     program, directly or through cat.
//   - base64: base64 -d, basenc --base64 -d or openssl base64 -d input, a
//     base64 run in the text, or the argument of a decoding call such as
//     atob.
//   - base32: base32 -d or basenc --base32 -d input.
//   - hex: xxd -r input, a bare hex run, or the text with \xHH escapes
//     decoded in place.
//   - printf: printf output whose format or %b arguments use code escapes.
//   - echo -e: echo -e output that uses code escapes.
//   - ansi-c: the text with every $'...' replaced by its value.
//   - rev: rev output.
//   - url: the text with %XX escapes decoded in place.
const (
	ViaOriginal = "original"
	ViaShC      = "sh -c"
	ViaEval     = "eval"
	ViaSSH      = "ssh"
	ViaSSHOpt   = "ssh -o"
	ViaBase64   = "base64"
	ViaBase32   = "base32"
	ViaHex      = "hex"
	ViaPrintf   = "printf"
	ViaANSIC    = "ansi-c"
	ViaRev      = "rev"
	ViaURL      = "url"
	ViaHeredoc  = "heredoc"
	ViaPython   = "python -c"
	ViaPerl     = "perl -e"
	ViaNode     = "node -e"
	ViaOsa      = "osascript -e"
	ViaOsaShell = "do shell script"
	ViaPipe     = "pipe"
	ViaEcho     = "echo -e"
)

// Layer is one text found in a command. Depth 0 is the command itself;
// a layer at depth n was found in a layer at depth n-1.
type Layer struct {
	Depth int
	Via   string
	Text  string
	// Parent is the index, in the slice Unwrap returns, of the layer this
	// one was found in; -1 for layer 0.
	Parent int
	// Weak reports that every way this text is reached passes through an
	// interpreter found only by scanning all words, such as the bash in
	// "useradd -s /bin/bash -c ...": a word that is neither the program a
	// command runs, after assignments and precommands, nor a command given
	// to find -exec, xargs or a runner. The text may well never run, so
	// findings of rules that assert execution are capped on it.
	Weak bool
	// Lang is the language the text is in: LangShell unless a python,
	// perl or node interpreter reads it as its program.
	Lang string
	// Data reports that the text is decoded output that nothing is seen to
	// run, on every way it is reached: what "echo X | base64 -d" prints to
	// the terminal, a file or a program that runs no code, or an encoded run
	// found in shell text that no command decodes and runs. It is set too for
	// every layer found only inside such text. Data is not a command, so the
	// rules that read shell structure do not apply to it.
	//
	// Decoded output counts as run, and Data stays false, when a later stage
	// of its pipeline is a shell or interpreter reading its program from
	// standard input or a program that runs commands it is given (xargs, ssh,
	// docker and the other runners), when the pipeline feeds a compound
	// command, when it stands in a command or process substitution, whose
	// reader is not known here, and when it is written, by a redirection or
	// through tee, to a file that a command in the same text runs. An
	// encoded run found by scanning counts as run in program text of
	// python, perl or node, as the argument of a decoding call, and in shell
	// text that has an interpreter not unwrapped here or a decoder whose
	// input cannot be read and whose output runs.
	Data bool
}

// Lang values.
const (
	LangShell  = "sh"
	LangPython = "python"
	LangPerl   = "perl"
	LangNode   = "node"
	// LangAppleScript is what osascript reads, JavaScript included.
	LangAppleScript = "applescript"
)

// langOf is the language an interpreter reads.
func langOf(name string) string {
	switch {
	case isPython(name):
		return LangPython
	case isPerl(name):
		return LangPerl
	case isNode(name):
		return LangNode
	case isAppleScript(name):
		return LangAppleScript
	}
	return LangShell
}

func origLayer(cmd string) Layer {
	return Layer{Via: ViaOriginal, Text: cmd, Parent: -1, Lang: LangShell}
}

// Limits bound the work Unwrap does on one command, which may be written by
// an attacker.
type Limits struct {
	// MaxDepth is the deepest layer returned.
	MaxDepth int
	// MaxBytes bounds the total size of all layers after layer 0.
	MaxBytes int
	// Budget bounds the time spent.
	Budget time.Duration
}

// DefaultLimits returns the limits the daemon uses.
func DefaultLimits() Limits {
	return Limits{MaxDepth: 5, MaxBytes: 4 << 20, Budget: 50 * time.Millisecond}
}

// orDefault is lim with the DefaultLimits value in every field that is
// not positive.
func (lim Limits) orDefault() Limits {
	def := DefaultLimits()
	if lim.MaxDepth <= 0 {
		lim.MaxDepth = def.MaxDepth
	}
	if lim.MaxBytes <= 0 {
		lim.MaxBytes = def.MaxBytes
	}
	if lim.Budget <= 0 {
		lim.Budget = def.Budget
	}
	return lim
}

// Unwrap returns cmd as layer 0 followed by every layer found inside it,
// breadth first: all layers of one depth come before the next depth, and
// within a depth they follow the order of their parents and then the order
// in which they appear in the parent. A text becomes a layer only once and
// only if it passes the checks admit describes. exhausted reports that a
// limit stopped the work, so layers may be missing. Fields of lim that are
// not positive take their DefaultLimits value. A panic inside is recovered
// and reported as exhausted with layer 0 only; UnwrapChecked also says so.
func Unwrap(cmd string, lim Limits) (layers []Layer, exhausted bool) {
	layers, exhausted, _ = UnwrapChecked(cmd, lim)
	return layers, exhausted
}

// UnwrapChecked is Unwrap that also returns err when unwrapping panicked.
// The input is attacker-controlled and the daemon must keep recording, so
// a panic is recovered: the result is layer 0 only, exhausted is true, and
// err carries the panic value (without a stack) for the engine to report.
func UnwrapChecked(cmd string, lim Limits) (layers []Layer, exhausted bool, err error) {
	layers, stop, failed := unwrapWhy(cmd, lim)
	if failed != nil {
		return layers, true, fmt.Errorf("unwrap panicked: %v", failed)
	}
	return layers, stop.any(), nil
}

// unwrapStop says which limits stopped an Unwrap: its time, the size of
// the layers, or their depth.
type unwrapStop struct {
	late, full, deep bool
	lim              Limits
}

func (s unwrapStop) any() bool { return s.late || s.full || s.deep }

// phrases names the limits that stopped the work, one phrase for each.
func (s unwrapStop) phrases() []string {
	var why []string
	if s.late {
		why = append(why, "the "+s.lim.Budget.String()+" allowed for decoding ran out")
	}
	if s.full {
		why = append(why, "the decoded layers are larger than "+strconv.Itoa(s.lim.MaxBytes)+" bytes together")
	}
	if s.deep {
		why = append(why, "layers are nested deeper than "+strconv.Itoa(s.lim.MaxDepth))
	}
	return why
}

// unwrapWhy is Unwrap that says which limits stopped the work, and returns
// the value of a panic, with layer 0 only, in failed.
func unwrapWhy(cmd string, lim Limits) (layers []Layer, stop unwrapStop, failed any) {
	defer func() {
		if p := recover(); p != nil {
			layers, stop, failed = []Layer{origLayer(cmd)}, unwrapStop{}, p
		}
	}()
	r := newRun(lim.orDefault())
	layers, _ = unwrap(cmd, r)
	return layers, r.stopped(), nil
}

// unwrapHook is nil except in tests, which set it to inject a panic.
var unwrapHook func(cmd string)

// unwrap does the work of Unwrap with r's limits and deadline as they are,
// and lets panics through so the fuzz targets find them.
func unwrap(cmd string, r *run) (layers []Layer, exhausted bool) {
	if unwrapHook != nil {
		unwrapHook(cmd)
	}
	lim := r.lim
	r.seen[cmd] = 0
	nodes := []node{{Layer: origLayer(cmd)}}
	// edges record every way a text is reached, duplicates included, so
	// that a text found first under a weak interpreter and again under a
	// real one is not weak.
	var edges []edge
	for i := 0; i < len(nodes) && !r.expired(); i++ {
		n := nodes[i]
		for _, c := range r.candidates(n) {
			if r.expired() {
				break
			}
			text, dup, ok := r.admit(c)
			if dup {
				edges = append(edges, edge{from: i, to: r.seen[text], weak: c.weak, data: c.data})
			}
			if !ok && (!dup || len(c.then) == 0) {
				continue
			}
			if n.Depth >= lim.MaxDepth {
				r.deep = true
				break
			}
			lang := c.lang
			if lang == "" {
				lang = LangShell
			}
			next := node{Layer: Layer{Depth: n.Depth + 1, Via: c.via, Text: text, Lang: lang}, then: c.then, thenData: c.data, parent: i}
			if dup {
				// The text is already a layer, but the decoders queued after it
				// in this pipeline must still run, or a copy of an encoded
				// string elsewhere in the command would hide what they decode.
				next.hidden = true
				next.alias = r.seen[text]
			} else {
				next.alias = len(nodes)
				r.seen[text] = len(nodes)
				r.used += len(text)
			}
			edges = append(edges, edge{from: i, to: len(nodes), weak: c.weak, data: c.data})
			nodes = append(nodes, next)
		}
	}
	strong := reach(len(nodes), edges, func(e edge) bool { return !e.weak })
	code := reach(len(nodes), edges, func(e edge) bool { return !e.data })
	index := make([]int, len(nodes))
	for i, n := range nodes {
		if n.hidden {
			continue
		}
		index[i] = len(layers)
		l := n.Layer
		l.Weak = !strong[i]
		l.Data = !code[i]
		if i > 0 {
			l.Parent = index[nodes[n.parent].alias]
		}
		layers = append(layers, l)
	}
	return layers, r.late || r.full || r.deep
}

// edge says that node to was reached from node from; weak marks a script
// of an interpreter that is not known to run, and data decoded output that
// nothing is seen to run.
type edge struct {
	from, to   int
	weak, data bool
}

// reach marks the nodes reachable from node 0 over the edges keep accepts.
func reach(n int, edges []edge, keep func(edge) bool) []bool {
	out := make([][]int, n)
	for _, e := range edges {
		if keep(e) {
			out[e.from] = append(out[e.from], e.to)
		}
	}
	strong := make([]bool, n)
	strong[0] = true
	queue := []int{0}
	for len(queue) > 0 {
		i := queue[0]
		queue = queue[1:]
		for _, j := range out[i] {
			if !strong[j] {
				strong[j] = true
				queue = append(queue, j)
			}
		}
	}
	return strong
}

// run is the state of one Unwrap call.
type run struct {
	lim      Limits
	deadline time.Time
	ticks    uint
	late     bool // the time budget ran out
	full     bool // a candidate did not fit in MaxBytes
	deep     bool // a layer was found below MaxDepth
	used     int
	// seen maps each text that is a layer to its node index.
	seen map[string]int
	// stopAt, when not zero, makes the run late at exactly that tick. The
	// clock is read only every 256 ticks, so tests need this to stop a scan
	// at any later step.
	stopAt uint
}

// stopped says which limits stopped the run.
func (r *run) stopped() unwrapStop {
	return unwrapStop{late: r.late, full: r.full, deep: r.deep, lim: r.lim}
}

func newRun(lim Limits) *run {
	return &run{lim: lim, deadline: time.Now().Add(lim.Budget), seen: map[string]int{}}
}

// tick is called once per step of every loop over input. It reads the
// clock only every 256 steps, which keeps the cost negligible while still
// noticing the deadline within microseconds.
func (r *run) tick() bool {
	if r.late {
		return true
	}
	r.ticks++
	if r.ticks == r.stopAt || r.ticks%256 == 0 && time.Now().After(r.deadline) {
		r.late = true
	}
	return r.late
}

func (r *run) expired() bool {
	if !r.late && time.Now().After(r.deadline) {
		r.late = true
	}
	return r.late
}

// room is how many more decoded bytes fit in MaxBytes.
func (r *run) room() int { return r.lim.MaxBytes - r.used }

// admit decides whether c becomes a layer and returns its final text. Text
// from a generic scan must be valid UTF-8 and at least 90 percent printable,
// because such scans also hit ordinary words and binary data. Text produced
// by an explicit decoder or wrapper is what a shell would run, trailing junk
// included, so it is sanitized instead and kept if anything visible remains.
// dup reports text that is already a layer.
func (r *run) admit(c cand) (text string, dup, ok bool) {
	text = c.text
	if !c.generic {
		text = sanitize(text, r)
		if r.late {
			// sanitize stopped part way; the text is incomplete.
			return text, false, false
		}
	}
	if _, dup = r.seen[text]; dup {
		return text, true, false
	}
	if strings.TrimSpace(text) == "" {
		return text, false, false
	}
	if len(text) > r.room() {
		r.full = true
		return text, false, false
	}
	if c.generic {
		return text, false, printable(text, r)
	}
	return text, false, visible(text, r)
}

// node is a layer and the decoders still to apply to it: in
// "echo X | base64 -d | rev" the base64 layer carries the rev step. A
// hidden node repeats an existing layer only to run its pending decoders.
type node struct {
	Layer
	then []step
	// thenData is the data mark of the layers the pending decoders give.
	thenData bool
	hidden   bool
	parent   int
	// alias is the node whose layer has this text: the node itself, or for
	// a hidden node the one it repeats.
	alias int
}

type step struct {
	via    string
	decode func(string, *run) (string, bool)
}

var revStep = step{ViaRev, reverseLines}

func base64Step(ignoreGarbage bool) step {
	return step{ViaBase64, func(s string, r *run) (string, bool) { return decodeBase64Tool(s, ignoreGarbage, r) }}
}

func base32Step(ignoreGarbage bool) step {
	return step{ViaBase32, func(s string, r *run) (string, bool) { return decodeBase32Tool(s, ignoreGarbage, r) }}
}

func xxdStep(plain bool, cols int) step {
	return step{ViaHex, func(s string, r *run) (string, bool) { return xxdReverse(s, plain, cols, r) }}
}

// cand is a possible layer: text found at offset pos of its parent. generic
// marks text found by scanning for encoded runs rather than through a
// command that decodes or runs it.
type cand struct {
	via     string
	text    string
	pos     int
	then    []step
	generic bool
	// weak marks the script of an interpreter that is not the program a
	// command runs; see Layer.Weak.
	weak bool
	// lang is the language of text, empty for LangShell.
	lang string
	// data marks decoded output that nothing is seen to run; see Layer.Data.
	data bool
}

func (r *run) candidates(n node) []cand {
	var cs []cand
	if len(n.then) > 0 {
		s := n.then[0]
		if out, ok := s.decode(n.Text, r); ok {
			cs = append(cs, cand{via: s.via, text: out, pos: -1, then: n.then[1:], lang: n.Lang, data: n.thenData})
		}
	}
	if n.hidden {
		return cs
	}
	if n.Lang == LangAppleScript {
		for _, cmd := range appleShellOuts(n.Text) {
			cs = append(cs, cand{via: ViaOsaShell, text: cmd, pos: -1})
		}
	}
	sc := tokenize(n.Text, r)
	if r.late {
		return nil
	}
	nested := substituted(sc, r)
	scan := scanState{sc: &sc}
	for i, p := range sc.pipelines {
		if r.tick() {
			return nil
		}
		cs = r.pipelineCands(p, nested[i], &scan, cs)
	}
	// These rewrite the whole text, which stays in its language.
	if c, ok := ansiLayer(n.Text, sc.ansi, r); ok {
		c.lang = n.Lang
		cs = append(cs, c)
	}
	if c, ok := hexRunLayer(n.Text, sc.ansi, r); ok {
		c.lang = n.Lang
		cs = append(cs, c)
	}
	if c, ok := urlLayer(n.Text, r); ok {
		c.lang = n.Lang
		cs = append(cs, c)
	}
	// An encoded run in shell text is data unless something there may
	// decode and run it.
	inert := n.Lang == LangShell && !scan.runsHidden
	for _, c := range base64Runs(n.Text, r) {
		c.data = inert
		cs = append(cs, c)
	}
	cs = append(cs, decodeCallArgs(n.Text, r)...)
	for _, c := range hexRuns(n.Text, r) {
		c.data = inert
		cs = append(cs, c)
	}
	return sortByPos(cs, r)
}

// scanState is what the pipelines of one text say about the encoded runs
// found in it by scanning.
type scanState struct {
	// runsHidden: a command may decode and run text that cannot be read
	// here. It is an interpreter that is not unwrapped, such as ruby or php,
	// or a decoder without literal input whose output runs.
	runsHidden bool
	sc         *script
	// ran holds the files the text runs, cleaned; built on first use.
	ran map[string]bool
}

// fileRuns answers, for the stages of one pipeline, whether a stage's
// output goes to a file, by a redirection or through tee, that a command in
// the same text runs, as in "echo X | base64 -d > a.sh; sh a.sh". Decoded
// output written there is code, not data. The stages are read once, on the
// first question, so the answers for a long pipeline stay linear.
type fileRuns struct {
	p    []*command
	scan *scanState
	// redir[k] reports a redirection to a run file at stage k or later;
	// tee[k] a tee at stage k or later writing one.
	redir, tee []bool
}

func (f *fileRuns) at(k int, r *run) bool {
	if f.redir == nil {
		f.redir = make([]bool, len(f.p)+1)
		f.tee = make([]bool, len(f.p)+1)
		for j := len(f.p) - 1; j >= 0; j-- {
			f.redir[j], f.tee[j] = f.redir[j+1], f.tee[j+1]
			c := f.p[j]
			for _, rd := range c.redirs {
				f.redir[j] = f.redir[j] || outputRedir(rd.op) && f.scan.runs(rd.target.val, r)
			}
			if name, args := c.split(); name == "tee" {
				for _, o := range operands(args, "") {
					f.tee[j] = f.tee[j] || f.scan.runs(o.val, r)
				}
			}
		}
	}
	return f.redir[k] || f.tee[k+1]
}

// runs reports a file a command in the text runs.
func (s *scanState) runs(p string, r *run) bool {
	if s.ran == nil {
		s.ran = ranFiles(*s.sc, r)
	}
	return s.ran[cleanFile(p)]
}

// outputRedir reports a redirection of standard output to a file.
func outputRedir(op string) bool {
	switch op {
	case ">", ">>", ">|", "&>", "&>>", "1>", "1>>", "1>|":
		return true
	}
	return false
}

// cleanFile is the form in which a file written and a file run are
// compared: cleaned, without a leading ./, and with $HOME and ${HOME}
// written as ~.
func cleanFile(p string) string {
	for _, h := range []string{"${HOME}", "$HOME"} {
		if rest, ok := strings.CutPrefix(p, h); ok && (rest == "" || rest[0] == '/') {
			p = "~" + rest
			break
		}
	}
	return strings.TrimPrefix(path.Clean(p), "./")
}

// ranFiles lists the files the commands of sc run: a command named by a
// path, and the script of a shell, interpreter or source given as a file
// or on standard input. A relative file is also listed against the
// directory of the last literal absolute cd before it, read without the
// scoping the category rules apply: a decoded file counts as code a little
// more readily here.
func ranFiles(sc script, r *run) map[string]bool {
	ran := map[string]bool{}
	cwd := ""
	add := func(f string) {
		ran[cleanFile(f)] = true
		if cwd != "" && f != "" && f[0] != '/' && f[0] != '~' && f[0] != '$' && len(cwd)+len(f) < maxPathLen {
			ran[cleanFile(cwd+"/"+f)] = true
		}
	}
	for _, p := range sc.pipelines {
		for _, c := range p {
			if r.tick() {
				return ran
			}
			i := commandStart(c.words)
			if i >= len(c.words) {
				continue
			}
			name, args := c.split()
			if name == "cd" && len(p) == 1 {
				cwd = ""
				if ops := operands(args, ""); len(ops) == 1 && (strings.HasPrefix(ops[0].val, "/") || strings.HasPrefix(ops[0].val, "~")) &&
					!strings.ContainsAny(ops[0].val, "$`") {
					cwd = ops[0].val
				}
				continue
			}
			if v := c.words[i].val; strings.IndexByte(v, '/') >= 0 {
				add(v)
			}
			if f, ok := scriptFile(name, args); ok {
				add(f)
			}
			if shells[name] || isPython(name) || isPerl(name) || isNode(name) {
				for _, rd := range c.redirs {
					if (rd.op == "<" || rd.op == "0<") && readsStdin(name, args) {
						add(rd.target.val)
					}
				}
			}
		}
	}
	return ran
}

// scriptFile is the file a shell, interpreter or source command reads its
// program from, when it is given one and no program on the command line.
func scriptFile(name string, args []word) (string, bool) {
	var withArg string
	switch {
	case name == "source" || name == ".":
	case shells[name]:
		if _, ok, _ := shellScript(args); ok {
			return "", false
		}
		withArg = "oO"
	case isPython(name):
		if _, ok, _ := pythonCode(args); ok || hasShortFlag(args, 'm') {
			return "", false
		}
		withArg = "WX"
	case isPerl(name):
		if _, ok, _ := perlCode(args); ok {
			return "", false
		}
		withArg = "IMm"
	case isNode(name):
		if _, ok, _ := nodeCode(args); ok {
			return "", false
		}
		withArg = "r"
	case isAppleScript(name):
		if _, ok, _ := osaCode(args); ok {
			return "", false
		}
		withArg = "ls"
	default:
		return "", false
	}
	ops := operands(args, withArg)
	if len(ops) == 0 || isStdinName(ops[0].val) {
		return "", false
	}
	return ops[0].val, true
}

// substituted marks the pipelines of sc that are inside a command or
// process substitution. The marking is linear: substitutions nest at most
// maxNest deep, so a pipeline is in the range of at most that many words.
func substituted(sc script, r *run) []bool {
	nested := make([]bool, len(sc.pipelines))
	mark := func(w word) {
		for i := w.subFrom; i < w.subTo && i < len(nested); i++ {
			nested[i] = true
		}
	}
	for _, p := range sc.pipelines {
		for _, c := range p {
			if r.tick() {
				return nested
			}
			for _, w := range c.words {
				mark(w)
			}
			for _, rd := range c.redirs {
				mark(rd.target)
			}
		}
	}
	return nested
}

// otherInterpreters run code given on their command line that Unwrap does
// not make a layer of.
var otherInterpreters = map[string]bool{
	"awk": true, "gawk": true, "mawk": true, "tclsh": true, "Rscript": true, "deno": true, "bun": true,
	"pwsh": true, "powershell": true, "elixir": true, "erl": true, "julia": true,
	"groovy": true, "jshell": true,
}

func isOtherInterpreter(name string) bool {
	return otherInterpreters[name] || isVersioned(name, "ruby") || isVersioned(name, "php") || isVersioned(name, "lua")
}

// stdinRunners run what they read on standard input, as commands or as
// arguments of one.
var stdinRunners = map[string]bool{
	"xargs": true, "at": true, "batch": true, "crontab": true, "su": true, "runuser": true, "read": true,
}

// runsInput reports a pipeline stage that may run what it reads on
// standard input.
func runsInput(c *command) bool {
	name, args := c.split()
	switch {
	case name == "":
		return true
	case name == "source" || name == ".":
		ops := operands(args, "")
		return len(ops) > 0 && isStdinName(ops[0].val)
	case shells[name] || isPython(name) || isPerl(name) || isNode(name) || isAppleScript(name):
		return readsStdin(name, args)
	}
	return runners[name] || stdinRunners[name] || isOtherInterpreter(name)
}

// outputRuns answers, for the stages of one pipeline, whether a stage's
// output may be run: a later stage may run its input, the pipeline feeds a
// compound command, or it is inside a substitution. The stages are read
// once, on the first question, so a long pipeline of decoders stays linear.
type outputRuns struct {
	p      []*command
	nested bool
	// from[k] reports that stage k or a later one may run its input.
	from []bool
}

func (o *outputRuns) after(k int) bool {
	if o.nested || o.p[len(o.p)-1].piped {
		return true
	}
	if o.from == nil {
		o.from = make([]bool, len(o.p)+1)
		for i := len(o.p) - 1; i >= 0; i-- {
			o.from[i] = o.from[i+1] || runsInput(o.p[i])
		}
	}
	return o.from[k+1]
}

// sortByPos is a stable merge sort, so that at one offset a wrapper or
// decoder command stays before the generic scans that may find the same
// text. Unlike the standard library sorts it stops, returning nil, when
// time runs out: a large input yields enough candidates for sorting alone
// to overrun the budget.
func sortByPos(cs []cand, r *run) []cand {
	if r.late {
		return nil
	}
	if len(cs) < 2 {
		return cs
	}
	buf := make([]cand, len(cs))
	for width := 1; width < len(cs); width *= 2 {
		for lo := 0; lo < len(cs); lo += 2 * width {
			mid, hi := min(lo+width, len(cs)), min(lo+2*width, len(cs))
			i, j, k := lo, mid, lo
			for ; i < mid && j < hi; k++ {
				if r.tick() {
					return nil
				}
				if cs[j].pos < cs[i].pos {
					buf[k] = cs[j]
					j++
				} else {
					buf[k] = cs[i]
					i++
				}
			}
			k += copy(buf[k:], cs[i:mid])
			copy(buf[k:], cs[j:hi])
		}
		cs, buf = buf, cs
	}
	return cs
}

func (r *run) pipelineCands(p []*command, nested bool, scan *scanState, cs []cand) []cand {
	runs := outputRuns{p: p, nested: nested}
	files := fileRuns{p: p, scan: scan}
	for k, c := range p {
		cs = r.scriptArgs(c.words, commandNames(c.words), cs)
		name, args := c.split()
		if isOtherInterpreter(name) {
			scan.runsHidden = true
		}
		switch name {
		case "":
			continue
		case "eval":
			if len(args) > 0 {
				vals := make([]string, len(args))
				for i, a := range args {
					vals[i] = a.val
				}
				cs = append(cs, cand{via: ViaEval, text: strings.Join(vals, " "), pos: args[0].pos})
			}
		case "ssh":
			opts, rest := sshParse(args)
			for _, o := range opts {
				if local, ok := sshLocalCommand(o.val); ok {
					cs = append(cs, cand{via: ViaSSHOpt, text: local, pos: o.pos})
				}
			}
			if len(rest) > 0 {
				vals := make([]string, len(rest))
				for i, a := range rest {
					vals[i] = a.val
				}
				cs = append(cs, cand{via: ViaSSH, text: strings.Join(vals, " "), pos: rest[0].pos})
			}
		case "printf":
			if out, numeric, ok := r.printf(args); ok && numeric {
				cs = append(cs, cand{via: ViaPrintf, text: out, pos: c.words[0].pos, data: !runs.after(k) && !files.at(k, r)})
			}
		case "echo":
			if out, numeric := echoOutput(args, r); numeric {
				cs = append(cs, cand{via: ViaEcho, text: out, pos: c.words[0].pos, data: !runs.after(k) && !files.at(k, r)})
			}
		}
		if d, ok := decoderFor(name, args); ok {
			if dc, ok := r.decoderCand(p, k, d); ok {
				dc.data = !runs.after(k) && !files.at(k, r)
				cs = append(cs, dc)
			} else if runs.after(k) {
				scan.runsHidden = true
			}
		}
		if readsStdin(name, args) {
			if in, ok := r.stdinOf(p, k); ok {
				via := ViaPipe
				if in.redirected {
					via = ViaHeredoc
				}
				cs = append(cs, cand{via: via, text: in.text, pos: in.pos, lang: langOf(name)})
			}
		}
	}
	return cs
}

// decoderCand decodes the literal input of decoder stage k of p, and queues
// the decoders that directly follow it in the pipeline.
func (r *run) decoderCand(p []*command, k int, d decoder) (cand, bool) {
	var in input
	switch {
	case d.arg != nil:
		in = input{text: d.arg.val, pos: d.arg.pos}
	case p[k].stdin == nil && k > 0 && isStdinDecoder(p[k-1]):
		// The earlier stage started this chain, or had no literal input.
		return cand{}, false
	default:
		var ok bool
		if in, ok = r.stdinOf(p, k); !ok {
			return cand{}, false
		}
	}
	var then []step
	m := k + 1
	for ; m < len(p) && p[m].stdin == nil; m++ {
		name, args := p[m].split()
		next, ok := decoderFor(name, args)
		if !ok || next.arg != nil {
			break
		}
		then = append(then, next.step)
	}
	// Decoded text piped into python, perl or node is in that language.
	lang := ""
	if m < len(p) && p[m].stdin == nil {
		if name, args := p[m].split(); readsStdin(name, args) {
			lang = langOf(name)
		}
	}
	out, ok := d.step.decode(in.text, r)
	return cand{via: d.step.via, text: out, pos: in.pos, then: then, lang: lang}, ok
}

func isStdinDecoder(c *command) bool {
	name, args := c.split()
	d, ok := decoderFor(name, args)
	return ok && d.arg == nil
}

// stdinOf finds the literal text that stage k of p reads: a here-document
// or here-string, or the output of an echo or printf earlier in the
// pipeline, possibly through cat.
func (r *run) stdinOf(p []*command, k int) (input, bool) {
	for j := k; ; j-- {
		if in := p[j].stdin; in != nil {
			return *in, true
		}
		if j == 0 {
			return input{}, false
		}
		prev := p[j-1]
		name, args := prev.split()
		switch name {
		case "cat":
			for _, o := range operands(args, "") {
				if !isStdinName(o.val) {
					return input{}, false
				}
			}
			continue
		case "echo":
			out, _ := echoOutput(args, r)
			return input{text: out, pos: argPos(prev, args)}, true
		case "printf":
			out, _, ok := r.printf(args)
			return input{text: out, pos: argPos(prev, args)}, ok
		}
		return input{}, false
	}
}

func argPos(c *command, args []word) int {
	if len(args) > 0 {
		return args[0].pos
	}
	return c.words[0].pos
}

// printf returns what a printf command with args prints, and whether its
// format or %b arguments name characters by code.
func (r *run) printf(args []word) (out string, numeric, ok bool) {
	for len(args) > 0 {
		v := args[0].val
		if v == "--" {
			args = args[1:]
			break
		}
		if v == "-v" && len(args) > 1 {
			args = args[2:]
			continue
		}
		if strings.HasPrefix(v, "-v") && len(v) > 2 {
			args = args[1:]
			continue
		}
		break
	}
	if len(args) == 0 {
		return "", false, false
	}
	vals := make([]string, len(args)-1)
	for i, a := range args[1:] {
		vals[i] = a.val
	}
	return printfOutput(args[0].val, vals, r)
}

// sshWithArg lists the options of ssh that take an argument.
const sshWithArg = "BbcDEeFIiJLlmOoPpQRSWw"

// sshParse reads the arguments of ssh. It returns the values of its -o
// options and the words of the remote command: what follows the
// destination. ssh reads options before and after the destination, but a
// "--" before the destination ends them for good, so every word after the
// destination is then the command, even one that looks like an option.
func sshParse(args []word) (opts, command []word) {
	i, ended, opts := sshOptions(args, 0, nil)
	if i >= len(args) {
		return opts, nil
	}
	i++
	if !ended {
		i, _, opts = sshOptions(args, i, opts)
	}
	return opts, args[min(i, len(args)):]
}

// sshOptions returns the index of the first word of args at or after i
// that is not an option of ssh or an option's argument, and whether "--"
// ended the options. It appends the values of -o options to opts.
func sshOptions(args []word, i int, opts []word) (int, bool, []word) {
	for i < len(args) {
		v := args[i].val
		if v == "--" {
			return i + 1, true, opts
		}
		if len(v) < 2 || v[0] != '-' {
			return i, false, opts
		}
		for j := 1; j < len(v); j++ {
			if strings.IndexByte(sshWithArg, v[j]) < 0 {
				continue
			}
			switch {
			case j+1 < len(v):
				if v[j] == 'o' {
					opts = append(opts, word{val: v[j+1:], pos: args[i].pos})
				}
			case i+1 < len(args):
				i++
				if v[j] == 'o' {
					opts = append(opts, args[i])
				}
			}
			break
		}
		i++
	}
	return i, false, opts
}

// sshLocalCommand returns the command in the value of an ssh -o option
// that names one for this machine, written "Keyword=command" or
// "Keyword command" with the keyword in any case.
func sshLocalCommand(opt string) (string, bool) {
	opt = strings.TrimLeft(opt, " \t")
	n := 0
	for n < len(opt) && isAlnum(opt[n]) {
		n++
	}
	switch strings.ToLower(opt[:n]) {
	case "proxycommand", "localcommand", "knownhostscommand":
	default:
		return "", false
	}
	rest := strings.TrimLeft(opt[n:], " \t")
	rest = strings.TrimLeft(strings.TrimPrefix(rest, "="), " \t")
	if rest == "" || strings.EqualFold(rest, "none") {
		return "", false
	}
	return rest, true
}

var shells = map[string]bool{
	"sh": true, "bash": true, "rbash": true, "zsh": true, "dash": true, "ksh": true,
	"mksh": true, "ash": true, "fish": true,
}

// isVersioned reports whether name is prefix followed only by a version,
// such as python3 or python3.12.
func isVersioned(name, prefix string) bool {
	rest, ok := strings.CutPrefix(name, prefix)
	return ok && strings.Trim(rest, "0123456789.") == ""
}

func isPython(name string) bool { return isVersioned(name, "python") || isVersioned(name, "pypy") }
func isPerl(name string) bool   { return isVersioned(name, "perl") }
func isNode(name string) bool   { return name == "node" || name == "nodejs" }

// grammar is the option syntax of a family of programs that take a script
// on the command line.
type grammar uint8

const (
	noGrammar grammar = iota
	shellGrammar
	suGrammar
	scriptGrammar
	pythonGrammar
	perlGrammar
	nodeGrammar
	osaGrammar
	grammars
)

func grammarOf(name string) (grammar, string) {
	switch {
	case shells[name]:
		return shellGrammar, ViaShC
	case name == "su" || name == "runuser":
		return suGrammar, ViaShC
	case name == "script":
		return scriptGrammar, ViaShC
	case isPython(name):
		return pythonGrammar, ViaPython
	case isPerl(name):
		return perlGrammar, ViaPerl
	case isNode(name):
		return nodeGrammar, ViaNode
	case isAppleScript(name):
		return osaGrammar, ViaOsa
	}
	return noGrammar, ""
}

// scriptArgs finds every script passed on the command line: a shell,
// python, perl or node word followed by its -c or -e form, or su, runuser
// or script with -c. Every word is tried, not only the command name, so any
// runner (sudo, xargs, find -exec, one not known here) is covered, and a
// decoy such as the sh in "find -name sh -exec sh -c ..." cannot hide the
// real script.
//
// A word that an earlier scan of the same grammar read as one of its
// options or option arguments starts no scan of its own: it cannot be the
// program that runs, and skipping it keeps the work linear in the number of
// words, where rescanning from each word would be quadratic.
//
// names marks the words that are the program a command runs, as
// commandNames finds them; a script found from any other word is weak.
func (r *run) scriptArgs(words []word, names []bool, cs []cand) []cand {
	var skip [grammars]int
	for i, w := range words {
		if r.tick() {
			break
		}
		g, via := grammarOf(w.val[strings.LastIndexByte(w.val, '/')+1:])
		if g == noGrammar || i < skip[g] {
			continue
		}
		rest := words[i+1:]
		var x word
		var ok bool
		var end int
		switch g {
		case shellGrammar:
			x, ok, end = shellScript(rest)
		case suGrammar:
			x, ok, end = optionArg(rest, 'c', "command", "gGsuw")
		case scriptGrammar:
			x, ok, end = optionArg(rest, 'c', "command", "BEIOTm")
		case pythonGrammar:
			x, ok, end = pythonCode(rest)
		case perlGrammar:
			x, ok, end = perlCode(rest)
		case nodeGrammar:
			x, ok, end = nodeCode(rest)
		case osaGrammar:
			x, ok, end = osaCode(rest)
		}
		skip[g] = i + 1 + end
		if ok {
			weak := i >= len(names) || !names[i]
			lang := langOf(w.val[strings.LastIndexByte(w.val, '/')+1:])
			cs = append(cs, cand{via: via, text: x.val, pos: x.pos, weak: weak, lang: lang})
		}
	}
	return cs
}

// The scanners below read the arguments after a program name. Each returns
// the script it found and end, the number of leading arguments it read as
// options, option arguments or program text; the script's own word is not
// counted unless it is program text inside an option run.

// optionArg finds the argument of the option letter, or of --long, with
// GNU getopt rules: options may follow operands, and withArg lists the
// other letters that take an argument.
func optionArg(args []word, letter byte, long, withArg string) (word, bool, int) {
	for i := 0; i < len(args); i++ {
		v := args[i].val
		switch {
		case v == "--":
			return word{}, false, i + 1
		case v == "--"+long:
			if i+1 < len(args) {
				return args[i+1], true, i + 1
			}
			return word{}, false, len(args)
		case strings.HasPrefix(v, "--"+long+"="):
			return word{val: v[len(long)+3:], pos: args[i].pos}, true, i + 1
		case strings.HasPrefix(v, "--"), len(v) < 2 || v[0] != '-':
		default:
			for j := 1; j < len(v); j++ {
				if v[j] == letter {
					if j+1 < len(v) {
						return word{val: v[j+1:], pos: args[i].pos}, true, i + 1
					}
					if i+1 < len(args) {
						return args[i+1], true, i + 1
					}
					return word{}, false, len(args)
				}
				if strings.IndexByte(withArg, v[j]) >= 0 {
					if j+1 == len(v) {
						i++
					}
					break
				}
			}
		}
	}
	return word{}, false, len(args)
}

// isStdinName reports an operand that names standard input.
func isStdinName(s string) bool {
	switch s {
	case "-", "/dev/stdin", "/dev/fd/0", "/proc/self/fd/0":
		return true
	}
	return false
}

// shellScript finds the command string of sh -c: the first operand after
// an option cluster containing c.
func shellScript(args []word) (word, bool, int) {
	sawC := false
	for i := 0; i < len(args); i++ {
		v := args[i].val
		switch {
		case v == "-" || v == "--":
			if sawC && i+1 < len(args) {
				return args[i+1], true, i + 1
			}
			return word{}, false, i + 1
		case strings.HasPrefix(v, "--"):
			if longWithArg[v] {
				i++
			}
		case len(v) > 1 && (v[0] == '-' || v[0] == '+'):
			if v[0] == '-' && strings.IndexByte(v[1:], 'c') >= 0 {
				sawC = true
			}
			if strings.ContainsAny(v[1:], "oO") {
				i++
			}
		default:
			return args[i], sawC, i
		}
	}
	return word{}, false, len(args)
}

// pythonCode reads options the way Python does: -c takes the rest of its
// cluster or the next word, and -m ends option processing.
func pythonCode(args []word) (word, bool, int) {
	for i := 0; i < len(args); i++ {
		v := args[i].val
		if len(v) < 2 || v[0] != '-' || v == "--" {
			return word{}, false, i
		}
		if v[1] == '-' {
			if longWithArg[v] {
				i++
			}
			continue
		}
		for j := 1; j < len(v); j++ {
			switch v[j] {
			case 'c':
				if j+1 < len(v) {
					return word{val: v[j+1:], pos: args[i].pos}, true, i + 1
				}
				if i+1 < len(args) {
					return args[i+1], true, i + 1
				}
				return word{}, false, len(args)
			case 'm':
				return word{}, false, i + 1
			case 'W', 'X':
				if j+1 == len(v) {
					i++
				}
				j = len(v)
			}
		}
	}
	return word{}, false, len(args)
}

// perlCode joins every -e and -E program, as perl does.
func perlCode(args []word) (word, bool, int) {
	var parts []string
	pos := -1
	i := 0
	for ; i < len(args); i++ {
		v := args[i].val
		if len(v) < 2 || v[0] != '-' || v == "--" {
			break
		}
	cluster:
		for j := 1; j < len(v); j++ {
			switch v[j] {
			case 'e', 'E':
				if pos < 0 {
					pos = args[i].pos
				}
				if j+1 < len(v) {
					parts = append(parts, v[j+1:])
				} else if i+1 < len(args) {
					i++
					parts = append(parts, args[i].val)
				}
				break cluster
			case 'I', 'M', 'm':
				if j+1 == len(v) {
					i++
				}
				break cluster
			}
		}
	}
	end := min(i, len(args))
	if pos < 0 {
		return word{}, false, end
	}
	return word{val: strings.Join(parts, "\n"), pos: pos}, true, end
}

func nodeCode(args []word) (word, bool, int) {
	for i := 0; i < len(args); i++ {
		v := args[i].val
		switch {
		case v == "--eval" || v == "--print":
			if i+1 < len(args) {
				return args[i+1], true, i + 1
			}
			return word{}, false, len(args)
		case strings.HasPrefix(v, "--eval=") || strings.HasPrefix(v, "--print="):
			return word{val: v[strings.IndexByte(v, '=')+1:], pos: args[i].pos}, true, i + 1
		case v == "-r" || longWithArg[v]:
			i++
		case strings.HasPrefix(v, "--"):
		case len(v) > 1 && v[0] == '-':
			if strings.ContainsAny(v[1:], "ep") {
				if i+1 < len(args) {
					return args[i+1], true, i + 1
				}
				return word{}, false, len(args)
			}
		default:
			return word{}, false, i
		}
	}
	return word{}, false, len(args)
}

// readsStdin reports whether an interpreter command takes its program from
// standard input.
func readsStdin(name string, args []word) bool {
	var withArg string
	switch {
	case shells[name]:
		if _, ok, _ := shellScript(args); ok {
			return false
		}
		if leadingFlag(args, 's', "oO") {
			return true
		}
		withArg = "oO"
	case isPython(name):
		if _, ok, _ := pythonCode(args); ok || hasShortFlag(args, 'm') {
			return false
		}
		withArg = "WX"
	case isPerl(name):
		if _, ok, _ := perlCode(args); ok {
			return false
		}
		withArg = "IMm"
	case isNode(name):
		if _, ok, _ := nodeCode(args); ok {
			return false
		}
		withArg = "r"
	case isAppleScript(name):
		if _, ok, _ := osaCode(args); ok {
			return false
		}
		withArg = "ls"
	default:
		return false
	}
	ops := operands(args, withArg)
	return len(ops) == 0 || isStdinName(ops[0].val)
}

func hasShortFlag(args []word, f byte) bool {
	for _, a := range args {
		v := a.val
		if len(v) > 1 && v[0] == '-' && v[1] != '-' && strings.IndexByte(v[1:], f) >= 0 {
			return true
		}
	}
	return false
}

// leadingFlag reports option letter f among the options before the first
// operand, which are the only ones a shell reads as its own: in
// "bash ./x.sh -s" the -s belongs to the script.
func leadingFlag(args []word, f byte, withArg string) bool {
	for i := 0; i < len(args); i++ {
		v := args[i].val
		if v == "-" || v == "--" || len(v) < 2 || v[0] != '-' && v[0] != '+' {
			return false
		}
		if v[0] == '-' && v[1] != '-' && strings.IndexByte(v[1:], f) >= 0 {
			return true
		}
		if longWithArg[v] || len(v) == 2 && strings.IndexByte(withArg, v[1]) >= 0 {
			i++
		}
	}
	return false
}

func hasWord(args []word, s string) bool {
	for _, a := range args {
		if a.val == s {
			return true
		}
	}
	return false
}

// longWithArg lists the long options of the shells and interpreters
// handled here that take the next word as their argument.
var longWithArg = map[string]bool{
	"--rcfile": true, "--init-file": true, "--check-hash-based-pycs": true, "--require": true, "--import": true,
}

// operands returns the words of args that are not options. withArg lists
// the single-letter options that take the next word as their argument.
func operands(args []word, withArg string) []word {
	var out []word
	for i := 0; i < len(args); i++ {
		v := args[i].val
		if v == "--" {
			return append(out, args[i+1:]...)
		}
		if len(v) > 1 && v[0] == '-' {
			if len(v) == 2 && strings.IndexByte(withArg, v[1]) >= 0 || longWithArg[v] {
				i++
			}
			continue
		}
		out = append(out, args[i])
	}
	return out
}

type decoder struct {
	step step
	// arg is literal input given as an argument; when nil the decoder
	// reads standard input.
	arg *word
}

func decoderFor(name string, args []word) (decoder, bool) {
	switch name {
	case "base64":
		if !hasShortFlag(args, 'd') && !hasShortFlag(args, 'D') && !hasLongPrefix(args, "--decode") {
			return decoder{}, false
		}
		if ops := operands(args, "w"); len(ops) > 0 && !isStdinName(ops[0].val) {
			return decoder{}, false
		}
		return decoder{step: base64Step(hasShortFlag(args, 'i') || hasLongPrefix(args, "--ignore-garbage"))}, true
	case "base32", "basenc":
		if !hasShortFlag(args, 'd') && !hasLongPrefix(args, "--decode") {
			return decoder{}, false
		}
		if ops := operands(args, "w"); len(ops) > 0 && !isStdinName(ops[0].val) {
			return decoder{}, false
		}
		garbage := hasShortFlag(args, 'i') || hasLongPrefix(args, "--ignore-garbage")
		switch {
		case name == "base32" || hasWord(args, "--base32"):
			return decoder{step: base32Step(garbage)}, true
		case hasWord(args, "--base64") || hasWord(args, "--base64url"):
			return decoder{step: base64Step(garbage)}, true
		}
		return decoder{}, false
	case "openssl":
		b64 := len(args) > 0 && args[0].val == "base64" || hasWord(args, "-base64") || hasWord(args, "-a")
		if !b64 || !hasWord(args, "-d") || hasWord(args, "-in") {
			return decoder{}, false
		}
		return decoder{step: base64Step(false)}, true
	case "xxd":
		rev, plain, cols := xxdFlags(args)
		if !rev {
			return decoder{}, false
		}
		st := xxdStep(plain, cols)
		ops := operands(args, "cglson")
		if len(ops) == 0 || isStdinName(ops[0].val) {
			return decoder{step: st}, true
		}
		if plain && isHexText(ops[0].val) {
			return decoder{step: st, arg: &ops[0]}, true
		}
		return decoder{}, false
	case "rev":
		if ops := operands(args, ""); len(ops) == 0 || len(ops) == 1 && isStdinName(ops[0].val) {
			return decoder{step: revStep}, true
		}
	}
	return decoder{}, false
}

// hasLongPrefix reports a word that is long option full or, as getopt
// accepts, an unambiguous prefix of it such as --d for --decode.
func hasLongPrefix(args []word, full string) bool {
	for _, a := range args {
		if len(a.val) > 2 && strings.HasPrefix(full, a.val) {
			return true
		}
	}
	return false
}

// xxdFlags reads the options xxd -r depends on: -r (also -revert), -p
// (also -ps, -postscript, -plain, or clustered as -rp) and the column count
// that limits each line of a reverted dump (-c N, -cN, -cols N).
func xxdFlags(args []word) (rev, plain bool, cols int) {
	cols = 16
	for i, a := range args {
		v, ok := strings.CutPrefix(a.val, "-")
		if !ok {
			continue
		}
		switch {
		case v == "revert":
			rev = true
		case v == "plain" || v == "postscript" || v == "ps":
			plain = true
		case v == "c" || v == "cols":
			if i+1 < len(args) {
				cols = colsValue(args[i+1].val, cols)
			}
		case strings.HasPrefix(v, "c"):
			cols = colsValue(v[1:], cols)
		case len(v) <= 2:
			rev = rev || strings.IndexByte(v, 'r') >= 0
			plain = plain || strings.IndexByte(v, 'p') >= 0
		}
	}
	return rev, plain, cols
}

func colsValue(s string, def int) int {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 256 {
		return def
	}
	return n
}

// split skips assignments, reserved words and commands that run another
// command, and returns the base name of the program that runs and its
// arguments.
func (c *command) split() (name string, args []word) {
	i := commandStart(c.words)
	if i >= len(c.words) {
		return "", nil
	}
	v := c.words[i].val
	return v[strings.LastIndexByte(v, '/')+1:], c.words[i+1:]
}

// precommands run the command that follows their options. The value lists
// their options that take an argument.
var precommands = map[string]string{
	"sudo": "ughpCDrtUT", "doas": "uC", "env": "uCS", "exec": "a", "command": "", "builtin": "",
	"nohup": "", "nice": "n", "time": "fo", "timeout": "sk", "stdbuf": "ioe", "setsid": "",
	"busybox": "", "chroot": "", "ionice": "cnpP", "chrt": "", "taskset": "", "unbuffer": "",
	"flock": "wE", "sshpass": "dfpP",
}

// positionals counts the operands a precommand takes before the command.
var positionals = map[string]int{"timeout": 1, "chroot": 1, "chrt": 1, "taskset": 1, "flock": 1}

var reserved = map[string]bool{
	"!": true, "{": true, "if": true, "then": true, "else": true, "elif": true,
	"do": true, "while": true, "until": true,
}

// runners run a command given among their arguments. Their option syntax
// varies too much to find where that command starts, so every interpreter
// among their arguments counts as run.
var runners = map[string]bool{
	"watch": true, "strace": true, "ltrace": true, "valgrind": true, "unshare": true, "nsenter": true,
	"firejail": true, "bwrap": true, "systemd-run": true, "xvfb-run": true, "dbus-run-session": true,
	"fakeroot": true, "proot": true, "catchsegv": true, "numactl": true, "ssh": true, "docker": true,
	"podman": true, "kubectl": true, "parallel": true, "entr": true, "flatpak-spawn": true,
	"toolbox": true, "distrobox": true, "pkexec": true, "sg": true, "chronic": true, "torsocks": true,
	"proxychains": true, "proxychains4": true, "setpriv": true, "cgexec": true, "gosu": true,
	"su-exec": true, "sshpass": true, "faketime": true, "systemd-inhibit": true, "toybox": true,
	"busybox": true, "xterm": true, "screen": true,
}

// commandNames marks the words of ws that name a program that runs: the
// command name after assignments and precommands, the command after the
// options of xargs, the command after find -exec, -execdir, -ok or -okdir,
// and every argument of a runner.
func commandNames(ws []word) []bool {
	names := make([]bool, len(ws))
	i := commandStart(ws)
	for i < len(ws) {
		names[i] = true
		v := ws[i].val
		b := v[strings.LastIndexByte(v, '/')+1:]
		switch {
		case b == "xargs":
			j := min(skipOptions(ws, i+1, "adEILnPs"), len(ws))
			i = j + commandStart(ws[j:])
			continue
		case b == "find":
			for j := i + 1; j < len(ws); j++ {
				switch ws[j].val {
				case "-exec", "-execdir", "-ok", "-okdir":
					if k := j + 1 + commandStart(ws[j+1:]); k < len(ws) {
						names[k] = true
					}
				}
			}
		case isRunner(ws, i, b):
			for j := i + 1; j < len(ws); j++ {
				names[j] = true
			}
		}
		break
	}
	return names
}

// isRunner reports a runner at word i, including the forms ip netns exec
// and tmux new or new-session.
func isRunner(ws []word, i int, b string) bool {
	switch b {
	case "ip":
		return i+2 < len(ws) && ws[i+1].val == "netns" && ws[i+2].val == "exec"
	case "tmux":
		for _, w := range ws[i+1:] {
			if w.val == "new" || w.val == "new-session" {
				return true
			}
		}
		return false
	}
	return runners[b]
}

func commandStart(ws []word) int {
	i, _, _ := skipPrecommands(ws, false)
	return i
}

// skipPrecommands returns the index of the word naming the program that
// runs. With collect it also returns the precommands it skipped, by base
// name, and the assignments, such as those given to env.
func skipPrecommands(ws []word, collect bool) (i int, wrappers, assigns []string) {
	for i < len(ws) {
		v := ws[i].val
		switch {
		case v == "function":
			// function NAME { ...; }: the body's first command runs.
			i += 2
			continue
		case v == "coproc" && i+2 < len(ws) && ws[i+2].val == "{":
			// coproc NAME { ...; }
			i += 2
			continue
		case v == "coproc":
			i++
			continue
		}
		if reserved[v] || isAssignment(v) {
			if collect && !reserved[v] {
				assigns = append(assigns, v)
			}
			i++
			continue
		}
		b := v[strings.LastIndexByte(v, '/')+1:]
		opts, ok := precommands[b]
		if !ok {
			return i, wrappers, assigns
		}
		if collect {
			wrappers = append(wrappers, b)
		}
		i = skipOptions(ws, i+1, opts) + positionals[b]
	}
	return min(i, len(ws)), wrappers, assigns
}

func skipOptions(ws []word, i int, withArg string) int {
	for i < len(ws) {
		v := ws[i].val
		if v == "--" {
			return i + 1
		}
		if len(v) < 2 || v[0] != '-' {
			return i
		}
		if len(v) == 2 && strings.IndexByte(withArg, v[1]) >= 0 {
			i++
		}
		i++
	}
	return i
}

func isAssignment(s string) bool {
	eq := strings.IndexByte(s, '=')
	if eq <= 0 {
		return false
	}
	name := strings.TrimSuffix(s[:eq], "+")
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c != '_' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	return true
}
