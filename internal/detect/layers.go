// Package detect looks for dangerous and obfuscated activity in agent
// events. Unwrap is its first stage: it peels a shell command into the
// layers hidden inside it, so every later rule sees the decoded text too.
package detect

import (
	"strings"
	"time"
)

// Via values say how a layer was obtained from its parent.
const (
	ViaOriginal = "original"
	ViaShC      = "sh -c"
	ViaEval     = "eval"
	ViaBase64   = "base64"
	ViaHex      = "hex"
	ViaPrintf   = "printf"
	ViaANSIC    = "ansi-c"
	ViaRev      = "rev"
	ViaURL      = "url"
	ViaHeredoc  = "heredoc"
	ViaPython   = "python -c"
	ViaPerl     = "perl -e"
	ViaNode     = "node -e"
)

// Layer is one text found in a command. Depth 0 is the command itself;
// a layer at depth n was found in a layer at depth n-1.
type Layer struct {
	Depth int
	Via   string
	Text  string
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

// Unwrap returns cmd as layer 0 followed by every layer found inside it,
// breadth first: all layers of one depth come before the next depth, and
// within a depth they follow the order of their parents and then the order
// in which they appear in the parent. A candidate becomes a layer only if it
// is valid UTF-8, at least 90 percent printable and not already a layer.
// exhausted reports that a limit stopped the work, so layers may be
// missing. Fields of lim that are not positive take their DefaultLimits
// value.
func Unwrap(cmd string, lim Limits) (layers []Layer, exhausted bool) {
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
	r := newRun(lim)
	r.seen[cmd] = struct{}{}
	nodes := []node{{Layer: Layer{Via: ViaOriginal, Text: cmd}}}
	for i := 0; i < len(nodes) && !r.expired(); i++ {
		n := nodes[i]
		for _, c := range r.candidates(n) {
			if r.expired() {
				break
			}
			if !r.admit(c.text) {
				continue
			}
			if n.Depth >= lim.MaxDepth {
				r.deep = true
				break
			}
			r.seen[c.text] = struct{}{}
			r.used += len(c.text)
			nodes = append(nodes, node{Layer: Layer{Depth: n.Depth + 1, Via: c.via, Text: c.text}, then: c.then})
		}
	}
	layers = make([]Layer, len(nodes))
	for i, n := range nodes {
		layers[i] = n.Layer
	}
	return layers, r.late || r.full || r.deep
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
	seen     map[string]struct{}
}

func newRun(lim Limits) *run {
	return &run{lim: lim, deadline: time.Now().Add(lim.Budget), seen: map[string]struct{}{}}
}

// tick is called once per step of every loop over input. It reads the
// clock only every 256 steps, which keeps the cost negligible while still
// noticing the deadline within microseconds.
func (r *run) tick() bool {
	if r.late {
		return true
	}
	r.ticks++
	if r.ticks%256 == 0 && time.Now().After(r.deadline) {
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

func (r *run) admit(text string) bool {
	if strings.TrimSpace(text) == "" {
		return false
	}
	if _, dup := r.seen[text]; dup {
		return false
	}
	if len(text) > r.room() {
		r.full = true
		return false
	}
	return printable(text, r)
}

// node is a layer and the decoders still to apply to it: in
// "echo X | base64 -d | rev" the base64 layer carries the rev step.
type node struct {
	Layer
	then []step
}

type step struct {
	via    string
	decode func(string, *run) (string, bool)
}

var (
	base64Step = step{ViaBase64, decodeBase64}
	hexStep    = step{ViaHex, decodeHex}
	revStep    = step{ViaRev, reverseLines}
)

// cand is a possible layer: text found at offset pos of its parent.
type cand struct {
	via  string
	text string
	pos  int
	then []step
}

func (r *run) candidates(n node) []cand {
	var cs []cand
	if len(n.then) > 0 {
		s := n.then[0]
		if out, ok := s.decode(n.Text, r); ok {
			cs = append(cs, cand{via: s.via, text: out, pos: -1, then: n.then[1:]})
		}
	}
	sc := tokenize(n.Text, r)
	for _, p := range sc.pipelines {
		if r.tick() {
			return nil
		}
		cs = r.pipelineCands(p, cs)
	}
	if c, ok := ansiLayer(n.Text, sc.ansi, r); ok {
		cs = append(cs, c)
	}
	if c, ok := hexRunLayer(n.Text, sc.ansi, r); ok {
		cs = append(cs, c)
	}
	if c, ok := urlLayer(n.Text, r); ok {
		cs = append(cs, c)
	}
	cs = append(cs, base64Runs(n.Text, r)...)
	return sortByPos(cs, r)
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

func (r *run) pipelineCands(p []*command, cs []cand) []cand {
	for k, c := range p {
		name, args := c.split()
		if name == "" {
			continue
		}
		if w, ok := wrapped(name, args); ok {
			cs = append(cs, w)
		}
		if name == "printf" {
			if out, numeric, ok := r.printf(args); ok && numeric {
				cs = append(cs, cand{via: ViaPrintf, text: out, pos: c.words[0].pos})
			}
		}
		if d, ok := decoderFor(name, args); ok {
			if dc, ok := r.decoderCand(p, k, d); ok {
				cs = append(cs, dc)
			}
		}
		if readsStdin(name, args) {
			if in, ok := r.stdinOf(p, k); ok && in.redirected {
				cs = append(cs, cand{via: ViaHeredoc, text: in.text, pos: in.pos})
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
	for m := k + 1; m < len(p) && p[m].stdin == nil; m++ {
		name, args := p[m].split()
		next, ok := decoderFor(name, args)
		if !ok || next.arg != nil {
			break
		}
		then = append(then, next.step)
	}
	out, ok := d.step.decode(in.text, r)
	return cand{via: d.step.via, text: out, pos: in.pos, then: then}, ok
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
				if o.val != "-" {
					return input{}, false
				}
			}
			continue
		case "echo":
			return input{text: echoOutput(args, r), pos: argPos(prev, args)}, true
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

// wrapped returns the script a shell, eval or interpreter command runs from
// its arguments.
func wrapped(name string, args []word) (cand, bool) {
	var w word
	var ok bool
	var via string
	switch {
	case shells[name]:
		w = shellScript(args)
		ok, via = w.pos >= 0, ViaShC
	case name == "eval":
		if len(args) == 0 {
			return cand{}, false
		}
		vals := make([]string, len(args))
		for i, a := range args {
			vals[i] = a.val
		}
		w, ok, via = word{val: strings.Join(vals, " "), pos: args[0].pos}, true, ViaEval
	case isPython(name):
		w, ok = pythonCode(args)
		via = ViaPython
	case isPerl(name):
		w, ok = perlCode(args)
		via = ViaPerl
	case isNode(name):
		w, ok = nodeCode(args)
		via = ViaNode
	}
	return cand{via: via, text: w.val, pos: w.pos}, ok
}

var noWord = word{pos: -1}

// shellScript finds the command string of sh -c: the first operand after
// an option cluster containing c.
func shellScript(args []word) word {
	sawC := false
	for i := 0; i < len(args); i++ {
		v := args[i].val
		switch {
		case v == "-" || v == "--":
			if sawC && i+1 < len(args) {
				return args[i+1]
			}
			return noWord
		case strings.HasPrefix(v, "--"):
			if v == "--rcfile" || v == "--init-file" {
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
			if sawC {
				return args[i]
			}
			return noWord
		}
	}
	return noWord
}

// pythonCode reads options the way Python does: -c takes the rest of its
// cluster or the next word, and -m ends option processing.
func pythonCode(args []word) (word, bool) {
	for i := 0; i < len(args); i++ {
		v := args[i].val
		if len(v) < 2 || v[0] != '-' || v == "--" {
			return word{}, false
		}
		if v[1] == '-' {
			continue
		}
		for j := 1; j < len(v); j++ {
			switch v[j] {
			case 'c':
				if j+1 < len(v) {
					return word{val: v[j+1:], pos: args[i].pos}, true
				}
				if i+1 < len(args) {
					return args[i+1], true
				}
				return word{}, false
			case 'm':
				return word{}, false
			case 'W', 'X':
				if j+1 == len(v) {
					i++
				}
				j = len(v)
			}
		}
	}
	return word{}, false
}

// perlCode joins every -e and -E program, as perl does.
func perlCode(args []word) (word, bool) {
	var parts []string
	pos := -1
	for i := 0; i < len(args); i++ {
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
	if pos < 0 {
		return word{}, false
	}
	return word{val: strings.Join(parts, "\n"), pos: pos}, true
}

func nodeCode(args []word) (word, bool) {
	for i := 0; i < len(args); i++ {
		v := args[i].val
		switch {
		case v == "--eval" || v == "--print":
			if i+1 < len(args) {
				return args[i+1], true
			}
			return word{}, false
		case strings.HasPrefix(v, "--eval=") || strings.HasPrefix(v, "--print="):
			return word{val: v[strings.IndexByte(v, '=')+1:], pos: args[i].pos}, true
		case v == "-r" || v == "--require" || v == "--import":
			i++
		case strings.HasPrefix(v, "--"):
		case len(v) > 1 && v[0] == '-':
			if strings.ContainsAny(v[1:], "ep") {
				if i+1 < len(args) {
					return args[i+1], true
				}
				return word{}, false
			}
		default:
			return word{}, false
		}
	}
	return word{}, false
}

// readsStdin reports whether an interpreter command takes its program from
// standard input.
func readsStdin(name string, args []word) bool {
	var withArg string
	switch {
	case shells[name]:
		if shellScript(args).pos >= 0 {
			return false
		}
		if hasShortFlag(args, 's') {
			return true
		}
		withArg = "oO"
	case isPython(name):
		if _, ok := pythonCode(args); ok || hasShortFlag(args, 'm') {
			return false
		}
		withArg = "WX"
	case isPerl(name):
		if _, ok := perlCode(args); ok {
			return false
		}
		withArg = "IMm"
	case isNode(name):
		if _, ok := nodeCode(args); ok {
			return false
		}
		withArg = "r"
	default:
		return false
	}
	ops := operands(args, withArg)
	return len(ops) == 0 || ops[0].val == "-"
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

func hasWord(args []word, s string) bool {
	for _, a := range args {
		if a.val == s {
			return true
		}
	}
	return false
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
			if len(v) == 2 && strings.IndexByte(withArg, v[1]) >= 0 {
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
		if !hasShortFlag(args, 'd') && !hasShortFlag(args, 'D') && !hasWord(args, "--decode") {
			return decoder{}, false
		}
		if ops := operands(args, "w"); len(ops) > 0 && ops[0].val != "-" {
			return decoder{}, false
		}
		return decoder{step: base64Step}, true
	case "openssl":
		b64 := len(args) > 0 && args[0].val == "base64" || hasWord(args, "-base64") || hasWord(args, "-a")
		if !b64 || !hasWord(args, "-d") || hasWord(args, "-in") {
			return decoder{}, false
		}
		return decoder{step: base64Step}, true
	case "xxd":
		if !xxdRevertPlain(args) {
			return decoder{}, false
		}
		ops := operands(args, "cglson")
		if len(ops) == 0 || ops[0].val == "-" {
			return decoder{step: hexStep}, true
		}
		if isHexText(ops[0].val) {
			return decoder{step: hexStep, arg: &ops[0]}, true
		}
		return decoder{}, false
	case "rev":
		if ops := operands(args, ""); len(ops) == 0 || len(ops) == 1 && ops[0].val == "-" {
			return decoder{step: revStep}, true
		}
	}
	return decoder{}, false
}

// xxdRevertPlain reports -r and -p, which xxd also accepts as -revert,
// -plain, -ps, -postscript or clustered as -rp.
func xxdRevertPlain(args []word) bool {
	var rev, plain bool
	for _, a := range args {
		v, ok := strings.CutPrefix(a.val, "-")
		if !ok {
			continue
		}
		switch v {
		case "revert":
			rev = true
		case "plain", "postscript", "ps":
			plain = true
		default:
			if len(v) <= 2 {
				rev = rev || strings.IndexByte(v, 'r') >= 0
				plain = plain || strings.IndexByte(v, 'p') >= 0
			}
		}
	}
	return rev && plain
}

// Shell syntax.

type word struct {
	val string
	pos int
}

type input struct {
	text string
	pos  int
	// redirected is set for here-documents and here-strings, as opposed to
	// the output of an earlier pipeline stage.
	redirected bool
}

type command struct {
	words []word
	stdin *input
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
	"busybox": "", "chroot": "",
}

// positionals counts the operands a precommand takes before the command.
var positionals = map[string]int{"timeout": 1, "chroot": 1}

var reserved = map[string]bool{
	"!": true, "{": true, "if": true, "then": true, "else": true, "elif": true,
	"do": true, "while": true, "until": true,
}

func commandStart(ws []word) int {
	i := 0
	for i < len(ws) {
		v := ws[i].val
		if reserved[v] || isAssignment(v) {
			i++
			continue
		}
		b := v[strings.LastIndexByte(v, '/')+1:]
		opts, ok := precommands[b]
		if !ok {
			return i
		}
		i = skipOptions(ws, i+1, opts) + positionals[b]
	}
	return i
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

// span is an ANSI-C quoted string, $'...', in the text.
type span struct {
	start, end int
	val        string
	numeric    bool
}

// script is what tokenize finds: every pipeline, those inside command and
// process substitutions included, and every ANSI-C quoted string.
type script struct {
	pipelines [][]*command
	ansi      []span
}

type redir uint8

const (
	redirNone redir = iota
	redirFile
	redirHeredoc
	redirHeredocTabs
	redirString
)

// maxNest bounds the substitutions that get their own frame; deeper ones
// are kept as plain text. A substitution's text is copied into the word
// around it, so this also keeps memory within a small multiple of the
// input.
const maxNest = 8

// frame is the lexer state of the top level or of one substitution.
type frame struct {
	closer  byte // 0 at the top level, ')' or '`'
	start   int  // offset of the substitution
	parens  int
	dquote  bool
	word    []byte
	inWord  bool
	wordPos int
	redir   redir
	cmd     *command
	pipe    []*command
}

func (f *frame) begin(pos int) {
	if !f.inWord {
		f.inWord = true
		f.wordPos = pos
	}
}

func (f *frame) add(pos int, c byte) {
	f.begin(pos)
	f.word = append(f.word, c)
}

func (f *frame) command() *command {
	if f.cmd == nil {
		f.cmd = &command{}
	}
	return f.cmd
}

type heredoc struct {
	delim string
	tabs  bool
	cmd   *command
}

type lexer struct {
	text   string
	i      int
	r      *run
	frames []*frame
	docs   []heredoc
	out    script
}

// tokenize splits text into commands well enough to find wrappers and
// decoder inputs. It understands quoting, escapes, substitutions, pipes,
// lists, redirections and here-documents; it is not a full shell parser and
// never fails: whatever it cannot make sense of becomes plain words.
func tokenize(text string, r *run) script {
	lx := &lexer{text: text, r: r, frames: []*frame{{}}}
	for lx.i < len(text) && !r.tick() {
		lx.step()
	}
	if r.late {
		// Nothing found from here on is used; closing the open frames would
		// only copy their text.
		return script{}
	}
	for len(lx.frames) > 1 {
		lx.pop(len(text))
	}
	lx.endCommand(lx.frames[0])
	return lx.out
}

func (lx *lexer) top() *frame { return lx.frames[len(lx.frames)-1] }

func (lx *lexer) peek(k int) byte {
	if lx.i+k < len(lx.text) {
		return lx.text[lx.i+k]
	}
	return 0
}

// step consumes at least one byte.
func (lx *lexer) step() {
	f := lx.top()
	c := lx.text[lx.i]
	if f.dquote {
		lx.stepQuoted(f, c)
		return
	}
	switch c {
	case ' ', '\t':
		lx.endWord(f)
		lx.i++
	case '\n':
		lx.endCommand(f)
		lx.i++
		lx.readHeredocs()
	case ';':
		lx.endCommand(f)
		lx.i++
	case '&':
		lx.amp(f)
	case '|':
		lx.bar(f)
	case '(':
		f.parens++
		lx.endCommand(f)
		lx.i++
	case ')':
		lx.closeParen(f)
	case '<', '>':
		lx.redirect(f)
	case '#':
		if f.inWord {
			f.add(lx.i, c)
			lx.i++
			return
		}
		if nl := strings.IndexByte(lx.text[lx.i:], '\n'); nl >= 0 {
			lx.i += nl
		} else {
			lx.i = len(lx.text)
		}
	case '\\':
		switch lx.peek(1) {
		case 0:
			f.add(lx.i, c)
			lx.i++
		case '\n':
			lx.i += 2
		default:
			f.add(lx.i, lx.text[lx.i+1])
			lx.i += 2
		}
	case '\'':
		lx.single(f)
	case '"':
		f.begin(lx.i)
		f.dquote = true
		lx.i++
	case '$':
		lx.dollar(f)
	case '`':
		lx.backtick(f)
	default:
		f.add(lx.i, c)
		lx.i++
	}
}

func (lx *lexer) stepQuoted(f *frame, c byte) {
	switch c {
	case '"':
		f.dquote = false
		lx.i++
	case '\\':
		next := lx.peek(1)
		if next == 0 || strings.IndexByte("$`\"\\\n", next) < 0 {
			f.add(lx.i, c)
			lx.i++
			return
		}
		if next != '\n' {
			f.add(lx.i, next)
		}
		lx.i += 2
	case '$':
		switch lx.peek(1) {
		case '(':
			lx.push(f, ')', 2)
		case '{':
			lx.braces(f)
		default:
			f.add(lx.i, c)
			lx.i++
		}
	case '`':
		lx.backtick(f)
	default:
		f.add(lx.i, c)
		lx.i++
	}
}

func (lx *lexer) dollar(f *frame) {
	switch lx.peek(1) {
	case '\'':
		lx.ansiC(f)
	case '"':
		f.begin(lx.i)
		f.dquote = true
		lx.i += 2
	case '(':
		lx.push(f, ')', 2)
	case '{':
		lx.braces(f)
	default:
		f.add(lx.i, '$')
		lx.i++
	}
}

func (lx *lexer) single(f *frame) {
	f.begin(lx.i)
	body := lx.text[lx.i+1:]
	k := strings.IndexByte(body, '\'')
	if k < 0 {
		f.word = append(f.word, body...)
		lx.i = len(lx.text)
		return
	}
	f.word = append(f.word, body[:k]...)
	lx.i += k + 2
}

func (lx *lexer) ansiC(f *frame) {
	start := lx.i
	j := start + 2
	for j < len(lx.text) && lx.text[j] != '\'' && !lx.r.tick() {
		if lx.text[j] == '\\' {
			j++
		}
		j++
	}
	body := lx.text[start+2 : min(j, len(lx.text))]
	end := min(j+1, len(lx.text))
	val, numeric, _ := unescape(body, escANSI, lx.r)
	f.begin(start)
	f.word = append(f.word, val...)
	lx.out.ansi = append(lx.out.ansi, span{start: start, end: end, val: val, numeric: numeric})
	lx.i = end
}

// braces copies a parameter expansion, ${...}, into the word as it is.
func (lx *lexer) braces(f *frame) {
	f.begin(lx.i)
	depth := 0
	j := lx.i + 2
	for j < len(lx.text) && !lx.r.tick() {
		c := lx.text[j]
		j++
		switch {
		case c == '\\':
			j++
		case c == '{':
			depth++
		case c == '}' && depth == 0:
			f.word = append(f.word, lx.text[lx.i:j]...)
			lx.i = j
			return
		case c == '}':
			depth--
		}
	}
	j = min(j, len(lx.text))
	f.word = append(f.word, lx.text[lx.i:j]...)
	lx.i = j
}

// push starts a command or process substitution, or a backquoted command,
// whose opening is skip bytes long.
func (lx *lexer) push(f *frame, closer byte, skip int) {
	f.begin(lx.i)
	if len(lx.frames) >= maxNest {
		end := lx.skipNested(closer, lx.i+skip)
		f.word = append(f.word, lx.text[lx.i:end]...)
		lx.i = end
		return
	}
	lx.frames = append(lx.frames, &frame{closer: closer, start: lx.i})
	lx.i += skip
}

// skipNested returns the offset just past the closer that ends a
// substitution starting before j.
func (lx *lexer) skipNested(closer byte, j int) int {
	depth := 0
	for j < len(lx.text) && !lx.r.tick() {
		c := lx.text[j]
		j++
		switch {
		case c == '\\':
			j++
		case c == '\'' && closer == ')':
			k := strings.IndexByte(lx.text[j:], '\'')
			if k < 0 {
				return len(lx.text)
			}
			j += k + 1
		case c == '(' && closer == ')':
			depth++
		case c == closer && (closer == '`' || depth == 0):
			return j
		case c == closer:
			depth--
		}
	}
	return min(j, len(lx.text))
}

// pop ends the innermost substitution at end and adds its text to the word
// around it.
func (lx *lexer) pop(end int) {
	f := lx.top()
	lx.endCommand(f)
	lx.frames = lx.frames[:len(lx.frames)-1]
	p := lx.top()
	p.word = append(p.word, lx.text[f.start:end]...)
}

func (lx *lexer) backtick(f *frame) {
	if f.closer == '`' {
		lx.i++
		lx.pop(lx.i)
		return
	}
	lx.push(f, '`', 1)
}

func (lx *lexer) closeParen(f *frame) {
	switch {
	case f.parens > 0:
		f.parens--
		lx.endCommand(f)
		lx.i++
	case f.closer == ')':
		lx.i++
		lx.pop(lx.i)
	default:
		lx.endCommand(f)
		lx.i++
	}
}

func (lx *lexer) amp(f *frame) {
	switch lx.peek(1) {
	case '&':
		lx.endCommand(f)
		lx.i += 2
	case '>':
		lx.endWord(f)
		f.redir = redirFile
		lx.i += 2
		if lx.peek(0) == '>' {
			lx.i++
		}
	default:
		lx.endCommand(f)
		lx.i++
	}
}

func (lx *lexer) bar(f *frame) {
	switch lx.peek(1) {
	case '|':
		lx.endCommand(f)
		lx.i += 2
	case '&':
		lx.pipe(f)
		lx.i += 2
	default:
		lx.pipe(f)
		lx.i++
	}
}

func (lx *lexer) redirect(f *frame) {
	if f.inWord && len(f.word) > 0 && strings.Trim(string(f.word), "0123456789") == "" {
		// A file descriptor number such as the 2 in 2>&1.
		f.word = f.word[:0]
		f.inWord = false
	}
	lx.endWord(f)
	rest := lx.text[lx.i:]
	switch {
	case strings.HasPrefix(rest, "<<<"):
		f.redir = redirString
		lx.i += 3
	case strings.HasPrefix(rest, "<<-"):
		f.redir = redirHeredocTabs
		lx.i += 3
	case strings.HasPrefix(rest, "<<"):
		f.redir = redirHeredoc
		lx.i += 2
	case strings.HasPrefix(rest, "<("), strings.HasPrefix(rest, ">("):
		lx.push(f, ')', 2)
	case strings.HasPrefix(rest, ">>"), strings.HasPrefix(rest, ">|"), strings.HasPrefix(rest, ">&"),
		strings.HasPrefix(rest, "<&"), strings.HasPrefix(rest, "<>"):
		f.redir = redirFile
		lx.i += 2
	default:
		f.redir = redirFile
		lx.i++
	}
}

func (lx *lexer) endWord(f *frame) {
	if !f.inWord {
		return
	}
	w := word{val: string(f.word), pos: f.wordPos}
	f.word = f.word[:0]
	f.inWord = false
	r := f.redir
	f.redir = redirNone
	switch r {
	case redirFile:
	case redirHeredoc, redirHeredocTabs:
		lx.docs = append(lx.docs, heredoc{delim: w.val, tabs: r == redirHeredocTabs, cmd: f.command()})
	case redirString:
		f.command().stdin = &input{text: w.val, pos: w.pos, redirected: true}
	default:
		c := f.command()
		c.words = append(c.words, w)
	}
}

func (lx *lexer) pipe(f *frame) {
	lx.endWord(f)
	f.redir = redirNone
	if f.cmd != nil && len(f.cmd.words) > 0 {
		f.pipe = append(f.pipe, f.cmd)
	}
	f.cmd = nil
}

func (lx *lexer) endCommand(f *frame) {
	lx.pipe(f)
	if len(f.pipe) > 0 {
		lx.out.pipelines = append(lx.out.pipelines, f.pipe)
		f.pipe = nil
	}
}

// readHeredocs reads the bodies of the here-documents opened on the line
// that just ended.
func (lx *lexer) readHeredocs() {
	docs := lx.docs
	lx.docs = nil
	for _, d := range docs {
		start := lx.i
		end, next := len(lx.text), len(lx.text)
		var stripped strings.Builder
		for j := start; j < len(lx.text) && !lx.r.tick(); {
			lineEnd, after := len(lx.text), len(lx.text)
			if k := strings.IndexByte(lx.text[j:], '\n'); k >= 0 {
				lineEnd, after = j+k, j+k+1
			}
			line := lx.text[j:lineEnd]
			if d.tabs {
				line = strings.TrimLeft(line, "\t")
			}
			if line == d.delim {
				end, next = j, after
				break
			}
			if d.tabs {
				stripped.WriteString(line)
				if after > lineEnd {
					stripped.WriteByte('\n')
				}
			}
			j = after
		}
		body := lx.text[start:end]
		if d.tabs {
			body = stripped.String()
		}
		d.cmd.stdin = &input{text: body, pos: start, redirected: true}
		lx.i = next
	}
}
