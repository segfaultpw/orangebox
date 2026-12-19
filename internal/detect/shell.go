package detect

import (
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// Script is a shell command broken into pipelines of simple commands.
// Pipelines inside command and process substitutions are listed too, before
// the pipeline that holds them.
type Script struct {
	Pipelines [][]Cmd
	// Parsed is false when the shell parser could not read the text; the
	// pipelines then come from a tolerant tokenizer and are less exact.
	Parsed bool
}

// Cmd is one simple command.
type Cmd struct {
	// Name is the program that runs, as written after quote removal, with
	// assignments and wrappers such as sudo skipped. Expansions are kept as
	// written. It is empty for a statement that runs no program, such as a
	// bare assignment, and for a pipeline stage that is a compound command.
	Name string
	Args []string
	// Dynamic reports that the program cannot be read from the text: an
	// expansion, a substitution or a glob decides the name of the file run,
	// as in $cmd, ${a}${b}, c$(x)rl or /bin/c?t, or IFS or brace expansion
	// splits it. An expansion that only supplies a directory, as in
	// "$HOME/bin/tool", does not count.
	Dynamic   bool
	Redirects []Redirect
	// Heredoc is what the command reads from its last here-document or
	// here-string.
	Heredoc string
	// Wrappers are the commands such as sudo, env or nohup that run Name,
	// by base name, in order.
	Wrappers []string
	// Assigns are the variable assignments made for or by the command, as
	// NAME=value: prefix assignments, those given to env, and those of
	// declare, export, local, readonly and typeset.
	Assigns []string

	name wordInfo
	args []wordInfo
	doc  wordInfo
}

// Redirect is a redirection. Op is the operator with its file descriptor
// number, if any, such as ">", "2>&" or "<<". For a here-document Target
// is the delimiter.
type Redirect struct {
	Op, Target string
}

// wordInfo is what a word's structure says beyond its text.
type wordInfo struct {
	param   bool // it has a parameter expansion
	subst   bool // it is one command or process substitution and nothing else
	decoded bool // it has a substitution that runs a decoder
}

// maxParseBytes bounds the text given to the shell parser, whose cost
// grows faster than the tokenizer's on hostile input; longer text is
// tokenized.
const maxParseBytes = 256 << 10

// parseHook is nil except in tests, which set it to inject a panic into
// parsing.
var parseHook func(src string)

// ParseShell parses src as bash. It never fails: text the parser rejects,
// text longer than maxParseBytes, and a panic inside the parser all give
// the tokenizer's reading of src with Parsed false. The tokenizer stops
// after DefaultLimits().Budget and keeps the pipelines it completed.
func ParseShell(src string) Script {
	if len(src) <= maxParseBytes {
		if s, ok := parseRecovered(src); ok {
			return s
		}
	}
	return tokenScript(src, newRun(DefaultLimits()))
}

func parseRecovered(src string) (s Script, ok bool) {
	defer func() {
		if recover() != nil {
			s, ok = Script{}, false
		}
	}()
	return parseTree(src, newRun(DefaultLimits()))
}

// parseTree parses src with the shell parser and lets panics through, so
// the fuzz target finds them. r bounds the time spent expanding $'...'.
func parseTree(src string, r *run) (Script, bool) {
	if parseHook != nil {
		parseHook(src)
	}
	f, err := syntax.NewParser(syntax.Variant(syntax.LangBash)).Parse(strings.NewReader(src), "")
	if err != nil {
		return Script{}, false
	}
	b := &builder{src: src, r: r, copyLimit: 4*len(src) + 4096}
	b.stmts(f.Stmts)
	return Script{Pipelines: b.out, Parsed: true}, true
}

// builder turns a syntax tree into a Script.
type builder struct {
	src string
	r   *run
	out [][]Cmd
	// copied counts the bytes copied into rendered words. Every word that
	// holds a substitution copies the substitution's text, so nested
	// substitutions would copy a quadratic amount; past copyLimit words
	// are taken from the source as written instead.
	copied    int
	copyLimit int
	// decoders counts the pipelines in out that run a decoder.
	decoders int
}

func (b *builder) stmts(ss []*syntax.Stmt) {
	for _, s := range ss {
		b.stmt(s)
	}
}

func (b *builder) stmt(s *syntax.Stmt) {
	p := b.stage(s, nil, false)
	if len(p) == 0 {
		return
	}
	b.out = append(b.out, p)
	for _, c := range p {
		if isDecoder(c) {
			b.decoders++
			break
		}
	}
}

// stage appends the commands of s to the pipeline p. piped reports that s
// is a stage of a pipeline with more than one stage.
func (b *builder) stage(s *syntax.Stmt, p []Cmd, piped bool) []Cmd {
	switch c := s.Cmd.(type) {
	case nil:
		if len(s.Redirs) > 0 {
			var cmd Cmd
			b.redirects(&cmd, s.Redirs)
			p = append(p, cmd)
		}
	case *syntax.CallExpr:
		p = append(p, b.call(c, s.Redirs))
	case *syntax.DeclClause:
		p = append(p, b.decl(c, s.Redirs))
	case *syntax.BinaryCmd:
		if c.Op == syntax.Pipe || c.Op == syntax.PipeAll {
			p = b.stage(c.X, p, true)
			return b.stage(c.Y, p, true)
		}
		b.stmt(c.X)
		b.stmt(c.Y)
	case *syntax.Block:
		p = b.group(s, c.Stmts, p, piped)
	case *syntax.Subshell:
		p = b.group(s, c.Stmts, p, piped)
	case *syntax.TimeClause:
		if c.Stmt != nil {
			p = b.stage(c.Stmt, p, piped)
		}
	case *syntax.CoprocClause:
		if c.Stmt != nil {
			p = b.stage(c.Stmt, p, piped)
		}
	default:
		b.nested(c)
		p = b.opaque(s, p, piped)
	}
	return p
}

// group handles { ...; } and ( ... ). A group of one statement takes that
// statement's place, so "x | (sh)" is a pipeline into sh.
func (b *builder) group(s *syntax.Stmt, inner []*syntax.Stmt, p []Cmd, piped bool) []Cmd {
	if len(inner) != 1 {
		b.stmts(inner)
		return b.opaque(s, p, piped)
	}
	n := len(p)
	p = b.stage(inner[0], p, piped)
	if len(p) == n {
		return b.opaque(s, p, piped)
	}
	if len(s.Redirs) > 0 {
		b.redirects(&p[len(p)-1], s.Redirs)
	}
	return p
}

// opaque appends a nameless command standing for a compound command,
// whose own statements were added as pipelines, when it is a pipeline
// stage or has redirections.
func (b *builder) opaque(s *syntax.Stmt, p []Cmd, piped bool) []Cmd {
	if !piped && len(s.Redirs) == 0 {
		return p
	}
	var cmd Cmd
	b.redirects(&cmd, s.Redirs)
	return append(p, cmd)
}

// nested adds the statements found anywhere inside n as pipelines.
func (b *builder) nested(n syntax.Node) {
	syntax.Walk(n, func(x syntax.Node) bool {
		if st, ok := x.(*syntax.Stmt); ok {
			b.stmt(st)
			return false
		}
		return true
	})
}

func (b *builder) call(c *syntax.CallExpr, redirs []*syntax.Redirect) Cmd {
	var cmd Cmd
	for _, a := range c.Assigns {
		cmd.Assigns = append(cmd.Assigns, b.assign(a))
	}
	ws := make([]word, len(c.Args))
	infos := make([]wordInfo, len(c.Args))
	for i, w := range c.Args {
		ws[i].val, infos[i] = b.word(w, quoteNone)
		ws[i].pos = i
	}
	start, wrappers, assigns := skipPrecommands(ws, true)
	cmd.Wrappers = wrappers
	cmd.Assigns = append(cmd.Assigns, assigns...)
	if start < len(ws) {
		cmd.Name, cmd.name = ws[start].val, infos[start]
		cmd.Dynamic = dynamicName(c.Args[start])
		for _, w := range ws[start+1:] {
			cmd.Args = append(cmd.Args, w.val)
		}
		if start+1 < len(infos) {
			cmd.args = infos[start+1:]
		}
	}
	b.redirects(&cmd, redirs)
	return cmd
}

func (b *builder) decl(c *syntax.DeclClause, redirs []*syntax.Redirect) Cmd {
	var cmd Cmd
	for _, a := range c.Assigns {
		cmd.Assigns = append(cmd.Assigns, b.assign(a))
	}
	if c.Variant != nil {
		cmd.Name = c.Variant.Value
	}
	for _, a := range c.Args {
		var v string
		var info wordInfo
		switch {
		case a.Naked && a.Value != nil:
			v, info = b.word(a.Value, quoteNone)
		case a.Naked && a.Name != nil:
			v = a.Name.Value
		default:
			v = b.assign(a)
			cmd.Assigns = append(cmd.Assigns, v)
		}
		cmd.Args = append(cmd.Args, v)
		cmd.args = append(cmd.args, info)
	}
	b.redirects(&cmd, redirs)
	return cmd
}

func (b *builder) assign(a *syntax.Assign) string {
	if a.Name == nil || a.Index != nil || a.Array != nil {
		b.substs(a)
		return b.slice(a)
	}
	op := "="
	if a.Append {
		op = "+="
	}
	v := ""
	if a.Value != nil {
		v, _ = b.word(a.Value, quoteNone)
	}
	return a.Name.Value + op + v
}

func (b *builder) redirects(cmd *Cmd, rs []*syntax.Redirect) {
	for _, r := range rs {
		op := r.Op.String()
		if r.N != nil {
			op = r.N.Value + op
		}
		var target string
		var info wordInfo
		if r.Word != nil {
			target, info = b.word(r.Word, quoteNone)
		}
		cmd.Redirects = append(cmd.Redirects, Redirect{Op: op, Target: target})
		switch {
		case r.Op == syntax.WordHdoc:
			cmd.Heredoc, cmd.doc = target, info
		case r.Hdoc != nil:
			q := quoteHeredoc
			if r.Word != nil && quotedDelimiter(r.Word) {
				q = quoteSingle
			}
			body, bodyInfo := b.word(r.Hdoc, q)
			if r.Op == syntax.DashHdoc {
				body = stripTabs(body)
			}
			cmd.Heredoc, cmd.doc = body, bodyInfo
		}
	}
}

// quotedDelimiter reports a here-document delimiter with any quoting,
// which makes the body literal.
func quotedDelimiter(w *syntax.Word) bool {
	for _, p := range w.Parts {
		l, ok := p.(*syntax.Lit)
		if !ok || strings.IndexByte(l.Value, '\\') >= 0 {
			return true
		}
	}
	return false
}

// stripTabs removes the leading tabs of every line, as <<- does.
func stripTabs(s string) string {
	lines := strings.SplitAfter(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimLeft(l, "\t")
	}
	return strings.Join(lines, "")
}

// quoting is the context of a literal, which decides what a backslash
// escapes.
type quoting uint8

const (
	quoteNone quoting = iota
	quoteDouble
	quoteHeredoc
	// quoteSingle is the body of a here-document with a quoted delimiter,
	// where nothing is special.
	quoteSingle
)

// word renders w after quote removal, with expansions kept as written,
// and adds the pipelines of its substitutions.
func (b *builder) word(w *syntax.Word, q quoting) (string, wordInfo) {
	info := b.substs(w)
	info.subst = wholeSubst(w)
	if len(w.Parts) == 1 {
		if v, ok := b.renderSingle(w.Parts[0], q); ok {
			return v, info
		}
	}
	if b.copied > b.copyLimit {
		return b.slice(w), info
	}
	var sb strings.Builder
	b.render(&sb, w.Parts, q)
	b.copied += sb.Len()
	return sb.String(), info
}

// wholeSubst reports a word that is one command or process substitution,
// possibly in double quotes.
func wholeSubst(w *syntax.Word) bool {
	ps := w.Parts
	if len(ps) == 1 {
		if dq, ok := ps[0].(*syntax.DblQuoted); ok {
			ps = dq.Parts
		}
	}
	if len(ps) != 1 {
		return false
	}
	switch ps[0].(type) {
	case *syntax.CmdSubst, *syntax.ProcSubst:
		return true
	}
	return false
}

// renderSingle renders a word of one part without copying when it can.
func (b *builder) renderSingle(p syntax.WordPart, q quoting) (string, bool) {
	switch x := p.(type) {
	case *syntax.Lit:
		if q == quoteSingle || strings.IndexByte(x.Value, '\\') < 0 {
			return x.Value, true
		}
	case *syntax.SglQuoted:
		if !x.Dollar {
			return x.Value, true
		}
	case *syntax.DblQuoted:
		if len(x.Parts) == 1 {
			return b.renderSingle(x.Parts[0], quoteDouble)
		}
		if len(x.Parts) == 0 {
			return "", true
		}
	case *syntax.CmdSubst, *syntax.ProcSubst, *syntax.ParamExp, *syntax.ArithmExp, *syntax.ExtGlob:
		return b.slice(x), true
	}
	return "", false
}

func (b *builder) render(sb *strings.Builder, ps []syntax.WordPart, q quoting) {
	for _, p := range ps {
		switch x := p.(type) {
		case *syntax.Lit:
			sb.WriteString(unquoteLit(x.Value, q))
		case *syntax.SglQuoted:
			if x.Dollar {
				v, _, _ := unescape(x.Value, escANSI, b.r)
				sb.WriteString(v)
			} else {
				sb.WriteString(x.Value)
			}
		case *syntax.DblQuoted:
			b.render(sb, x.Parts, quoteDouble)
		default:
			sb.WriteString(b.slice(x))
		}
	}
}

// substs adds the pipelines of the substitutions inside n, nested ones
// such as the default value of ${x:-$(id)} included, and returns what they
// and its parameter expansions say about the word holding n.
func (b *builder) substs(n syntax.Node) wordInfo {
	var info wordInfo
	syntax.Walk(n, func(x syntax.Node) bool {
		switch y := x.(type) {
		case *syntax.CmdSubst:
			info.decoded = b.substitution(y.Stmts) || info.decoded
			return false
		case *syntax.ProcSubst:
			info.decoded = b.substitution(y.Stmts) || info.decoded
			return false
		case *syntax.ParamExp:
			info.param = true
		}
		return true
	})
	return info
}

// substitution adds the pipelines of a substitution's statements and
// reports whether one of them runs a decoder.
func (b *builder) substitution(ss []*syntax.Stmt) bool {
	before := b.decoders
	b.stmts(ss)
	return b.decoders > before
}

// slice is the source text of n.
func (b *builder) slice(n syntax.Node) string {
	start, end := int(n.Pos().Offset()), int(n.End().Offset())
	end = min(max(end, 0), len(b.src))
	start = min(max(start, 0), end)
	return b.src[start:end]
}

// unquoteLit removes the backslashes that quote characters in a literal.
func unquoteLit(v string, q quoting) string {
	if q == quoteSingle || strings.IndexByte(v, '\\') < 0 {
		return v
	}
	var sb strings.Builder
	sb.Grow(len(v))
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c != '\\' || i+1 == len(v) {
			sb.WriteByte(c)
			continue
		}
		next := v[i+1]
		switch {
		case q == quoteNone,
			q == quoteDouble && strings.IndexByte("$`\"\\", next) >= 0,
			q == quoteHeredoc && strings.IndexByte("$`\\", next) >= 0:
			sb.WriteByte(next)
			i++
		default:
			sb.WriteByte(c)
		}
	}
	return sb.String()
}

// dynamicName reports whether w, a command name, leaves the program to be
// decided at run time; Cmd.Dynamic describes the cases.
func dynamicName(w *syntax.Word) bool {
	dyn := false
	var scan func(ps []syntax.WordPart, quoted bool) bool
	scan = func(ps []syntax.WordPart, quoted bool) bool {
		for _, p := range ps {
			switch x := p.(type) {
			case *syntax.Lit:
				for i := 0; i < len(x.Value); i++ {
					switch c := x.Value[i]; {
					case c == '\\' && !quoted:
						i++
					case c == '/':
						dyn = false
					case !quoted && (c == '*' || c == '?' || c == '[' && strings.IndexByte(x.Value[i:], ']') > 0):
						dyn = true
					}
				}
			case *syntax.SglQuoted:
				if strings.IndexByte(x.Value, '/') >= 0 {
					dyn = false
				}
			case *syntax.DblQuoted:
				if scan(x.Parts, true) {
					return true
				}
			case *syntax.ParamExp:
				if x.Param != nil && x.Param.Value == "IFS" {
					return true
				}
				dyn = true
			default:
				dyn = true
			}
		}
		return false
	}
	if scan(w.Parts, false) {
		return true
	}
	if dyn {
		return true
	}
	braces := &syntax.Word{Parts: append([]syntax.WordPart(nil), w.Parts...)}
	return syntax.SplitBraces(braces)
}

// tokenScript is the Script read from the tokenizer, for text the parser
// cannot take.
func tokenScript(src string, r *run) Script {
	sc := tokenize(src, r)
	s := Script{Pipelines: make([][]Cmd, 0, len(sc.pipelines))}
	for _, p := range sc.pipelines {
		cmds := make([]Cmd, 0, len(p))
		for _, c := range p {
			cmds = append(cmds, tokenCmd(c))
		}
		s.Pipelines = append(s.Pipelines, cmds)
	}
	return s
}

func tokenCmd(c *command) Cmd {
	var cmd Cmd
	start, wrappers, assigns := skipPrecommands(c.words, true)
	cmd.Wrappers, cmd.Assigns = wrappers, assigns
	if start < len(c.words) {
		cmd.Name = c.words[start].val
		cmd.name = tokenInfo(cmd.Name)
		cmd.Dynamic = dynamicText(cmd.Name)
		for _, w := range c.words[start+1:] {
			cmd.Args = append(cmd.Args, w.val)
			cmd.args = append(cmd.args, tokenInfo(w.val))
		}
	}
	for _, r := range c.redirs {
		cmd.Redirects = append(cmd.Redirects, Redirect{Op: r.op, Target: r.target.val})
	}
	if c.stdin != nil {
		cmd.Heredoc = c.stdin.text
		cmd.doc = tokenInfo(c.stdin.text)
	}
	return cmd
}

// tokenInfo guesses wordInfo from a token's text, whose quoting the
// tokenizer has removed.
func tokenInfo(v string) wordInfo {
	var info wordInfo
	for i := 0; i+1 < len(v); i++ {
		if v[i] == '$' && (v[i+1] == '{' || v[i+1] == '_' || isAlnum(v[i+1])) {
			info.param = true
			break
		}
	}
	info.subst = strings.HasPrefix(v, "$(") && strings.HasSuffix(v, ")") ||
		strings.HasPrefix(v, "<(") && strings.HasSuffix(v, ")") ||
		len(v) > 1 && v[0] == '`' && v[len(v)-1] == '`'
	return info
}

// dynamicText is dynamicName for a token's text.
func dynamicText(v string) bool {
	if strings.Contains(v, "$IFS") || strings.Contains(v, "${IFS") {
		return true
	}
	return strings.ContainsAny(v[strings.LastIndexByte(v, '/')+1:], "$`*?")
}
