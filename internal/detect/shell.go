package detect

import (
	"slices"
	"strings"
	"unicode/utf8"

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

	// loops are the for loops over a word list, in order.
	loops []loopVar
	// meta says, for each pipeline, where it stands; the token fallback
	// leaves it empty. parents gives, for each list scope, the scope it
	// stands in, whose working directory it starts from; -1 for the top
	// level.
	meta    []pipeMeta
	parents []int
	// seeds lists, for a scope bash can enter from more than one place,
	// the scopes whose working directories it may start from, the most
	// recent last, in place of its parent: a case item starts where the
	// case was entered, or where an earlier item that fell through to it
	// ended. Some of these scopes hold no pipeline and only gather the
	// directories of others. nil for every other scope.
	seeds [][]int
	// joins are the points where a scope takes on the directories of
	// another, in order: after esac the shell may be wherever an item left
	// it.
	joins []scopeJoin
	// owners gives, for each list scope, the innermost scope around it, or
	// itself, that bash runs in a subshell: a subshell, a substitution, a
	// list run in the background or as a coprocess, or a compound command
	// that is a stage of a pipeline other than the last. The variables set
	// there end with it. 0, the top level, stands for none. ends gives the
	// last scope opened inside each scope: scopes are numbered in the order
	// they open, so those inside one are the numbers up to that.
	owners, ends []int
	// tails marks the scopes among those owners that are the last stage of
	// a pipeline of several: a subshell in bash, the shell itself in zsh.
	// What is set there is afterwards either there or not, see
	// catState.endTail.
	tails []bool
	// feeds gives, for a scope among those owners that is a stage of a
	// pipeline or stands in the words of one, the command of the stage
	// before it, whose output is what a read in the scope is given.
	feeds map[int]Cmd
	// clears are the points where a loop ends that a read which found no
	// more input ended, in order: that read left its variables empty.
	clears []loopEnd
	// docs gives, for the scope of a compound command whose standard input
	// is a here-string or a here-document written out with no expansion in
	// it, that text: what a read in the scope is given.
	docs map[int]hereDoc
	// funcs are the function definitions that stand in no other, in order,
	// those with no command in them left out.
	funcs []funcSpan
}

// hereDoc is the standard input a compound command is given by its own
// redirections: text when seen says it is written out, and otherwise a
// file or something else that is not read.
type hereDoc struct {
	text string
	seen bool
}

// funcSpan is a function definition: its name, the pipelines from to to,
// to left out, that its body holds, and the scope of the body. What the
// body sets is set where the function is called, not where it is defined.
type funcSpan struct {
	name     string
	from, to int
	scope    int
}

// loopEnd says that from pipeline at on, the variables names, which the
// read in the condition of a loop set, have no value; scope is the list
// the loop stands in.
type loopEnd struct {
	at, scope int
	names     []string
	// tail says the loop was itself the last stage of a pipeline.
	tail bool
}

// scopeJoin says that from pipeline at on, scope into may also be in any
// of the working directories scope from ended with.
type scopeJoin struct {
	at, into, from int
}

// pipeMeta places a pipeline in the command's lists. scope numbers the
// list it is a command of: 0 is the top level, and every subshell,
// substitution, function, loop and conditional body has its own, as does
// a group that bash runs in a subshell: in the background, as a coprocess
// or as a pipeline stage. orRight
// marks a pipeline that runs only when the one before it failed, on the
// right of ||. sub marks a pipeline whose stage is a one-command subshell,
// as in (cd /). async marks a pipeline run in the background or as a
// coprocess, which bash runs in a subshell of its own.
type pipeMeta struct {
	scope   int
	orRight bool
	sub     bool
	async   bool
}

// loopVar is a for loop: its variable, the words it takes, as written
// after quote removal, the index of the first pipeline the loop holds, and
// the scope of its body, which says in which subshell, if any, the
// variable is set.
type loopVar struct {
	name  string
	items []string
	at    int
	scope int
}

// Cmd is one simple command.
type Cmd struct {
	// Name is the program that runs, as written after quote removal, with
	// assignments and wrappers such as sudo skipped. Expansions are kept as
	// written, cut to maxExpansionText bytes. It is empty for a statement
	// that runs no program, such as a bare assignment, and for a pipeline
	// stage that is a compound command.
	Name string
	Args []string
	// Dynamic reports that the program cannot be read from the text: an
	// expansion, a substitution or a glob decides the name of the file run,
	// as in $cmd, ${a}${b}, c$(x)rl or /bin/c?t, or IFS or brace expansion
	// splits it. An expansion that only supplies a directory, as in
	// "$HOME/bin/tool", does not count, nor does a name that is one whole
	// command substitution, as in eval "$(ssh-agent -s)": that is a program
	// printing the command, which is ordinary, and when the program decodes
	// it decode-then-execute reports it.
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
	// doc describes standard input when it is a here-document, a
	// here-string or a process substitution read through <.
	doc wordInfo
	// sub: bash runs the command in a subshell of its own, as a stage of
	// its pipeline other than the last, in the background, as a coprocess
	// or as the one command of ( ). What it assigns ends with it.
	sub bool
	// tail: the command is the last stage of a pipeline of several, which
	// bash runs in a subshell and zsh in the shell itself. What it assigns
	// is afterwards either there or not.
	tail bool
}

// Redirect is a redirection. Op is the operator with its file descriptor
// number, if any, such as ">", "2>&" or "<<". For a here-document Target
// is the delimiter.
type Redirect struct {
	Op, Target string
}

// wordInfo is what a word's structure says beyond its text.
type wordInfo struct {
	param bool // it has a parameter expansion
	subst bool // it is one command or process substitution and nothing else
	// decoded: it has a substitution that runs a decoder, or expands a
	// variable assigned such a substitution earlier in the script.
	decoded bool
	// fetched: the whole word is data from a network fetcher such as curl.
	// It is one substitution that runs a fetcher, or one expansion of a
	// variable assigned such a word, with at most blanks around it and
	// semicolons after it. A word that only has fetched data somewhere
	// inside, as in "git checkout $V", is not fetched.
	fetched bool
}

// merge adds what src says about where the data came from.
func (w *wordInfo) merge(src wordInfo) {
	w.decoded = w.decoded || src.decoded
	w.fetched = w.fetched || src.fetched
}

// maxExpansionText bounds the text of one expansion copied into a word.
// Substitutions nest, and copying each into the words around it would
// make the words' total size quadratic in the command; the commands
// inside a substitution are pipelines of their own anyway.
const maxExpansionText = 128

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
	b := &builder{
		src: src, r: r, vars: map[string]wordInfo{}, parents: []int{-1}, seeds: [][]int{nil}, owners: []int{0}, ends: []int{0},
		tails: []bool{false}, brokenTo: noBreak,
	}
	b.stmts(f.Stmts)
	b.ends[0] = b.scopes
	return Script{
		Pipelines: b.out, Parsed: true, loops: b.loops, meta: b.meta, parents: b.parents, seeds: b.seeds, joins: b.joins,
		owners: b.owners, ends: b.ends, tails: b.tails, feeds: b.feeds, clears: b.clears, docs: b.docs,
		funcs: b.funcs,
	}, true
}

// builder turns a syntax tree into a Script.
type builder struct {
	src string
	r   *run
	out [][]Cmd
	// decoders and fetchers count the pipelines in out that run a decoder
	// or a network fetcher.
	decoders, fetchers int
	// vars holds, for each variable assigned so far, whether its value
	// came from a decoding or fetching substitution.
	vars    map[string]wordInfo
	loops   []loopVar
	meta    []pipeMeta
	parents []int
	seeds   [][]int
	joins   []scopeJoin
	owners  []int
	ends    []int
	tails   []bool
	feeds   map[int]Cmd
	clears  []loopEnd
	docs    map[int]hereDoc
	// feed, when set, is the stage before the one being read, for the
	// scope that stage opens if it is a compound command.
	feed  *Cmd
	funcs []funcSpan
	// inFunc says the body of a function is being read.
	inFunc bool
	// depth counts the loops around what is being read, and brokenTo is the
	// outermost of them, counted from 1, that a break read so far inside the
	// innermost leaves; noBreak when there is none.
	depth, brokenTo int
	// scope is the list being read, scopes the number handed out so far;
	// orRight, sub and async describe the pipeline being read, see
	// pipeMeta.
	scope, scopes       int
	orRight, sub, async bool
}

// scopeKind says how the shells run a list scope.
type scopeKind uint8

const (
	// scopeList is a list of the shell itself: a group, a loop or
	// condition body, a function, a case item.
	scopeList scopeKind = iota
	// scopeShell is a list every shell runs in a subshell.
	scopeShell
	// scopeTail is a compound command that is the last stage of a pipeline
	// of several: a subshell in bash, the shell itself in zsh.
	scopeTail
)

// stageKind is the kind of scope of a compound command that is a pipeline
// stage, the last one or another, or is none.
func stageKind(piped, last bool) scopeKind {
	switch {
	case !piped:
		return scopeList
	case last:
		return scopeTail
	}
	return scopeShell
}

// enter reads f in a list scope of its own, of the kind given, see
// Script.owners and Script.tails.
func (b *builder) enter(kind scopeKind, f func()) {
	saved := b.scope
	b.scopes++
	n := b.scopes
	b.scope = n
	b.parents = append(b.parents, saved)
	b.seeds = append(b.seeds, nil)
	owner := b.owners[saved]
	if kind != scopeList {
		owner = n
	}
	b.owners = append(b.owners, owner)
	b.ends = append(b.ends, n)
	b.tails = append(b.tails, kind == scopeTail)
	if kind != scopeList && b.feed != nil {
		if b.feeds == nil {
			b.feeds = map[int]Cmd{}
		}
		b.feeds[n] = *b.feed
	}
	b.feed = nil
	f()
	b.ends[n] = b.scopes
	b.scope = saved
}

// subshell reads f, which appends the commands of a stage to p, in a
// subshell scope, and marks the commands it added as run there.
func (b *builder) subshell(p []Cmd, f func([]Cmd) []Cmd) []Cmd {
	n := len(p)
	b.enter(scopeShell, func() { p = f(p) })
	markSub(p[min(n, len(p)):])
	return p
}

func markSub(cmds []Cmd) {
	for i := range cmds {
		cmds[i].sub = true
	}
}

// gather hands out a scope that holds no pipeline and stands for the
// working directories of the scopes given, the most recent last.
func (b *builder) gather(from ...int) int {
	b.scopes++
	b.parents = append(b.parents, b.scope)
	b.seeds = append(b.seeds, from)
	b.owners = append(b.owners, b.owners[b.scope])
	b.ends = append(b.ends, b.scopes)
	b.tails = append(b.tails, false)
	return b.scopes
}

func (b *builder) stmts(ss []*syntax.Stmt) {
	for _, s := range ss {
		b.stmt(s)
	}
}

func (b *builder) stmt(s *syntax.Stmt) {
	sub, async := b.sub, b.async
	b.sub, b.async = false, false
	detached := s.Background || s.Coprocess || s.Disown
	var p []Cmd
	if detached {
		// The lists inside run in a subshell: { cd /; x; } & and
		// cd / && x & leave the directory of what follows alone.
		p = b.subshell(nil, func(p []Cmd) []Cmd { return b.stage(s, p, false, true) })
	} else {
		p = b.stage(s, nil, false, true)
	}
	m := pipeMeta{scope: b.scope, orRight: b.orRight, sub: b.sub, async: b.async || detached}
	b.sub, b.async = sub, async
	if len(p) == 0 {
		return
	}
	b.out = append(b.out, p)
	b.meta = append(b.meta, m)
	dec, fetch := flows(p)
	if dec {
		b.decoders++
	}
	if fetch {
		b.fetchers++
	}
}

// flows reports whether a pipeline's output may be decoded or fetched
// data: a stage decodes or fetches, or passes on data that was, such as
// echo "$x" after x=$(curl ...). Fetched data is passed on only as a whole
// word.
func flows(p []Cmd) (decoded, fetched bool) {
	decoded = slices.ContainsFunc(p, isDecoder)
	fetched = slices.ContainsFunc(p, isFetcher)
	for i := range p {
		c := &p[i]
		in := c.name
		in.merge(c.doc)
		for _, a := range c.args {
			in.merge(a)
		}
		decoded = decoded || in.decoded
		fetched = fetched || in.fetched
	}
	return decoded, fetched
}

// stage appends the commands of s to the pipeline p. piped reports that s
// is a stage of a pipeline with more than one stage, and last that no
// stage follows it: every other stage runs in a subshell.
func (b *builder) stage(s *syntax.Stmt, p []Cmd, piped, last bool) []Cmd {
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
			n := len(p)
			p = b.stage(c.X, p, true, false)
			markSub(p[min(n, len(p)):])
			n = len(p)
			if n > 0 {
				before := p[n-1]
				b.feed = &before
			}
			p = b.stage(c.Y, p, true, last)
			b.feed = nil
			if last {
				for i := min(n, len(p)); i < len(p); i++ {
					p[i].tail = true
				}
			}
			return p
		}
		b.stmt(c.X)
		if c.Op == syntax.OrStmt {
			saved := b.orRight
			b.orRight = true
			b.stmt(c.Y)
			b.orRight = saved
		} else {
			b.stmt(c.Y)
		}
	case *syntax.Block:
		if piped {
			// A pipeline stage has a working directory of its own.
			b.enter(stageKind(piped, last), func() { p = b.group(s, c.Stmts, p, piped, last) })
		} else {
			p = b.group(s, c.Stmts, p, piped, last)
		}
	case *syntax.Subshell:
		// A one-command subshell takes its command's place in the pipeline,
		// so the pipeline is marked; the lists inside get a scope of their
		// own either way.
		b.sub = b.sub || len(c.Stmts) == 1
		p = b.subshell(p, func(p []Cmd) []Cmd { return b.group(s, c.Stmts, p, piped, last) })
	case *syntax.TimeClause:
		if c.Stmt != nil {
			p = b.stage(c.Stmt, p, piped, last)
		}
	case *syntax.CoprocClause:
		b.async = true
		if c.Stmt != nil {
			p = b.subshell(p, func(p []Cmd) []Cmd { return b.stage(c.Stmt, p, piped, last) })
		}
	case *syntax.CaseClause:
		if piped {
			// A pipeline stage has a working directory of its own.
			b.enter(stageKind(piped, last), func() { b.caseClause(c) })
		} else {
			b.caseClause(c)
		}
		p = b.opaque(s, p, piped)
	default:
		doc, hasDoc := hereText(s.Redirs)
		span := funcSpan{from: len(b.out)}
		if fd, ok := c.(*syntax.FuncDecl); ok && fd.Name != nil && !b.inFunc {
			span.name, b.inFunc = fd.Name.Value, true
		}
		w, _ := c.(*syntax.WhileClause)
		f, _ := c.(*syntax.ForClause)
		loop := w != nil || f != nil
		outer := b.brokenTo
		if loop {
			b.depth++
			b.brokenTo = noBreak
		}
		b.enter(stageKind(piped, last), func() {
			span.scope = b.scope
			if hasDoc {
				if b.docs == nil {
					b.docs = map[int]hereDoc{}
				}
				b.docs[b.scope] = doc
			}
			if f != nil {
				b.loop(f)
			}
			b.nested(c)
		})
		if span.name != "" {
			b.inFunc = false
			if span.to = len(b.out); span.to > span.from {
				b.funcs = append(b.funcs, span)
			}
		}
		broken := false
		if loop {
			broken = b.brokenTo <= b.depth
			b.depth--
			// A break that leaves this loop may leave those around it too.
			if b.brokenTo > b.depth {
				b.brokenTo = noBreak
			}
			b.brokenTo = min(b.brokenTo, outer)
		}
		// A stage other than the last is a subshell in every shell: what its
		// read did to a variable is gone with it.
		if w != nil && !broken && (!piped || last) {
			if names := endOfInput(w); len(names) > 0 {
				b.clears = append(b.clears, loopEnd{at: len(b.out), scope: b.scope, names: names, tail: piped && last})
			}
		}
		p = b.opaque(s, p, piped)
	}
	return p
}

// noBreak is builder.brokenTo when no break has been read.
const noBreak = int(^uint(0) >> 1)

// breaks notes a break with the arguments args, which leaves that many of
// the loops around it, one when it gives no number. A number that is not
// written out may be any.
func (b *builder) breaks(args []string) {
	n := 1
	if len(args) > 0 {
		n = b.depth
		if v, ok := smallNumber(args[0]); ok {
			n = v
		}
	}
	b.brokenTo = min(b.brokenTo, max(b.depth-n+1, 1))
}

// smallNumber reads a decimal number of a few digits, the count of a
// break.
func smallNumber(s string) (int, bool) {
	if s == "" || len(s) > 6 {
		return 0, false
	}
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		n = n*10 + int(s[i]-'0')
	}
	return n, true
}

// maxReadNames bounds the variables of the read of one loop condition that
// are noted.
const maxReadNames = 16

// endOfInput is the variables that the read in the condition of the loop w
// reads into, when the loop goes on for as long as that read finds input:
// while read, or until ! read, alone or on the left of && with no read on
// the right. Such a loop ends, unless a break leaves it, with the read that
// found nothing, which empties its variables. A loop of the other sense,
// until read or while ! read, ends with a read that found something, and
// in any other condition what ended the loop is not known: nil for both.
func endOfInput(w *syntax.WhileClause) []string {
	if len(w.Cond) == 0 {
		return nil
	}
	s := w.Cond[len(w.Cond)-1]
	for {
		and, ok := s.Cmd.(*syntax.BinaryCmd)
		if !ok {
			break
		}
		if and.Op != syntax.AndStmt || s.Negated || s.Background || s.Coprocess || hasRead(and.Y) {
			return nil
		}
		s = and.X
	}
	call, ok := s.Cmd.(*syntax.CallExpr)
	if !ok || s.Negated != w.Until || s.Background || s.Coprocess || len(call.Args) < 2 || call.Args[0].Lit() != "read" {
		return nil
	}
	ws := make([]word, 0, len(call.Args)-1)
	for i, a := range call.Args[1:] {
		ws = append(ws, word{val: a.Lit(), pos: i})
	}
	names, _ := readVars(ws)
	return names[:min(len(names), maxReadNames)]
}

// maxCondNodes bounds the nodes of the right of an && in a loop condition
// that hasRead looks at: conditions nest, and looking through each in full
// would cost the square of the depth.
const maxCondNodes = 64

// hasRead reports a read command anywhere in n, or more of n than is
// looked at.
func hasRead(n syntax.Node) bool {
	found, seen := false, 0
	syntax.Walk(n, func(x syntax.Node) bool {
		if seen++; seen > maxCondNodes {
			found = true
		}
		if call, ok := x.(*syntax.CallExpr); ok && len(call.Args) > 0 && call.Args[0].Lit() == "read" {
			found = true
		}
		return !found
	})
	return found
}

// readVars is the variables a read with the arguments args reads into: its
// operands, or the array that -a names, for which array is true. The
// options are bash's; a cluster ends at the letter that takes a value, the
// rest of the word or the next word.
func readVars(args []word) (names []string, array bool) {
	add := func(v string) {
		if isAssignment(v + "=") {
			names = append(names, v)
		}
	}
	for i := 0; i < len(args); i++ {
		v := args[i].val
		if v == "--" {
			for _, a := range args[i+1:] {
				add(a.val)
			}
			break
		}
		if len(v) < 2 || v[0] != '-' {
			add(v)
			continue
		}
		for j := 1; j < len(v); j++ {
			if strings.IndexByte("adinNptu", v[j]) < 0 {
				continue
			}
			val := v[j+1:]
			if val == "" && i+1 < len(args) {
				i++
				val = args[i].val
			}
			if v[j] == 'a' {
				add(val)
				array = true
			}
			break
		}
	}
	return names, array
}

// hereText is what the redirections rs of a compound command make its
// standard input, ok when one of them sets it: the last that does. A
// here-string or a here-document with no expansion in it and of at most
// maxFedText bytes is text that is seen.
func hereText(rs []*syntax.Redirect) (doc hereDoc, ok bool) {
	for _, r := range rs {
		if r.N != nil && r.N.Value != "0" {
			continue
		}
		switch {
		case r.Op == syntax.WordHdoc:
			doc.text, doc.seen = literalWord(r.Word, quoteNone)
			ok = true
		case r.Hdoc != nil:
			q := quoteHeredoc
			if r.Word != nil && quotedDelimiter(r.Word) {
				q = quoteSingle
			}
			if doc.text, doc.seen = literalWord(r.Hdoc, q); doc.seen && r.Op == syntax.DashHdoc {
				doc.text = stripTabs(doc.text)
			}
			ok = true
		case r.Op == syntax.RdrIn || r.Op == syntax.RdrInOut || r.Op == syntax.DplIn:
			doc, ok = hereDoc{}, true
		}
	}
	if len(doc.text) > maxFedText {
		doc = hereDoc{}
	}
	return doc, ok
}

// literalWord is the text of a word with no expansion in it, after quote
// removal.
func literalWord(w *syntax.Word, q quoting) (string, bool) {
	if w == nil {
		return "", false
	}
	var sb strings.Builder
	var lits func(ps []syntax.WordPart, q quoting) bool
	lits = func(ps []syntax.WordPart, q quoting) bool {
		for _, p := range ps {
			switch x := p.(type) {
			case *syntax.Lit:
				sb.WriteString(unquoteLit(x.Value, q))
			case *syntax.SglQuoted:
				if x.Dollar {
					return false
				}
				sb.WriteString(x.Value)
			case *syntax.DblQuoted:
				if x.Dollar || !lits(x.Parts, quoteDouble) {
					return false
				}
			default:
				return false
			}
		}
		return true
	}
	if !lits(w.Parts, q) {
		return "", false
	}
	return sb.String(), true
}

// caseClause reads a case statement. Each item is a list of its own, and
// bash can enter it from several places: from the top of the case when
// its pattern matches, from the item before it after ;&, and from any
// earlier item that ended with ;;&, which goes on testing the patterns
// that follow. Bash runs the statement in the current shell, so after esac
// the directory may be the one any item left.
func (b *builder) caseClause(c *syntax.CaseClause) {
	outer := b.scope
	// 0 is the top level, never one of these scopes, and stands for none.
	left := 0
	b.enter(scopeList, func() {
		b.nested(c.Word)
		entry := b.scope
		resumed, prev := 0, 0
		through := false
		for _, it := range c.Items {
			item := 0
			b.enter(scopeList, func() {
				item = b.scope
				from := []int{entry}
				if resumed != 0 {
					from = append(from, resumed)
				}
				if through {
					from = append(from, prev)
				}
				if len(from) > 1 {
					b.seeds[item] = from
				}
				for _, pat := range it.Patterns {
					b.nested(pat)
				}
				b.stmts(it.Stmts)
			})
			resume := it.Op == syntax.Resume || it.Op == syntax.ResumeKorn
			through = resume || it.Op == syntax.Fallthrough
			switch {
			case !resume:
			case resumed == 0:
				resumed = item
			default:
				resumed = b.gather(resumed, item)
			}
			if left == 0 {
				left = item
			} else {
				left = b.gather(left, item)
			}
			prev = item
		}
	})
	if left != 0 {
		b.joins = append(b.joins, scopeJoin{at: len(b.out), into: outer, from: left})
	}
}

// loop records a for loop over a word list. The words are rendered
// without adding the pipelines of their substitutions, which nested adds.
func (b *builder) loop(f *syntax.ForClause) {
	it, ok := f.Loop.(*syntax.WordIter)
	if !ok || it.Name == nil {
		return
	}
	lv := loopVar{name: it.Name.Value, at: len(b.out), scope: b.scope}
	for _, w := range it.Items {
		var sb strings.Builder
		b.render(&sb, w.Parts, quoteNone)
		lv.items = append(lv.items, sb.String())
	}
	b.loops = append(b.loops, lv)
}

// group handles { ...; } and ( ... ). A group of one statement takes that
// statement's place, so "x | (sh)" is a pipeline into sh.
func (b *builder) group(s *syntax.Stmt, inner []*syntax.Stmt, p []Cmd, piped, last bool) []Cmd {
	if len(inner) != 1 {
		b.stmts(inner)
		return b.opaque(s, p, piped)
	}
	n := len(p)
	p = b.stage(inner[0], p, piped, last)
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

// nested adds the statements found anywhere inside n as pipelines. Those
// of a substitution in a word that belongs to n itself, such as the word
// of a case or the list of a for loop, run in a subshell and get a scope of
// their own, as substitutions in a command's words do.
func (b *builder) nested(n syntax.Node) {
	syntax.Walk(n, func(x syntax.Node) bool {
		switch y := x.(type) {
		case *syntax.Stmt:
			b.stmt(y)
			return false
		case *syntax.CmdSubst:
			b.substitution(y.Stmts)
			return false
		case *syntax.ProcSubst:
			b.substitution(y.Stmts)
			return false
		}
		return true
	})
}

func (b *builder) call(c *syntax.CallExpr, redirs []*syntax.Redirect) Cmd {
	var cmd Cmd
	for _, a := range c.Assigns {
		v, info := b.assign(a)
		cmd.Assigns = append(cmd.Assigns, v)
		// Prefix assignments only reach the command's environment.
		if len(c.Args) == 0 {
			b.setVar(a, info)
		}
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
		if cmd.Name == "break" {
			b.breaks(cmd.Args)
		}
	}
	b.redirects(&cmd, redirs)
	if baseName(cmd.Name) == "read" && (cmd.doc.decoded || cmd.doc.fetched) {
		names, _ := readVars(argWords(&cmd))
		for _, name := range names {
			b.vars[name] = wordInfo{decoded: cmd.doc.decoded, fetched: cmd.doc.fetched}
		}
	}
	return cmd
}

// setVar records whether a variable assignment stores decoded data.
func (b *builder) setVar(a *syntax.Assign, info wordInfo) {
	if a.Name != nil && a.Index == nil && a.Array == nil {
		b.vars[a.Name.Value] = wordInfo{decoded: info.decoded, fetched: info.fetched}
	}
}

func (b *builder) decl(c *syntax.DeclClause, redirs []*syntax.Redirect) Cmd {
	var cmd Cmd
	for _, a := range c.Assigns {
		v, _ := b.assign(a)
		cmd.Assigns = append(cmd.Assigns, v)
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
			v, info = b.assign(a)
			cmd.Assigns = append(cmd.Assigns, v)
			b.setVar(a, info)
		}
		cmd.Args = append(cmd.Args, v)
		cmd.args = append(cmd.args, info)
	}
	b.redirects(&cmd, redirs)
	return cmd
}

func (b *builder) assign(a *syntax.Assign) (string, wordInfo) {
	if a.Name == nil || a.Index != nil || a.Array != nil {
		info := b.substs(a)
		info.fetched = false
		return b.abbrev(a), info
	}
	op := "="
	if a.Append {
		op = "+="
	}
	var v string
	var info wordInfo
	if a.Value != nil {
		v, info = b.word(a.Value, quoteNone)
	}
	return a.Name.Value + op + v, info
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
		case r.Op == syntax.RdrIn && (r.N == nil || r.N.Value == "0") && isProcSubst(r.Word):
			cmd.doc = info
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

func isProcSubst(w *syntax.Word) bool {
	if w == nil || len(w.Parts) != 1 {
		return false
	}
	_, ok := w.Parts[0].(*syntax.ProcSubst)
	return ok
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
	info.fetched = info.fetched && soleExpansion(w.Parts)
	if len(w.Parts) == 1 {
		if v, ok := b.renderSingle(w.Parts[0], q); ok {
			return v, info
		}
	}
	var sb strings.Builder
	b.render(&sb, w.Parts, q)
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

// soleExpansion reports a word that is one substitution or one parameter
// expansion, possibly in double quotes, with nothing around it but blanks
// and, after it, semicolons: run as a script, " $x;" is $x.
func soleExpansion(ps []syntax.WordPart) bool {
	if len(ps) == 1 {
		if dq, ok := ps[0].(*syntax.DblQuoted); ok {
			ps = dq.Parts
		}
	}
	n := 0
	for _, p := range ps {
		switch x := p.(type) {
		case *syntax.CmdSubst, *syntax.ProcSubst:
			n++
		case *syntax.ParamExp:
			if x.Length || x.Width {
				return false
			}
			n++
		case *syntax.Lit:
			cut := " \t\n"
			if n > 0 {
				cut = " \t\n;"
			}
			if strings.Trim(x.Value, cut) != "" {
				return false
			}
		default:
			return false
		}
	}
	return n == 1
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
		return b.abbrev(x), true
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
			sb.WriteString(b.abbrev(x))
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
			info.merge(b.substitution(y.Stmts))
			return false
		case *syntax.ProcSubst:
			info.merge(b.substitution(y.Stmts))
			return false
		case *syntax.ParamExp:
			info.param = true
			if y.Param != nil {
				info.merge(b.vars[y.Param.Value])
			}
		}
		return true
	})
	return info
}

// substitution adds the pipelines of a substitution's statements and
// reports whether one of them runs a decoder or a network fetcher.
func (b *builder) substitution(ss []*syntax.Stmt) wordInfo {
	dec, fetch := b.decoders, b.fetchers
	b.enter(scopeShell, func() { b.stmts(ss) })
	return wordInfo{decoded: b.decoders > dec, fetched: b.fetchers > fetch}
}

// slice is the source text of n.
func (b *builder) slice(n syntax.Node) string {
	start, end := int(n.Pos().Offset()), int(n.End().Offset())
	end = min(max(end, 0), len(b.src))
	start = min(max(start, 0), end)
	return b.src[start:end]
}

// abbrev is the source text of n, cut after maxExpansionText bytes.
func (b *builder) abbrev(n syntax.Node) string {
	v := b.slice(n)
	if len(v) <= maxExpansionText {
		return v
	}
	i := maxExpansionText
	for k := 0; k < utf8.UTFMax-1 && !utf8.RuneStart(v[i]); k++ {
		i--
	}
	return v[:i] + "..."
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
	if wholeSubst(w) {
		return false
	}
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
	ts := &tokenState{decoding: []int{0}, fetching: []int{0}, vars: map[string]wordInfo{}}
	for _, p := range sc.pipelines {
		cmds := make([]Cmd, 0, len(p))
		for _, c := range p {
			cmds = append(cmds, ts.cmd(c))
		}
		// Every stage but the last runs in a subshell, and the last of
		// several in bash only.
		markSub(cmds[:max(len(cmds)-1, 0)])
		if len(cmds) > 1 {
			cmds[len(cmds)-1].tail = true
		}
		ts.decoding = append(ts.decoding, ts.decoding[len(ts.decoding)-1])
		ts.fetching = append(ts.fetching, ts.fetching[len(ts.fetching)-1])
		dec, fetch := flows(cmds)
		if dec {
			ts.decoding[len(ts.decoding)-1]++
		}
		if fetch {
			ts.fetching[len(ts.fetching)-1]++
		}
		s.Pipelines = append(s.Pipelines, cmds)
	}
	return s
}

// tokenState is what the token fallback knows while it reads pipelines in
// order: for each prefix of them, how many run a decoder or a fetcher (a
// word's substitutions are a range of pipelines), and the variables
// assigned so far.
type tokenState struct {
	decoding, fetching []int
	vars               map[string]wordInfo
}

func (ts *tokenState) info(w word) wordInfo {
	i := tokenInfo(w.val)
	whole := sole(w.val)
	if w.subTo > w.subFrom && w.subTo < len(ts.decoding) {
		i.decoded = ts.decoding[w.subTo] > ts.decoding[w.subFrom]
		i.fetched = tokenInfo(whole).subst && ts.fetching[w.subTo] > ts.fetching[w.subFrom]
	}
	v := w.val
	for k := 0; k < len(v); k++ {
		if v[k] != '$' {
			continue
		}
		j := k + 1
		if j < len(v) && v[j] == '{' {
			j++
		}
		e := j
		for e < len(v) && (v[e] == '_' || isAlnum(v[e])) {
			e++
		}
		if e > j {
			src := ts.vars[v[j:e]]
			i.decoded = i.decoded || src.decoded
			// Fetched data counts only when the reference is the whole word.
			if len(whole) == e-k && whole == v[k:e] || len(whole) == e-k+1 && j == k+2 && whole == v[k:e]+"}" {
				i.fetched = i.fetched || src.fetched
			}
		}
		k = e - 1
	}
	return i
}

// sole is v without the blanks around it and the semicolons after it,
// which soleExpansion ignores.
func sole(v string) string {
	return strings.TrimRight(strings.TrimLeft(v, " \t\n"), " \t\n;")
}

// assign records the assignment word w.
func (ts *tokenState) assign(w word) {
	name, value, _ := strings.Cut(w.val, "=")
	if !strings.HasSuffix(name, "+") {
		// Whether the value is wholly fetched is read from the value alone.
		w.val = value
		info := ts.info(w)
		ts.vars[name] = wordInfo{decoded: info.decoded, fetched: info.fetched}
	}
}

func (ts *tokenState) cmd(c *command) Cmd {
	var cmd Cmd
	start, wrappers, assigns := skipPrecommands(c.words, true)
	cmd.Wrappers, cmd.Assigns = wrappers, assigns
	if start >= len(c.words) {
		for _, w := range c.words {
			if isAssignment(w.val) {
				ts.assign(w)
			}
		}
	} else {
		cmd.Name = c.words[start].val
		cmd.name = ts.info(c.words[start])
		cmd.Dynamic = !cmd.name.subst && dynamicText(cmd.Name)
		decl := declarations[baseName(cmd.Name)]
		for _, w := range c.words[start+1:] {
			cmd.Args = append(cmd.Args, w.val)
			cmd.args = append(cmd.args, ts.info(w))
			if decl && isAssignment(w.val) {
				ts.assign(w)
			}
		}
	}
	for _, r := range c.redirs {
		cmd.Redirects = append(cmd.Redirects, Redirect{Op: r.op, Target: r.target.val})
		if (r.op == "<" || r.op == "0<") && strings.HasPrefix(r.target.val, "<(") {
			cmd.doc = ts.info(r.target)
		}
	}
	if c.stdin != nil {
		cmd.Heredoc = c.stdin.text
		cmd.doc = tokenInfo(c.stdin.text)
	}
	return cmd
}

// declarations are the builtins whose arguments may assign variables.
var declarations = map[string]bool{"export": true, "declare": true, "local": true, "readonly": true, "typeset": true}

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
