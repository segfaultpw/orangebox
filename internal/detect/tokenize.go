package detect

import "strings"

type word struct {
	val string
	pos int
	// subFrom and subTo delimit the pipelines, in script.pipelines, of the
	// substitutions inside the word; equal when it has none.
	subFrom, subTo int
}

type input struct {
	text string
	pos  int
	// redirected is set for here-documents and here-strings, as opposed to
	// the output of an earlier pipeline stage.
	redirected bool
}

type command struct {
	words  []word
	stdin  *input
	redirs []redirWord
	// piped is set when a pipe follows the command, whether or not the
	// stage after it is a command the tokenizer kept.
	piped bool
}

// redirWord is a redirection: its operator, with the file descriptor
// number when one was given, and its target word. For a here-document the
// target is the delimiter.
type redirWord struct {
	op     string
	target word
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
	redirOp string
	// hasSub and subFrom track the substitutions of the current word.
	hasSub  bool
	subFrom int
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
		// Only the pipelines already complete are returned: closing the open
		// frames would copy their text after the time ran out.
		return lx.out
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
	if !f.hasSub {
		f.hasSub = true
		f.subFrom = len(lx.out.pipelines)
	}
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
		f.redirOp = "&>"
		lx.i += 2
		if lx.peek(0) == '>' {
			f.redirOp = "&>>"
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
		lx.pipeOn(f)
		lx.i += 2
	default:
		lx.pipeOn(f)
		lx.i++
	}
}

// pipeOn ends a pipeline stage at a pipe operator.
func (lx *lexer) pipeOn(f *frame) {
	lx.endWord(f)
	if f.cmd != nil {
		f.cmd.piped = true
	}
	lx.pipe(f)
}

func (lx *lexer) redirect(f *frame) {
	fd := ""
	if f.inWord && len(f.word) > 0 && strings.Trim(string(f.word), "0123456789") == "" {
		// A file descriptor number such as the 2 in 2>&1.
		fd = string(f.word)
		f.word = f.word[:0]
		f.inWord = false
	}
	lx.endWord(f)
	rest := lx.text[lx.i:]
	n := 1
	switch {
	case strings.HasPrefix(rest, "<("), strings.HasPrefix(rest, ">("):
		lx.push(f, ')', 2)
		return
	case strings.HasPrefix(rest, "<<<"):
		f.redir = redirString
		n = 3
	case strings.HasPrefix(rest, "<<-"):
		f.redir = redirHeredocTabs
		n = 3
	case strings.HasPrefix(rest, "<<"):
		f.redir = redirHeredoc
		n = 2
	case strings.HasPrefix(rest, ">>"), strings.HasPrefix(rest, ">|"), strings.HasPrefix(rest, ">&"),
		strings.HasPrefix(rest, "<&"), strings.HasPrefix(rest, "<>"):
		f.redir = redirFile
		n = 2
	default:
		f.redir = redirFile
	}
	f.redirOp = fd + rest[:n]
	lx.i += n
}

func (lx *lexer) endWord(f *frame) {
	if !f.inWord {
		return
	}
	w := word{val: string(f.word), pos: f.wordPos}
	if f.hasSub {
		w.subFrom, w.subTo = f.subFrom, len(lx.out.pipelines)
		f.hasSub = false
	}
	f.word = f.word[:0]
	f.inWord = false
	r := f.redir
	f.redir = redirNone
	if r != redirNone {
		c := f.command()
		c.redirs = append(c.redirs, redirWord{op: f.redirOp, target: w})
	}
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
