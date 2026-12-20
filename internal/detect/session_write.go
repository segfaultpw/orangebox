package detect

import (
	"strings"
	"unicode/utf8"
)

// langOther is the language of written content that is neither a shell
// script nor a program Unwrap has a layer kind for: ruby, php, a unit
// file, any other text. Like program text it gets the text rules only.
const langOther = "other"

// programText applies the rules that read text in any language to
// content that is no shell script: the indicator, path, hook setting and
// reverse shell text rules, and the hidden character and random token
// rules.
func programText(text, lang string, ind *indicators, raw bool) []Finding {
	l := Layer{Via: ViaOriginal, Text: text, Parent: -1, Lang: lang}
	out := structural(l, Script{})
	if raw {
		return append(out, categoryRaw(l, Script{})...)
	}
	return append(out, categoryWith(l, Script{}, ind)...)
}

// scriptLanguage says what written content is read as: LangShell for a
// path without an extension or with a shell's, the language of a python,
// perl or node file, and langOther for any other extension. A first line
// naming an interpreter decides instead, whatever the path.
func scriptLanguage(p, content string) string {
	if rest, ok := strings.CutPrefix(content, "#!"); ok {
		line, _, _ := strings.Cut(rest[:min(len(rest), 256)], "\n")
		f := strings.Fields(line)
		name := ""
		if len(f) > 0 {
			name = baseName(f[0])
		}
		if name == "env" {
			name = ""
			for _, a := range f[1:] {
				if !strings.HasPrefix(a, "-") && !isAssignment(a) {
					name = baseName(a)
					break
				}
			}
		}
		switch {
		case name == "":
		case shells[name]:
			return LangShell
		case isPython(name):
			return LangPython
		case isPerl(name):
			return LangPerl
		case isNode(name):
			return LangNode
		default:
			return langOther
		}
	}
	base := baseName(p)
	dot := strings.LastIndexByte(base, '.')
	if dot <= 0 {
		return LangShell
	}
	switch base[dot:] {
	case ".sh", ".bash", ".zsh", ".command":
		return LangShell
	case ".py":
		return LangPython
	case ".pl":
		return LangPerl
	case ".js", ".mjs", ".cjs":
		return LangNode
	}
	return langOther
}

// fileKey is the form in which a file written and a file run are
// compared: p read in the directory dir, in canonical form, so that ~,
// $HOME, ${HOME} and /home/NAME are one root, and $PWD is dir. With dir
// empty, the directory is not known and a relative p gives its cleaned
// relative name.
// It is empty for a path that names no one file: an expansion, a pattern,
// the root or a home directory, or one longer than the rules read.
func fileKey(dir, p string) string {
	if p == "" || len(p) > maxPathLen {
		return ""
	}
	// The working directory written out is the directory p is read in.
	for _, here := range []string{"$PWD/", "${PWD}/", "$(pwd)/", "`pwd`/"} {
		if rest, ok := strings.CutPrefix(p, here); ok && rest != "" {
			p = "./" + rest
			break
		}
	}
	c := cleanFile(p)
	if strings.ContainsAny(c, "$`*?[") {
		return ""
	}
	if c[0] != '/' && c[0] != '~' && dir != "" {
		c = dir + "/" + c
	}
	if len(c) > maxPathLen {
		return ""
	}
	switch k := canonical(c); k {
	case ".", "/", "~":
		return ""
	default:
		return k
	}
}

// fullKey reports a key whose directory is known.
func fullKey(k string) bool { return k != "" && (k[0] == '/' || k[0] == '~') }

// nameMatch reports two keys of which one has no known directory and is
// the end of the other.
func nameMatch(a, b string) bool {
	if fullKey(a) == fullKey(b) {
		return false
	}
	if fullKey(b) {
		a, b = b, a
	}
	return len(a) > len(b) && a[len(a)-len(b)-1] == '/' && strings.HasSuffix(a, b)
}

type contentKey struct{ lang, text string }

type analysed struct {
	found       []stored
	cut, unread bool
}

// forget drops the file p, read in cs.cwd, which a command deleted, moved
// away or gave content that is not known. A pipeline tried in several
// directories names a different file in each: what one of them recorded
// another does not take away, and a relative path, which may be none of
// the files it is read as, takes nothing away.
func (w *walk) forget(cs *catState, p string) {
	ss := w.session()
	k := fileKey(cs.cwd, p)
	if ss == nil || k == "" || w.fresh[k] {
		return
	}
	if c := cleanFile(p); w.ambiguous && c[0] != '/' && c[0] != '~' {
		return
	}
	ss.drop(k)
}

// store records content written to the file with the key: in place of
// what was there, or with keep added to it, as an edit or an append is.
func (w *walk) store(key string, a analysed, keep bool) {
	t := &tracked{key: key, found: append([]stored(nil), a.found...), cut: a.cut, unread: a.unread}
	if keep {
		if ss := w.session(); ss != nil {
			if old := ss.get(key); old != nil {
				t = &tracked{key: key}
				t.merge(old)
				t.dir = old.dir
				t.add(a.found)
				t.cut, t.unread = t.cut || a.cut, t.unread || a.unread
			}
		}
	}
	t.wrote(w.seq)
	w.record(t)
}

// analyse returns the findings of content written to the path p. always
// is set for the one content of a Write or Edit; the contents a command
// shows are analysed up to maxEventContents different ones of
// maxContentBytes together, and the rest marked unread.
func (w *walk) analyse(p, content string, always bool) analysed {
	var a analysed
	if len(content) > maxContentBytes {
		i := maxContentBytes
		for k := 0; k < utf8.UTFMax-1 && !utf8.RuneStart(content[i]); k++ {
			i--
		}
		content, a.cut = content[:i], true
	}
	if strings.TrimSpace(content) == "" {
		return a
	}
	k := contentKey{scriptLanguage(p, content), content}
	if got, ok := w.contents[k]; ok {
		got.cut = a.cut
		return got
	}
	if !always && (len(w.contents) >= maxEventContents || w.read+len(content) > maxContentBytes) {
		a.unread = true
		return a
	}
	w.read += len(content)
	var kept tracked
	a.found = kept.keep(w.analysis(k))
	if w.contents == nil {
		w.contents = map[contentKey]analysed{}
	}
	w.contents[k] = a
	return a
}

// keep stores the first maxStoredFindings of fs and returns what is kept.
func (t *tracked) keep(fs []Finding) []stored {
	for _, f := range fs[:min(len(fs), maxStoredFindings)] {
		t.add([]stored{{f.Rule, f.Severity}})
	}
	return t.found
}

// analysis runs the analysis of one content. A panic in it is the
// event's analysis-error, and is kept for the file too: content that
// cannot be analysed is not content that was found clean.
func (w *walk) analysis(k contentKey) (out []Finding) {
	if !w.raw {
		defer func() {
			if p := recover(); p != nil {
				w.fail("written content", p)
				out = []Finding{*w.failed}
			}
		}()
	}
	if k.lang == LangShell {
		return w.analyze(k.text)
	}
	return programText(k.text, k.lang, w.s.ind, w.raw)
}

// content is what a pipeline stage reads or prints, as far as the command
// shows it.
type content struct {
	kind contentKind
	text string
	// srcs are the files a copy takes its content from.
	srcs []string
}

type contentKind uint8

const (
	// unknownContent is the output of a program, which is not seen.
	unknownContent contentKind = iota
	// literalContent is text written out in the command.
	literalContent
	// copiedContent is the content of other files.
	copiedContent
)

// gitClone records the directory a git clone of another machine's
// repository fills, as a download.
func (w *walk) gitClone(cs *catState, v *view) {
	sub, rest := gitSub(v.args)
	if sub != "clone" {
		return
	}
	_, ops := scanArgs(rest, gitCloneSpec)
	if len(ops) == 0 {
		return
	}
	host := ""
	if strings.Contains(ops[0], "://") {
		host = userHost(ops[0])
	} else {
		host, _ = remoteHost(ops[0])
	}
	if host == "" || isLoopbackHost(host) {
		return
	}
	dir := ""
	if len(ops) > 1 {
		dir = ops[1]
	} else {
		dir = strings.TrimSuffix(strings.TrimRight(ops[0], "/"), ".git")
		dir = dir[strings.LastIndexAny(dir, "/:")+1:]
	}
	sev := High
	if k := hostIP(host); k == publicIP || k == oddIP || cs.ind.listed(cs.ind.bad, host) || cs.ind.listed(cs.ind.paste, host) {
		sev = Critical
	}
	if k := fileKey(cs.cwd, dir); k != "" {
		t := &tracked{key: k, downloaded: true, dlSev: sev, dir: true}
		t.wrote(w.seq)
		w.record(t)
	}
}

// wrote records a file the category rules' tracker saw written: by a
// download, at the severity of running it, or with decoder output.
func (w *walk) wrote(cs *catState, p string, sev Severity, decoded bool) {
	k := fileKey(cs.cwd, p)
	if k == "" || devicePath(k) {
		return
	}
	t := &tracked{key: k, decoded: decoded}
	if !decoded {
		t.downloaded, t.dlSev = true, sev
	}
	t.wrote(w.seq)
	w.record(t)
}

// devicePath reports a key under /dev or /proc, which is no file to run.
func devicePath(k string) bool {
	return strings.HasPrefix(k, "/dev/") || strings.HasPrefix(k, "/proc/")
}

// copies follows cp, mv, install and ln: a copy of a tracked file is
// tracked with the same findings, and a file moved is no longer where it
// was. A file put over a tracked one replaces it.
func (w *walk) copies(cs *catState, v *view) {
	ss := w.session()
	if ss == nil {
		return
	}
	spec := copySpec
	if v.base == "install" {
		spec = installSpec
	}
	opts, ops := scanArgs(v.args, spec)
	if v.base == "install" && hasOpt(opts, "-d", "--directory") {
		return
	}
	into := ""
	for _, o := range opts {
		if (o.name == "-t" || o.name == "--target-directory") && o.hasVal {
			into = o.val
		}
	}
	srcs := ops
	var dsts func(src string) []string
	switch {
	case into != "":
		dsts = func(src string) []string { return []string{joinDir(into, baseName(strings.TrimRight(src, "/")))} }
	case len(ops) < 2:
		return
	default:
		dst := ops[len(ops)-1]
		srcs = ops[:len(ops)-1]
		dsts = func(src string) []string {
			inside := joinDir(dst, baseName(strings.TrimRight(src, "/")))
			if isDirLike(dst) || len(srcs) > 1 {
				return []string{inside}
			}
			// The destination may be a directory that exists.
			return []string{dst, inside}
		}
	}
	for _, src := range srcs {
		srcKey := fileKey(cs.cwd, src)
		from := w.lookup(srcKey)
		for i, dst := range dsts(src) {
			k := fileKey(cs.cwd, dst)
			if k == "" || devicePath(k) {
				continue
			}
			switch {
			case from != nil && from.key != k:
				t := &tracked{key: k, dir: from.dir && from.key == srcKey}
				t.merge(from)
				w.record(t)
			case from == nil && i == 0:
				w.forget(cs, dst)
			}
		}
		// A file found under a downloaded directory leaves the directory
		// tracked.
		if v.base == "mv" && from != nil && from.key == srcKey {
			w.forget(cs, src)
		}
	}
}

// sessionPipeline reads one pipeline in the directory cs.cwd for the
// files it writes: each stage's redirections get what the stage prints
// and tee's files what it reads, which is text written out in the
// command, a copy of other files, or not known. A shell or interpreter
// that reads other files as its program, through cat, runs them.
func (w *walk) sessionPipeline(cs *catState, p []view) {
	var in content
	for i := range p {
		v := &p[i]
		stdin, piped := in, true
		for _, r := range v.c.Redirects {
			switch _, op := splitRedirOp(r.Op); op {
			case "<<", "<<-", "<<<":
				stdin, piped = content{kind: literalContent, text: v.c.Heredoc}, false
			case "<":
				stdin, piped = content{kind: copiedContent, srcs: []string{cs.expandWord(r.Target)}}, false
			}
		}
		if v.c.Heredoc != "" {
			stdin, piped = content{kind: literalContent, text: v.c.Heredoc}, false
		}
		// cat a.sh | sh runs the file as sh < a.sh does, which runs reads.
		if piped && stdin.kind == copiedContent && (isInterpreter(v.base) || isVersioned(v.base, "php")) && runsStdin(v.c) && !checksOnly(v, v.base) {
			for _, src := range stdin.srcs {
				w.ran(cs, v, src, "runs, from its standard input,", false)
			}
		}
		var out content
		switch v.base {
		case "echo":
			text, _ := echoOutput(words(v.args), w.run)
			out = content{kind: literalContent, text: text + "\n"}
		case "printf":
			if text, _, ok := w.run.printf(words(v.args)); ok {
				out = content{kind: literalContent, text: text}
			}
		case ":", "true":
			out = content{kind: literalContent}
		case "cat":
			out = stdin
			var srcs []string
			for _, o := range operands0(v.args) {
				if !isStdinName(o) {
					srcs = append(srcs, o)
				}
			}
			if len(srcs) > 0 {
				out = content{kind: copiedContent, srcs: srcs}
			}
		case "tee":
			out = stdin
			opts, ops := scanArgs(v.args, optSpec{})
			for _, o := range ops {
				w.write(cs, o, stdin, hasOpt(opts, "-a", "--append"))
			}
		}
		for _, r := range v.c.Redirects {
			fd, op := splitRedirOp(r.Op)
			if fd != "" && fd != "1" {
				continue
			}
			switch op {
			case ">", ">|", "&>":
				w.write(cs, cs.expandWord(r.Target), out, false)
			case ">>", "&>>":
				w.write(cs, cs.expandWord(r.Target), out, true)
			}
		}
		in = out
	}
	// Records the files a fetcher or a decoder writes through a
	// redirection or tee, through cs.downloaded and w.wrote.
	cs.pipedOutputs(p)
}

func words(args []string) []word {
	ws := make([]word, len(args))
	for i, a := range args {
		ws[i] = word{val: a, pos: i}
	}
	return ws
}

// write records that the file p, read in cs.cwd, is given the content c:
// in place of what it held, or added to it when keep is set. Content that
// is not known takes the place of what was known, and adds nothing.
func (w *walk) write(cs *catState, p string, c content, keep bool) {
	k := fileKey(cs.cwd, p)
	if k == "" || devicePath(k) {
		return
	}
	switch c.kind {
	case literalContent:
		w.store(k, w.analyse(p, c.text, false), keep)
	case copiedContent:
		t := &tracked{key: k}
		for _, src := range c.srcs {
			if from := w.lookup(fileKey(cs.cwd, src)); from != nil && from.key != k {
				t.merge(from)
			}
		}
		if ss := w.session(); ss != nil && keep {
			if old := ss.get(k); old != nil {
				t.merge(old)
			}
		}
		switch {
		case len(t.seqs) > 0:
			w.record(t)
		case !keep:
			w.forget(cs, p)
		}
	case unknownContent:
		if !keep {
			w.forget(cs, p)
		}
	}
}
