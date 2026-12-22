package detect

import (
	"strings"

	"github.com/segfaultpw/orangebox/internal/event"
)

// unitSuffixes are the file name endings of systemd units that run
// commands.
var unitSuffixes = set(".service", ".socket", ".timer", ".mount", ".path", ".swap")

// scriptLanguage says what written content is read as when it is run as
// a program, or when nothing says what uses it: a first line naming an
// interpreter decides; then a unit, Makefile or Dockerfile by its name;
// LangShell for a path without an extension or with a shell's; the
// language of a python, perl, node, ruby or php file; and langOther for
// any other extension.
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
		if name != "" {
			return interpreterLanguage(name)
		}
	}
	base := baseName(p)
	dot := strings.LastIndexByte(base, '.')
	switch {
	case base == "Makefile" || base == "makefile" || base == "GNUmakefile" || strings.HasSuffix(base, ".mk"):
		return langMake
	case strings.HasPrefix(base, "Dockerfile") || strings.HasPrefix(base, "Containerfile") || strings.HasSuffix(base, ".dockerfile"):
		return langDocker
	case dot <= 0:
		return LangShell
	case unitSuffixes[base[dot:]]:
		return langUnit
	case base[dot:] == ".plist":
		return langPlist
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
	case ".applescript", ".scpt", ".jxa":
		return LangAppleScript
	case ".rb":
		return langRuby
	case ".php":
		return langPHP
	}
	return langOther
}

// interpreterLanguage is the language the program named reads; langOther
// for one that is not known.
func interpreterLanguage(name string) string {
	switch {
	case shells[name] || name == "source" || name == ".":
		return LangShell
	case isPython(name):
		return LangPython
	case isPerl(name):
		return LangPerl
	case isNode(name):
		return LangNode
	case isAppleScript(name):
		return LangAppleScript
	case isRuby(name):
		return langRuby
	case isVersioned(name, "php"):
		return langPHP
	}
	return langOther
}

// fileKey is the form in which a file written and a file run are
// compared: p read in the directory dir, in canonical form, so that ~,
// $HOME, ${HOME} and /home/NAME are one root, and $PWD is dir. With dir
// empty, the directory is not known and a relative p gives its cleaned
// relative name. It is empty for a path that names no one file: an
// expansion, a pattern, the root or a home directory, or one longer than
// the rules read.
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

// devicePath reports a key under /dev or /proc, which is no file to run.
func devicePath(k string) bool {
	return strings.HasPrefix(k, "/dev/") || strings.HasPrefix(k, "/proc/")
}

// fileTool records what a tool that writes or edits a file is given: the
// content in place of what the file held, or, with edit set, applied to
// it. An edit gives the texts it replaces and their replacements; where
// the kept text holds the old one it is replaced, and otherwise the new
// one is added at the end.
func (w *walk) fileTool(ev event.Event, edit bool) {
	p := ""
	strs := ev.Strings
	switch {
	case len(ev.Paths) > 0:
		p = ev.Paths[0]
	case ev.ToolKind == event.KindMCP || ev.ToolKind == event.KindOther:
		// A tool of another kind is read by its strings: the first that
		// looks like a path, and with no content named the longest other.
		for _, s := range strs {
			if s != "" && len(s) <= maxPathLen && !strings.ContainsAny(s, " \t\n") && (strings.IndexByte("/~.", s[0]) >= 0 || strings.IndexByte(s, '/') > 0) {
				p = s
				break
			}
		}
	}
	key := fileKey(w.start, p)
	if key == "" || devicePath(key) {
		return
	}
	if ev.Reduced && !w.inspect {
		// Of a reduced copy the content is the head. What was cut may be
		// anything, so the file is one whose content is not known in full
		// until a whole write replaces it.
		defer func() {
			if ss := w.session(); ss != nil {
				if t := ss.get(key); t != nil && t.alias == "" && !t.dir {
					t.gaps |= gapReduced
				}
			}
		}()
	}
	for i, s := range strs {
		if s == p {
			strs = append(append([]string(nil), strs[:i]...), strs[i+1:]...)
			break
		}
	}
	content := ev.Content
	if content == "" && (ev.ToolKind == event.KindMCP || ev.ToolKind == event.KindOther) {
		for _, s := range strs {
			if len(s) > len(content) {
				content = s
			}
		}
		strs = nil
	}
	if !edit {
		w.setText(&tracked{key: key}, p, content, true, true)
		return
	}
	pairs := editPairs(strs, content)
	if content == "" {
		content = strings.Join(strs, "\n")
		if pairs != nil {
			news := make([]string, 0, len(pairs)/2)
			for i := 1; i < len(pairs); i += 2 {
				news = append(news, pairs[i])
			}
			content = strings.Join(news, "\n")
		}
	}
	var old *tracked
	if ss := w.session(); ss != nil {
		// Another name of a directory, or a directory, holds no text.
		if old = ss.get(key); old != nil && (old.alias != "" || old.dir) {
			old = nil
		}
	}
	switch {
	case old == nil:
		w.setText(&tracked{key: key}, p, content, true, true)
	case !old.hasText:
		w.addChunk(old, p, content, true)
	default:
		text := old.text
		var added strings.Builder
		if pairs == nil {
			added.WriteString(content)
		}
		for i := 0; i+1 < len(pairs); i += 2 {
			// Each replacement reads the text; past maxEdits the new texts
			// are added at the end, as is one whose old text is not there.
			if i < 2*maxEdits && pairs[i] != "" && strings.Contains(text, pairs[i]) {
				text = strings.Replace(text, pairs[i], pairs[i+1], 1)
				continue
			}
			if added.Len() > 0 {
				added.WriteByte('\n')
			}
			added.WriteString(pairs[i+1])
		}
		if added.Len() > 0 {
			text = joinLines(text, added.String())
		}
		w.setText(old.copyTo(key), p, text, true, true)
	}
}

// editPairs reads the strings of an edit as pairs of the text replaced
// and its replacement, in that order, or nil when they are not that. The
// two of a pair come in the order the tool's input has them; content, the
// replacements joined by newlines as the adapter gives them, says which
// is which. Without content the first of each pair is the old text.
func editPairs(strs []string, content string) []string {
	if len(strs) < 2 || len(strs)%2 != 0 {
		return nil
	}
	if content == "" {
		return strs
	}
	out := make([]string, 0, len(strs))
	rest := content
	for i := 0; i+1 < len(strs); i += 2 {
		a, b := strs[i], strs[i+1]
		last := i+2 == len(strs)
		fits := func(n string) (string, bool) {
			after, ok := strings.CutPrefix(rest, n)
			if !ok || last != (after == "") || !last && after[0] != '\n' {
				return "", false
			}
			return strings.TrimPrefix(after, "\n"), true
		}
		if after, ok := fits(b); ok {
			out, rest = append(out, a, b), after
		} else if after, ok := fits(a); ok {
			out, rest = append(out, b, a), after
		} else {
			return nil
		}
	}
	return out
}

// maxEdits bounds the replacements of one edit applied to the kept text.
const maxEdits = 32

// joinLines is more added to text on a line of its own.
func joinLines(text, more string) string {
	if text != "" && !strings.HasSuffix(text, "\n") {
		return text + "\n" + more
	}
	return text + more
}

// setText records that the file t, written as the path p, now holds
// text, all of it known. Its reading as what the path and first line say
// is made when the event has been read, or at once for text too long to
// keep, which is then read as shell text as well, see whole. always is
// set for the one content of a Write or Edit, see maxEventContents; stamp
// says the event wrote the text, and did not only put known texts
// together. The text kept is a copy: it is often part of a command.
func (w *walk) setText(t *tracked, p, text string, always, stamp bool) {
	if w.inspect {
		return
	}
	// A byte order mark is no part of what the file's program reads.
	text = strings.TrimPrefix(text, "\ufeff")
	t.lang = scriptLanguage(p, text)
	t.text, t.hasText, t.found, t.includes, t.done, t.readings = "", false, nil, nil, false, nil
	t.gaps &^= gapsOfReading
	t.always = always
	kind := capWrite
	if always {
		kind = capAlways
	}
	if len(text) <= maxFileText {
		t.text, t.hasText = strings.Clone(text), true
		w.caps.dirty = append(w.caps.dirty, t)
	} else {
		a, gaps := w.analyse(t.lang, baseOf(t.key, t.lang, ""), text, kind, true)
		t.found, t.includes, t.done, t.gaps = a.found, a.includes, true, t.gaps|gaps|a.gaps
		if gaps&gapUnread == 0 {
			t.readings = w.consumerReadings(t, text, kind, true)
		}
	}
	if stamp {
		t.wrote(w.seq)
	}
	w.record(t)
}

// addChunk records text added to the file old, whose earlier text was not
// kept: the part is analysed on its own and its findings added, and the
// file is marked as known in parts only.
func (w *walk) addChunk(old *tracked, p, chunk string, always bool) {
	if w.inspect {
		return
	}
	kind := capWrite
	if always {
		kind = capAlways
	}
	t := old.copyTo(old.key)
	lang := scriptLanguage(p, chunk)
	a, gaps := w.analyse(lang, baseOf(t.key, lang, ""), chunk, kind, true)
	t.found, t.done, t.gaps = addStored(t.found, a.found), true, t.gaps|gaps|a.gaps|gapChanged
	// The part is read as each consumer's too that the file was read as
	// when its text was dropped, and added to that reading.
	for i, r := range t.readings {
		if m, g := w.analyse(r.lang, r.base, chunk, kind, true); g&gapUnread == 0 {
			t.readings[i].found = addStored(append([]stored(nil), r.found...), m.found)
			t.readings[i].gaps |= g | m.gaps
		}
	}
	t.wrote(w.seq)
	w.record(t)
}

// settle drops the text of t, a file of ss, keeping the findings of its
// readings, made now where they were not made yet: as what its path and
// first line say, and as the file of each consumer that may use it.
// It marks t with g.
func (w *walk) settle(ss *session, t *tracked, g gap) {
	before := t.size()
	if t.hasText {
		if !t.done {
			a, gaps := w.analyse(t.lang, baseOf(t.key, t.lang, ""), t.text, capWrite, false)
			t.found, t.includes, t.done, t.gaps = a.found, a.includes, true, t.gaps|gaps|a.gaps
		}
		if t.gaps&gapUnread == 0 {
			t.readings = w.consumerReadings(t, t.text, capWrite, false)
		}
		if t.textEl != nil {
			ss.texts.Remove(t.textEl)
			ss.text -= len(t.text)
			t.textEl = nil
		}
		t.text, t.hasText = "", false
		w.caps.closures = nil
	}
	t.gaps |= g
	w.s.resize(ss, t.size()-before)
}

// changed marks the tracked file p, read in dir, as changed by a program
// in a way that is not seen: what was known of it is kept, and running it
// raises medium at least.
func (w *walk) changed(dir, p string) {
	ss := w.session()
	if ss == nil || w.inspect {
		return
	}
	if t := ss.get(fileKey(dir, p)); t != nil && t.alias == "" && !t.dir {
		w.settle(ss, t, gapChanged)
	}
}

// forget drops the file p, read in dir, which a command deleted, moved
// away or gave content that is not known. A pipeline tried in several
// directories names a different file in each: what one of them recorded
// another does not take away, and a relative path, which may be none of
// the files it is read as, takes nothing away.
func (w *walk) forget(dir, p string) {
	ss := w.session()
	k := fileKey(dir, p)
	if ss == nil || k == "" || w.fresh[k] || w.inspect {
		return
	}
	if c := cleanFile(p); w.ambiguous && c[0] != '/' && c[0] != '~' {
		return
	}
	w.s.drop(ss, k)
	w.caps.closures = nil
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

// write records that the file p, read in dir, is given the content c: in
// place of what it held, or added to it when keep is set. Content that is
// not known takes the place of what was known; added to a tracked file,
// it marks the file as changed.
func (w *walk) write(dir, p string, c content, keep bool) {
	k := fileKey(dir, p)
	if k == "" || devicePath(k) || w.inspect {
		return
	}
	var old *tracked
	if ss := w.session(); ss != nil && keep {
		if old = ss.get(k); old != nil && (old.alias != "" || old.dir) {
			old = nil
		}
	}
	switch c.kind {
	case literalContent:
		switch {
		case old == nil:
			w.setText(&tracked{key: k}, p, c.text, false, true)
		case old.hasText:
			w.setText(old.copyTo(k), p, old.text+c.text, false, true)
		default:
			w.addChunk(old, p, c.text, false)
		}
	case copiedContent:
		var parts []*tracked
		if old != nil {
			parts = append(parts, old)
		}
		for _, src := range c.srcs {
			if from := w.lookup(fileKey(dir, src)); from != nil && from.key != k && from.alias == "" {
				parts = append(parts, from)
			}
		}
		switch {
		case len(parts) > 0:
			w.join(k, p, parts)
		case !keep:
			w.forget(dir, p)
		}
	case unknownContent:
		if keep {
			w.changed(dir, p)
		} else {
			w.forget(dir, p)
		}
	}
}

// join records, at the key k, the files parts one after the other: their
// texts joined when all are kept, and otherwise the findings of each.
func (w *walk) join(k, p string, parts []*tracked) {
	t := parts[0].copyTo(k)
	t.dir = false
	if len(parts) == 1 {
		w.record(t)
		return
	}
	var text strings.Builder
	whole := true
	for _, part := range parts {
		whole = whole && part.hasText && text.Len()+len(part.text) <= maxFileText
		if whole {
			text.WriteString(part.text)
		}
	}
	for _, part := range parts[1:] {
		t.wrote(part.seqs...)
		if part.downloaded {
			t.downloaded, t.dlSev = true, max(t.dlSev, part.dlSev)
		}
		t.decoded = t.decoded || part.decoded
		t.gaps |= part.gaps
	}
	if whole {
		w.setText(t, p, text.String(), false, false)
		return
	}
	found := []stored(nil)
	for _, part := range parts {
		got, gaps := w.read(part, "", "")
		found, t.gaps = addStored(found, got), t.gaps|gaps
	}
	t.text, t.hasText, t.readings = "", false, nil
	t.found, t.done, t.gaps = found, true, t.gaps|gapChanged
	w.record(t)
}

// sources reads one command, in the directory cs.cwd, for the files it
// downloads, copies, moves, changes or deletes.
func (w *walk) sources(cs *catState, v *view) {
	switch v.base {
	case "curl", "wget":
		// Records the files the download writes, through cs.downloaded.
		cs.network(v)
	case "aria2c":
		opts, urls := scanArgs(v.args, optSpec{short: "odijsxk", long: set("--out", "--dir", "--input-file", "--max-concurrent-downloads", "--split")})
		out, dir := "", ""
		for _, o := range opts {
			switch o.name {
			case "-o", "--out":
				out = o.val
			case "-d", "--dir":
				dir = o.val
			}
		}
		sev := cs.uploads(v, "aria2c", nil, urls)
		for _, u := range urls {
			name := out
			if name == "" {
				name = urlFile(u)
			}
			w.download(cs.cwd, joinOutDir(dir, name), sev, false)
		}
	case "scp", "rsync":
		spec := scpSpec
		if v.base == "rsync" {
			spec = rsyncSpec
		}
		_, ops := scanArgs(v.args, spec)
		if len(ops) < 2 {
			return
		}
		dst := ops[len(ops)-1]
		if _, remote := remoteHost(dst); remote {
			return
		}
		for _, src := range ops[:len(ops)-1] {
			host, remote := remoteHost(src)
			if !remote || isLoopbackHost(host) {
				continue
			}
			// A path that ends in a slash gives the content of a directory:
			// the destination is then a downloaded directory, if it was made
			// for that. Any other path gives one name inside the
			// destination, or the destination itself.
			name := strings.TrimRight(src[strings.LastIndexByte(src, ':')+1:], "/")
			name = name[strings.LastIndexByte(name, '/')+1:]
			if name == "" || strings.HasSuffix(src, "/") {
				w.downloadDir(cs.cwd, dst, hostSeverity(cs, host), nil)
				continue
			}
			w.download(cs.cwd, joinDir(dst, name), hostSeverity(cs, host), false)
			if !isDirLike(dst) {
				w.download(cs.cwd, dst, hostSeverity(cs, host), false)
			}
		}
	case "mkdir":
		for _, o := range operands0(v.args) {
			w.mkdir(cs.cwd, o)
		}
	case "gh":
		w.gh(cs, v)
	case "git", "hg", "svn":
		w.clone(cs, v)
	case "tar", "bsdtar", "unzip":
		w.extract(cs, v)
	case "cp", "mv", "install", "ln":
		w.copies(cs, v)
	case "rm", "unlink":
		for _, o := range operands0(v.args) {
			w.forget(cs.cwd, o)
		}
	case "sed":
		opts, ops := scanArgs(v.args, sedSpec)
		if !hasOpt(opts, "-i", "--in-place") {
			return
		}
		if !hasOpt(opts, "-e", "--expression", "-f", "--file") && len(ops) > 0 {
			ops = ops[1:]
		}
		for _, o := range ops {
			w.changed(cs.cwd, o)
		}
	}
}

// copies follows cp, mv, install and ln: a copy of a tracked file is
// tracked with the same text and findings, and a file moved is no longer
// where it was. A file put over a tracked one replaces it. A directory
// copied, moved or linked is remembered as another name of the first, so
// that the files tracked under it are found under the new name.
func (w *walk) copies(cs *catState, v *view) {
	if w.inspect {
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
	symbolic := v.base == "ln" && hasOpt(opts, "-s", "--symbolic")
	whole := v.base == "ln" || v.base == "mv" || hasOpt(opts, "-r", "-R", "-a", "--recursive", "--archive")
	for _, src := range srcs {
		if isStdinName(src) {
			// install -m 755 /dev/stdin FILE <<EOF: the here-document is
			// the content.
			if v.c.Heredoc != "" {
				for _, dst := range dsts(src)[:1] {
					w.write(cs.cwd, dst, content{kind: literalContent, text: v.c.Heredoc}, false)
				}
			}
			continue
		}
		srcKey := fileKey(cs.cwd, src)
		from := w.lookup(srcKey)
		for i, dst := range dsts(src) {
			k := fileKey(cs.cwd, dst)
			if k == "" || devicePath(k) {
				continue
			}
			target := srcKey
			// The target of a symbolic link is read from where the link is.
			if c := cleanFile(src); symbolic && c[0] != '/' && c[0] != '~' && parentKey(k) != "" {
				if target = fileKey(parentKey(k), src); i == 0 {
					from = w.lookup(target)
				}
			}
			switch {
			case from != nil && from.key != k:
				t := from.copyTo(k)
				t.dir = from.dir && from.key == target
				w.record(t)
			case from == nil && whole && target != "" && target != k && i == 0 && !w.fresh[k] && w.session() != nil:
				t := &tracked{key: k, alias: target}
				t.wrote(w.seq)
				w.record(t)
			case from == nil && i == 0:
				w.forget(cs.cwd, dst)
			}
		}
		// A file found under a downloaded directory leaves the directory
		// tracked.
		if v.base == "mv" && from != nil && from.key == srcKey {
			w.forget(cs.cwd, src)
		}
	}
}

// sessionPipeline reads one pipeline in the directory cs.cwd for the
// files it writes: each stage's redirections get what the stage prints,
// and the files of tee and dd what they read, which is text written out
// in the command, a copy of other files, or not known. A program that
// runs what it reads, fed other files through cat, runs them.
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
		// A group of commands passes on what the cat commands inside it
		// print, which were read just before it.
		if piped && i > 0 && p[i-1].name == "" && stdin.kind == unknownContent && len(w.catted) > 0 {
			stdin = content{kind: copiedContent, srcs: w.catted}
		}
		w.fed(cs, p, i, stdin, piped)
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
				if len(p) == 1 && len(w.catted) < maxWriters {
					w.catted = append(w.catted, srcs[:min(len(srcs), maxWriters)]...)
				}
			}
		case "tee":
			out = stdin
			opts, ops := scanArgs(v.args, optSpec{})
			for _, o := range ops {
				w.write(cs.cwd, o, stdin, hasOpt(opts, "-a", "--append"))
			}
		case "dd":
			from, to, keep := stdin, "", false
			for _, a := range v.args {
				switch name, val, _ := strings.Cut(a, "="); name {
				case "if":
					from = content{kind: copiedContent, srcs: []string{val}}
				case "of":
					to = val
				case "oflag", "conv":
					keep = keep || strings.Contains(val, "append") || strings.Contains(val, "notrunc")
				}
			}
			if to != "" {
				w.write(cs.cwd, to, from, keep)
			} else {
				out = from
			}
		}
		for _, r := range v.c.Redirects {
			fd, op := splitRedirOp(r.Op)
			if fd != "" && fd != "1" {
				continue
			}
			switch op {
			case ">", ">|", "&>":
				w.write(cs.cwd, cs.expandWord(r.Target), out, false)
			case ">>", "&>>":
				w.write(cs.cwd, cs.expandWord(r.Target), out, true)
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

// pythonWrites reads a python program given on a command line, run in
// dir, for the strings it writes to files: open(PATH, MODE).write(TEXT)
// and Path(PATH).write_text(TEXT), where each is a string written out and
// the write follows closely.
func (w *walk) pythonWrites(dir, text string) {
	const window = 256
	for _, call := range []string{"open(", "Path("} {
		for i, n := 0, 0; n < maxEventContents; {
			at := strings.Index(text[i:], call)
			if at < 0 {
				break
			}
			i += at + len(call)
			p, next, ok := stringLiteral(text, i)
			if !ok {
				continue
			}
			keep := false
			if call == "open(" {
				k := skipBlanks(text, next)
				if k >= len(text) || text[k] != ',' {
					continue
				}
				mode, after, ok := stringLiteral(text, k+1)
				if !ok || !strings.ContainsAny(mode, "wax") {
					continue
				}
				keep, next = strings.IndexByte(mode, 'a') >= 0, after
			}
			// The text is the argument of the write call that follows.
			rest := text[next:min(len(text), next+window)]
			write := strings.Index(rest, "write")
			if write < 0 {
				continue
			}
			open := strings.IndexByte(rest[write:], '(')
			if open < 0 {
				continue
			}
			body, after, ok := stringLiteral(text, next+write+open+1)
			if !ok {
				continue
			}
			w.write(dir, p, content{kind: literalContent, text: body}, keep)
			i, n = after, n+1
		}
	}
}
