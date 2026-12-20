package detect

import (
	"strings"

	"github.com/segfaultpw/orangebox/internal/event"
)

// Readings of a file's text beyond the languages of a Layer: programs in
// a language Unwrap has no layer kind for, and the formats whose commands
// another program runs.
const (
	langRuby = "ruby"
	langPHP  = "php"
	// langOther is any other text: it gets the text rules only.
	langOther = "other"
	// The commands of a crontab, of an ssh configuration, of a systemd
	// unit's Exec lines, of a Makefile's recipes and of a Dockerfile's RUN
	// steps, each read as shell.
	langCron   = "crontab"
	langSSH    = "ssh config"
	langUnit   = "unit"
	langMake   = "makefile"
	langDocker = "dockerfile"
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
// text, all of it known. Text that fits is kept and read when the file is
// used; longer text is analysed now and not kept. always is set for the
// one content of a Write or Edit, see maxEventContents; stamp says the
// event wrote the text, and did not only put known texts together.
func (w *walk) setText(t *tracked, p, text string, always, stamp bool) {
	if w.inspect {
		return
	}
	t.lang = scriptLanguage(p, text)
	t.text, t.hasText, t.found, t.done, t.readings = "", false, nil, false, nil
	t.gaps &^= gapUnread | gapCut
	if len(text) <= maxFileText {
		t.text, t.hasText = text, true
	} else {
		found, gaps := w.analyse(t.lang, text, always, true)
		t.found, t.done, t.gaps = found, true, t.gaps|gaps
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
	t := old.copyTo(old.key)
	found, gaps := w.analyse(scriptLanguage(p, chunk), chunk, always, true)
	t.found, t.done, t.gaps = addStored(t.found, found), true, t.gaps|gaps|gapChanged
	t.wrote(w.seq)
	w.record(t)
}

// settle drops the text of t, a file of ss, keeping the findings of its
// reading, made now if it was not made yet, and marks t with g.
func (w *walk) settle(ss *session, t *tracked, g gap) {
	before := t.size()
	if t.hasText {
		if !t.done {
			found, gaps := w.analyse(t.lang, t.text, false, false)
			t.found, t.done, t.gaps = found, true, t.gaps|gaps
		}
		if t.textEl != nil {
			ss.texts.Remove(t.textEl)
			ss.text -= len(t.text)
			t.textEl = nil
		}
		t.text, t.hasText, t.readings = "", false, nil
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
		got, gaps := w.read(part, "")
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
			sev := hostSeverity(cs, host)
			// What arrives is the last name of the remote path inside the
			// destination, or the destination itself.
			name := strings.TrimRight(src[strings.LastIndexByte(src, ':')+1:], "/")
			name = name[strings.LastIndexByte(name, '/')+1:]
			if name != "" && !strings.HasSuffix(src, "/") {
				w.download(cs.cwd, joinDir(dst, name), sev, true)
			}
			if !isDirLike(dst) || strings.HasSuffix(src, "/") {
				w.download(cs.cwd, dst, sev, true)
			}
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

// hostSeverity is the severity of running what was fetched from host:
// critical for a raw IP address, a paste site or a listed host.
func hostSeverity(cs *catState, host string) Severity {
	if k := hostIP(host); k == publicIP || k == oddIP || cs.ind.listed(cs.ind.bad, host) || cs.ind.listed(cs.ind.paste, host) {
		return Critical
	}
	return High
}

// download records the file p, read in dir, as written by a download, and
// the severity of running it. dir says p may be a directory the download
// filled.
func (w *walk) download(dir, p string, sev Severity, isDir bool) {
	k := fileKey(dir, p)
	if k == "" || devicePath(k) || w.inspect {
		return
	}
	t := &tracked{key: k, downloaded: true, dlSev: sev, dir: isDir}
	t.wrote(w.seq)
	w.record(t)
}

// wrote records a file the category rules' tracker saw written: by a
// download, at the severity of running it, or with decoder output.
func (w *walk) wrote(cs *catState, p string, sev Severity, decoded bool) {
	if !decoded {
		w.download(cs.cwd, p, sev, false)
		return
	}
	k := fileKey(cs.cwd, p)
	if k == "" || devicePath(k) || w.inspect {
		return
	}
	t := &tracked{key: k, decoded: true}
	t.wrote(w.seq)
	w.record(t)
}

var (
	gitCloneSpec = optSpec{short: "boucj", long: set(
		"--branch", "--origin", "--upload-pack", "--config", "--jobs", "--depth", "--reference", "--reference-if-able",
		"--separate-git-dir", "--template", "--filter", "--shallow-since", "--shallow-exclude", "--server-option",
		"--bundle-uri", "--revision", "--ref-format",
	)}
	hgCloneSpec = optSpec{short: "ubre", long: set("--updaterev", "--rev", "--branch", "--ssh", "--remotecmd", "--config")}
	svnSpec     = optSpec{short: "r", long: set("--revision", "--depth", "--username", "--password", "--config-dir", "--config-option")}
)

// clone records the directory a clone of another machine's repository
// fills: git clone, hg clone, svn checkout. Running something under it is
// told once, at low: it is what a clone is for.
func (w *walk) clone(cs *catState, v *view) {
	var ops []string
	switch v.base {
	case "git":
		sub, rest := gitSub(v.args)
		if sub != "clone" {
			return
		}
		_, ops = scanArgs(rest, gitCloneSpec)
	case "hg":
		if _, ops = scanArgs(v.args, hgCloneSpec); len(ops) == 0 || ops[0] != "clone" {
			return
		}
		ops = ops[1:]
	case "svn":
		if _, ops = scanArgs(v.args, svnSpec); len(ops) == 0 || ops[0] != "checkout" && ops[0] != "co" {
			return
		}
		ops = ops[1:]
	}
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
	w.cloned(cs.cwd, ops)
}

// cloned records the clone of ops[0] into ops[1], or into the directory
// named after the repository.
func (w *walk) cloned(dir string, ops []string) {
	into := ""
	if len(ops) > 1 {
		into = ops[1]
	} else {
		into = strings.TrimSuffix(strings.TrimRight(ops[0], "/"), ".git")
		into = into[strings.LastIndexAny(into, "/:")+1:]
	}
	w.download(dir, into, Low, true)
}

// gh records gh repo clone as a clone, and the file or directory that gh
// release download is told to write as a download.
func (w *walk) gh(cs *catState, v *view) {
	opts, ops := scanArgs(v.args, optSpec{short: "RpODAu", long: set("--repo", "--pattern", "--output", "--dir", "--archive", "--upstream-remote-name")})
	switch {
	case len(ops) > 2 && ops[0] == "repo" && ops[1] == "clone":
		w.cloned(cs.cwd, ops[2:min(len(ops), 4)])
	case len(ops) > 1 && ops[0] == "release" && ops[1] == "download":
		for _, o := range opts {
			switch o.name {
			case "-O", "--output":
				w.download(cs.cwd, o.val, High, false)
			case "-D", "--dir":
				w.download(cs.cwd, o.val, High, true)
			}
		}
	}
}

// archiveSuffixes are cut from an archive's name to guess the directory
// it unpacks into.
var archiveSuffixes = []string{".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".tgz", ".tbz2", ".txz", ".tar", ".zip"}

// extract records what unpacking a downloaded archive gives as a
// download: the directory named with -C or -d, or, since the names in
// the archive are not known, the one named as the archive is.
func (w *walk) extract(cs *catState, v *view) {
	if w.session() == nil {
		return
	}
	archive, into := "", ""
	if v.base == "unzip" {
		opts, ops := scanArgs(v.args, optSpec{short: "dxP"})
		if len(ops) > 0 {
			archive = ops[0]
		}
		for _, o := range opts {
			if o.name == "-d" && o.hasVal {
				into = o.val
			}
		}
	} else {
		for _, ref := range tarRefs(v.args) {
			switch {
			case ref.role&roleRead != 0 && archive == "":
				archive = ref.path
			case ref.role&roleWrite != 0:
				into = ref.path
			}
		}
	}
	from := w.lookup(fileKey(cs.cwd, archive))
	if from == nil || !from.downloaded || from.dir {
		return
	}
	if into == "" {
		into = archive
		for _, suf := range archiveSuffixes {
			if stem, ok := strings.CutSuffix(into, suf); ok {
				into = stem
				break
			}
		}
		if into == archive {
			return
		}
	}
	if k := fileKey(cs.cwd, into); k != "" && !w.inspect {
		t := &tracked{key: k, downloaded: true, dlSev: from.dlSev, dir: true, seqs: append([]uint64(nil), from.seqs...)}
		w.record(t)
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

func skipBlanks(s string, i int) int {
	for i < len(s) && isSpace(s[i]) {
		i++
	}
	return i
}

// stringLiteral reads a quoted string that starts at s[i], after blanks
// and a prefix letter or two such as the f of an f-string: in single,
// double or triple quotes, with the common backslash escapes. It returns
// the string and the index past its closing quote.
func stringLiteral(s string, i int) (string, int, bool) {
	i = skipBlanks(s, i)
	for n := 0; n < 2 && i < len(s) && strings.IndexByte("rbfuRBFU", s[i]) >= 0; n++ {
		i++
	}
	if i >= len(s) || s[i] != '\'' && s[i] != '"' {
		return "", i, false
	}
	q := s[i : i+1]
	if strings.HasPrefix(s[i:], q+q+q) {
		q = q + q + q
	}
	i += len(q)
	var sb strings.Builder
	for i < len(s) {
		switch {
		case strings.HasPrefix(s[i:], q):
			return sb.String(), i + len(q), true
		case s[i] == '\\' && i+1 < len(s):
			i++
			switch s[i] {
			case 'n':
				sb.WriteByte('\n')
			case 't':
				sb.WriteByte('\t')
			case 'r':
				sb.WriteByte('\r')
			case '\n':
			case '\\', '\'', '"', '`', '$':
				sb.WriteByte(s[i])
			default:
				sb.WriteByte('\\')
				sb.WriteByte(s[i])
			}
		default:
			sb.WriteByte(s[i])
		}
		i++
	}
	return "", i, false
}
