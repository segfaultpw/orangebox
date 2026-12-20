package detect

import (
	"container/list"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/segfaultpw/orangebox/internal/event"
)

// Rule ids of the correlation across the tool calls of one session.
const (
	ruleExecutesFlaggedFile    = "executes-flagged-file"
	ruleExecutesDownloadedFile = "executes-downloaded-file"
)

const (
	// maxContentBytes is how much of one written content is analysed.
	maxContentBytes = 256 << 10
	// maxStoredFindings bounds the findings kept for one file.
	maxStoredFindings = 64
	// maxEventContents bounds the different contents one command may have
	// analysed, and maxContentBytes their size together. Every analysis
	// has a fixed cost and a command can write many thousands of small
	// files, and what an analysis costs beyond that grows with its text.
	maxEventContents = 64
	// maxWriters bounds the writing entries remembered for one file.
	maxWriters = 4
	// maxAncestors bounds the directories above a path that are looked up
	// as a downloaded directory.
	maxAncestors = 16
	// maxSessionBytes bounds the paths and findings one session keeps,
	// whatever its number of files.
	maxSessionBytes = 256 << 10
	// maxRelated bounds the entries one finding links to.
	maxRelated = 16
)

// langOther is the language of written content that is neither a shell
// script nor a program Unwrap has a layer kind for: ruby, php, a unit
// file, any other text. Like program text it gets the text rules only.
const langOther = "other"

// familySession is the rule family of the session rules, see runFamily.
const familySession = "session"

// sessionHook is nil except in tests, which set it to inject a panic; it
// is given "event" when an event is read and "command" at each command.
var sessionHook func(stage string)

// analyzeText is the full analysis of one text read as a shell command:
// Unwrap, then ParseShell, structural and category on every layer, with
// the indicator list ind, nil for the built-in one. A panic is recovered:
// the findings made before it are kept, with one analysis-error finding.
// It is the analysis the engine gives a command, and the one observe is
// given for a script written to a file.
func analyzeText(text string, ind *indicators) (out []Finding) {
	defer func() {
		if p := recover(); p != nil {
			out = append(out, analysisError("analysis", p, origLayer(text)))
		}
	}()
	if ind == nil {
		ind = builtinIndicators
	}
	shellFindings(text, ind, false, &out)
	return out
}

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

// stored is a finding kept for a file: its rule and severity.
type stored struct {
	rule string
	sev  Severity
}

// tracked is a file, or a directory, written during a session.
type tracked struct {
	key string
	// seqs are the entries that wrote what the file holds, the oldest
	// first; at most maxWriters, the first and the latest kept.
	seqs []uint64
	// found are the findings of the content, one per rule; at most
	// maxStoredFindings.
	found []stored
	// downloaded: a download wrote it; dlSev is the severity of running
	// it. dir marks a directory a download filled, as git clone does.
	downloaded bool
	dlSev      Severity
	dir        bool
	// decoded: decoder output was written to it.
	decoded bool
	// cut: content past maxContentBytes was not analysed. unread: none of
	// it was, see maxEventContents.
	cut, unread bool
}

func (t *tracked) size() int { return len(t.key) + 24*len(t.found) + 64 }

// severity is the most severe of what is known about the content.
func (t *tracked) severity() Severity {
	sev := Info
	for _, f := range t.found {
		sev = max(sev, f.sev)
	}
	if t.unread {
		sev = max(sev, Medium)
	}
	if t.decoded {
		sev = Critical
	}
	return sev
}

// add merges findings into t, one per rule and the most severe, up to
// maxStoredFindings.
func (t *tracked) add(more []stored) {
	for _, m := range more {
		at := -1
		for i, f := range t.found {
			if f.rule == m.rule {
				at = i
				break
			}
		}
		switch {
		case at >= 0:
			t.found[at].sev = max(t.found[at].sev, m.sev)
		case len(t.found) < maxStoredFindings:
			t.found = append(t.found, m)
		}
	}
}

// wrote records a writing entry.
func (t *tracked) wrote(seqs ...uint64) {
	for _, seq := range seqs {
		known := false
		for _, s := range t.seqs {
			known = known || s == seq
		}
		switch {
		case known:
		case len(t.seqs) < maxWriters:
			t.seqs = append(t.seqs, seq)
		default:
			t.seqs[len(t.seqs)-1] = seq
		}
	}
}

// merge adds to t what src holds, for a copy or an append.
func (t *tracked) merge(src *tracked) {
	t.wrote(src.seqs...)
	t.add(src.found)
	if src.downloaded {
		t.downloaded, t.dlSev = true, max(t.dlSev, src.dlSev)
	}
	t.decoded = t.decoded || src.decoded
	t.cut = t.cut || src.cut
	t.unread = t.unread || src.unread
}

// session is the files one session of one harness has written.
type session struct {
	id       string
	maxFiles int
	files    map[string]*list.Element
	// order holds the *tracked, the most recently used first.
	order *list.List
	// names maps a base name to the file of that name recorded last, for
	// the match by name when a directory is not known.
	names map[string]*tracked
	// dirs counts the directories among the files; bytes sums their sizes.
	dirs, bytes int
}

// get returns the file with key k and marks it used.
func (ss *session) get(k string) *tracked {
	e, ok := ss.files[k]
	if !ok {
		return nil
	}
	ss.order.MoveToFront(e)
	return e.Value.(*tracked)
}

func (ss *session) drop(k string) {
	e, ok := ss.files[k]
	if !ok {
		return
	}
	t := e.Value.(*tracked)
	ss.order.Remove(e)
	delete(ss.files, k)
	if base := baseName(k); ss.names[base] == t {
		delete(ss.names, base)
	}
	if t.dir {
		ss.dirs--
	}
	ss.bytes -= t.size()
}

// put records t in place of any file with its key, and evicts the least
// recently used files past the session's bounds.
func (ss *session) put(t *tracked) {
	ss.drop(t.key)
	ss.files[t.key] = ss.order.PushFront(t)
	ss.names[baseName(t.key)] = t
	if t.dir {
		ss.dirs++
	}
	ss.bytes += t.size()
	for ss.order.Len() > 1 && (ss.order.Len() > ss.maxFiles || ss.bytes > maxSessionBytes) {
		ss.drop(ss.order.Back().Value.(*tracked).key)
	}
}

// sessions is the state of the cross-call correlation: for each session
// of each harness, the files its tool calls wrote or downloaded, with what
// the analysis of their content found. A later call that runs one of them
// raises executes-flagged-file or executes-downloaded-file.
//
// It keeps at most maxSessions sessions and maxFiles files in each, the
// least recently used going first, and is otherwise bounded by
// maxSessionBytes a session.
//
// A sessions is used from one goroutine, the daemon's observer goroutine,
// and has no lock.
type sessions struct {
	maxSessions, maxFiles int
	byID                  map[string]*list.Element
	// order holds the *session, the most recently used first.
	order *list.List
	// ind is the indicator list for content that is no shell script; nil
	// means the built-in list.
	ind *indicators
}

// newSessions returns an empty state that keeps at most maxSessions
// sessions and maxFilesPerSession files in each.
func newSessions(maxSessions, maxFilesPerSession int) *sessions {
	return &sessions{
		maxSessions: max(maxSessions, 1), maxFiles: max(maxFilesPerSession, 1),
		byID: map[string]*list.Element{}, order: list.New(),
	}
}

func sessionKey(harness, sessionID string) string { return harness + "\x00" + sessionID }

// find returns the session with the key id, marked used, or nil.
func (s *sessions) find(id string) *session {
	e, ok := s.byID[id]
	if !ok {
		return nil
	}
	s.order.MoveToFront(e)
	return e.Value.(*session)
}

// open returns the session with the key id, made if it is new; the least
// recently used session then goes when there are too many.
func (s *sessions) open(id string) *session {
	if ss := s.find(id); ss != nil {
		return ss
	}
	ss := &session{id: id, maxFiles: s.maxFiles, files: map[string]*list.Element{}, order: list.New(), names: map[string]*tracked{}}
	s.byID[id] = s.order.PushFront(ss)
	for s.order.Len() > s.maxSessions {
		last := s.order.Back()
		delete(s.byID, last.Value.(*session).id)
		s.order.Remove(last)
	}
	return ss
}

// end forgets a session.
func (s *sessions) end(harness, sessionID string) {
	id := sessionKey(harness, sessionID)
	if e, ok := s.byID[id]; ok {
		s.order.Remove(e)
		delete(s.byID, id)
	}
}

// observe reads one event of a session. A tool call that writes a file
// records it: Write and Edit with the content they are given, and a shell
// command with the content it shows, a redirection or tee fed a
// here-document, echo or printf, as well as the files it downloads (curl,
// wget, the directory of git clone) or writes decoder output to. Content
// is analysed and its findings kept with the path and seq: a shell script
// with analyze, any other text with the text rules.
//
// A shell command that runs a file an earlier entry of the session wrote
// gives the findings: executes-flagged-file at the most severe finding
// kept for the content, when that is medium or more, and
// executes-downloaded-file for a download, at high, or critical when it
// came from a raw IP address, a paste site or a listed host. Related holds
// the writing entries. Running is the path as the command, as the script
// of a shell or interpreter, on its command line or its standard input,
// redirected or piped from cat, or of source; as the file of make -f, docker build -f, ssh -F or crontab;
// as a hook under the directory given to git config core.hooksPath; and as
// a unit that systemctl enables, starts or links, which with clean content
// is persistence-systemd at high. A file written and run by the same
// command is the category rules' to report, and gives nothing here.
//
// Only tool_pre events are read; session_end forgets the session. A panic
// is recovered: the findings made before it are kept, with one
// analysis-error finding, and the state stays usable.
func (s *sessions) observe(seq uint64, ev event.Event, analyze func(text string) []Finding) (out []Finding) {
	w := &walk{s: s, seq: seq, analyze: analyze}
	defer func() {
		if p := recover(); p != nil {
			w.fail("session", p)
			out = w.findings()
		}
	}()
	w.event(ev)
	return w.findings()
}

// observeRaw is observe without the recovers, for the fuzz targets;
// analyze must not recover either.
func (s *sessions) observeRaw(seq uint64, ev event.Event, analyze func(text string) []Finding) []Finding {
	w := &walk{s: s, seq: seq, analyze: analyze, raw: true}
	w.event(ev)
	return w.findings()
}

// walk is the reading of one event.
type walk struct {
	s       *sessions
	seq     uint64
	analyze func(text string) []Finding
	raw     bool
	// id is the key of the event's session; ss the session once it is
	// known to exist.
	id string
	ss *session
	// start is the directory the event's command starts in, as a key;
	// empty when the event does not say.
	start string
	// layer is the layer being read; moved says a command of it changes
	// directory.
	layer Layer
	moved bool
	// run bounds the expansion of echo and printf arguments.
	run *run
	// contents holds the findings of the contents analysed so far, so
	// that a content is analysed once however many candidates or files it
	// is written for.
	contents map[contentKey]analysed
	// read is the size of the contents analysed so far.
	read    int
	hits    map[string]*hit
	failed  *Finding
	command string
	// fresh holds the keys the pipeline being read has recorded, in any of
	// the directories it is tried in, and ambiguous says it is tried in
	// more than one; see forget.
	fresh     map[string]bool
	ambiguous bool
}

type contentKey struct{ lang, text string }

type analysed struct {
	found       []stored
	cut, unread bool
}

// hit gathers the runs of one rule in an event.
type hit struct {
	sev     Severity
	layer   int
	msg, ev string
	files   map[*tracked]bool
	related []uint64
}

// fail records the first panic of the event as its analysis-error.
func (w *walk) fail(family string, p any) {
	if w.failed == nil {
		f := analysisError(family+" rules", p, Layer{Depth: w.layer.Depth, Text: w.command})
		w.failed = &f
	}
}

// findings is the event's findings: one per rule, the most severe run,
// linked to the writing entries of every file the rule saw run.
func (w *walk) findings() []Finding {
	var out []Finding
	for _, rule := range []string{ruleExecutesFlaggedFile, ruleExecutesDownloadedFile, rulePersistenceSystemd} {
		h, ok := w.hits[rule]
		if !ok {
			continue
		}
		sort.Slice(h.related, func(i, j int) bool { return h.related[i] < h.related[j] })
		msg := h.msg
		if n := len(h.files) - 1; n > 0 {
			msg += "; " + plural(n, "other such file") + " run by the same command"
		}
		out = append(out, Finding{Rule: rule, Severity: h.sev, Message: msg, Layer: h.layer, Evidence: evidence(h.ev), Related: h.related})
	}
	if w.failed != nil {
		out = append(out, *w.failed)
	}
	return out
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return strconv.Itoa(n) + " " + what + "s"
}

// session returns the event's session if it has recorded anything.
func (w *walk) session() *session {
	if w.ss == nil {
		w.ss = w.s.find(w.id)
	}
	return w.ss
}

// record puts t among the session's files.
func (w *walk) record(t *tracked) {
	if w.ss == nil {
		w.ss = w.s.open(w.id)
	}
	w.ss.put(t)
	if w.fresh == nil {
		w.fresh = map[string]bool{}
	}
	w.fresh[t.key] = true
}

// begin starts the reading of a pipeline that is tried in n directories.
func (w *walk) begin(n int) {
	w.ambiguous = n > 1
	clear(w.fresh)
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

func (w *walk) event(ev event.Event) {
	if sessionHook != nil {
		sessionHook("event")
	}
	if ev.Event == event.SessionEnd {
		w.s.end(ev.Harness, ev.SessionID)
		return
	}
	if ev.Event != event.ToolPre {
		return
	}
	w.id = sessionKey(ev.Harness, ev.SessionID)
	if ev.CWD != "" && ev.CWD[0] == '/' && len(ev.CWD) <= maxPathLen && !strings.ContainsAny(ev.CWD, "$`") {
		w.start = canonical(ev.CWD)
	}
	switch ev.ToolKind {
	case event.KindFileWrite, event.KindFileEdit:
		if len(ev.Paths) == 0 {
			return
		}
		key := fileKey(w.start, ev.Paths[0])
		if key == "" {
			return
		}
		a := w.analyse(ev.Paths[0], ev.Content, true)
		w.store(key, a, ev.ToolKind == event.KindFileEdit)
	case event.KindShell, event.KindMCP, event.KindOther:
		if ev.Command != "" {
			w.command = ev.Command
			w.shell(ev.Command)
		}
	}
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

// shell reads a command layer by layer. A layer that ssh runs on another
// machine names that machine's files, and is not read, nor is any found
// inside it.
func (w *walk) shell(cmd string) {
	var layers []Layer
	if w.raw {
		layers, _ = unwrap(cmd, newRun(DefaultLimits()))
	} else {
		layers, _ = Unwrap(cmd, DefaultLimits())
	}
	// The text echo and printf print is bounded by the command, not by a
	// deadline: content cut short by one would be analysed as if whole.
	w.run = newRun(Limits{MaxBytes: DefaultLimits().MaxBytes, Budget: time.Hour})
	remote, moved := make([]bool, len(layers)), make([]bool, len(layers))
	for i, l := range layers {
		if l.Parent >= 0 && l.Parent < i {
			remote[i] = remote[l.Parent] || l.Via == ViaSSH
			moved[i] = moved[l.Parent]
		}
		if remote[i] || !isShellCode(l) {
			continue
		}
		w.layer, w.moved = l, false
		sc := ParseShell(l.Text)
		cs := newCatState(&rules{category: true}, w.s.ind, len(l.Text))
		if cs.ind == nil {
			cs.ind = builtinIndicators
		}
		cs.parents, cs.seeds, cs.sess = sc.parents, sc.seeds, w
		if !w.raw {
			cs.fail = w.fail
		}
		// A layer starts where the event says, unless a layer above changes
		// directory before it runs.
		if w.start != "" && !moved[i] {
			cs.dirs[0] = []string{w.start}
		}
		cs.read(sc)
		moved[i] = moved[i] || w.moved
	}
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

// sessionCommand reads one command in the directory cs.cwd: the files it
// runs, then the files it copies, moves, deletes or downloads.
func (w *walk) sessionCommand(cs *catState, v *view) {
	if sessionHook != nil {
		sessionHook("command")
	}
	switch v.base {
	case "cd", "pushd", "popd":
		w.moved = true
		return
	}
	w.runs(cs, v)
	switch v.base {
	case "curl", "wget":
		// Records the files the download writes, through cs.downloaded.
		cs.network(v)
	case "git":
		w.gitClone(cs, v)
	case "cp", "mv", "install", "ln":
		w.copies(cs, v)
	case "rm", "unlink":
		for _, o := range operands0(v.args) {
			w.forget(cs, o)
		}
	}
}

// runs raises the session rules for the files v runs.
func (w *walk) runs(cs *catState, v *view) {
	if w.session() == nil {
		return
	}
	switch b := v.base; {
	case isInterpreter(b) || isVersioned(b, "php"):
		switch {
		case checksOnly(v, b):
		case runsStdin(v.c):
			w.ran(cs, v, cs.expandWord(stdinFile(v.c)), "runs, from its standard input,", false)
		default:
			if refs := interpreterRefs(v, b); len(refs) > 0 {
				w.ran(cs, v, refs[0].path, "runs", false)
			}
		}
	case b == "make" || b == "gmake":
		opts, _ := scanArgs(v.args, makeSpec)
		for _, o := range opts {
			if o.hasVal && (o.name == "-f" || o.name == "--file" || o.name == "--makefile") {
				w.ran(cs, v, o.val, "make runs the recipes of", false)
			}
		}
	case b == "docker" || b == "podman":
		opts, ops := scanArgs(v.args, dockerBuildSpec)
		if len(ops) > 0 && (ops[0] == "build" || len(ops) > 1 && ops[1] == "build") {
			for _, o := range opts {
				if o.hasVal && (o.name == "-f" || o.name == "--file") {
					w.ran(cs, v, o.val, b+" build runs the steps of", false)
				}
			}
		}
	case b == "ssh":
		w.ran(cs, v, sshConfigFile(v.args), "ssh runs the commands configured in", false)
	case b == "crontab":
		opts, ops := scanArgs(v.args, optSpec{short: "u", long: set("--user")})
		if len(ops) > 0 && ops[0] != "-" && !hasOpt(opts, "-l", "-r", "-e", "-V", "--help") {
			w.ran(cs, v, ops[0], "crontab schedules the commands of", false)
		}
	case b == "git":
		if dir := hooksPath(v.args); dir != "" {
			for _, name := range gitHooks {
				w.ran(cs, v, joinDir(dir, name), "git is told to run the hook", false)
			}
		}
	case b == "systemctl":
		w.units(cs, v)
	}
	if strings.IndexByte(v.name, '/') >= 0 {
		w.ran(cs, v, v.name, "runs", false)
	}
}

// checksOnly reports an interpreter told to check the syntax of its
// script and not to run it: sh -n, perl -c, ruby -c, node --check, php -l.
func checksOnly(v *view, b string) bool {
	ws := argWords(v.c)
	switch {
	case shells[b]:
		return leadingFlag(ws, 'n', "oO")
	case isPerl(b):
		return leadingFlag(ws, 'c', "IMm")
	case isRuby(b):
		return leadingFlag(ws, 'c', "ICEFrx")
	case isNode(b):
		return hasWord(ws, "--check") || leadingFlag(ws, 'c', "r")
	case isVersioned(b, "php"):
		return leadingFlag(ws, 'l', "cdz")
	}
	return false
}

var (
	makeSpec = optSpec{short: "CfIoWE", long: set(
		"--file", "--makefile", "--directory", "--include-dir", "--old-file", "--assume-old", "--what-if", "--new-file",
		"--assume-new", "--eval",
	)}
	dockerBuildSpec = optSpec{short: "ftHcl", long: set(
		"--file", "--tag", "--build-arg", "--target", "--platform", "--label", "--network", "--cache-from", "--cache-to",
		"--output", "--secret", "--ssh", "--progress", "--iidfile", "--host", "--context", "--config", "--log-level",
		"--builder", "--build-context", "--add-host",
	)}
	gitCloneSpec = optSpec{short: "boucj", long: set(
		"--branch", "--origin", "--upload-pack", "--config", "--jobs", "--depth", "--reference", "--reference-if-able",
		"--separate-git-dir", "--template", "--filter", "--shallow-since", "--shallow-exclude", "--server-option",
		"--bundle-uri", "--revision", "--ref-format",
	)}
)

// gitHooks are the programs git runs from its hooks directory.
var gitHooks = []string{
	"applypatch-msg", "pre-applypatch", "post-applypatch", "pre-commit", "pre-merge-commit", "prepare-commit-msg",
	"commit-msg", "post-commit", "pre-rebase", "post-checkout", "post-merge", "pre-push", "pre-receive", "update",
	"proc-receive", "post-receive", "post-update", "reference-transaction", "push-to-checkout", "pre-auto-gc",
	"post-rewrite", "sendemail-validate", "fsmonitor-watchman", "post-index-change",
}

// hooksPath is the directory a git config command sets core.hooksPath to.
func hooksPath(args []string) string {
	sub, rest := gitSub(args)
	if sub != "config" {
		return ""
	}
	opts, ops := scanArgs(rest, optSpec{short: "f", long: set("--file", "--blob", "--type", "--default")})
	if hasOpt(opts, "--get", "--get-all", "--get-regexp", "--unset", "--unset-all", "-l", "--list") {
		return ""
	}
	if len(ops) > 0 && ops[0] == "set" {
		ops = ops[1:]
	}
	if len(ops) < 2 || !strings.EqualFold(ops[0], "core.hooksPath") {
		return ""
	}
	return ops[1]
}

// sshConfigFile is the value of ssh's -F option, read among the options
// before the destination only: what follows is the remote command's.
func sshConfigFile(args []string) string {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" || len(a) < 2 || a[0] != '-' {
			return ""
		}
		for j := 1; j < len(a); j++ {
			if strings.IndexByte(sshWithArg, a[j]) < 0 {
				continue
			}
			var val string
			switch {
			case j+1 < len(a):
				val = a[j+1:]
			case i+1 < len(args):
				i++
				val = args[i]
			}
			if a[j] == 'F' {
				return val
			}
			break
		}
	}
	return ""
}

// unitDirs are the directories systemd loads units from, as keys.
var unitDirs = func() []string {
	out := []string{"~/.config/systemd/user", "~/.local/share/systemd/user"}
	for _, root := range systemdRoots {
		out = append(out, root+"/system", root+"/user")
	}
	return out
}()

// units raises the session rules for the units systemctl enables, starts
// or links: a unit file given by path, or one written this session to a
// directory systemd loads units from, with or without --user.
func (w *walk) units(cs *catState, v *view) {
	_, ops := scanArgs(v.args, systemctlSpec)
	if len(ops) < 2 || ops[0] != "enable" && ops[0] != "start" && ops[0] != "link" {
		return
	}
	how := "systemctl " + ops[0] + " puts into effect the unit"
	for _, u := range ops[1:] {
		if strings.IndexByte(u, '/') >= 0 {
			w.ran(cs, v, u, how, true)
			continue
		}
		if u == "" || len(u) > 255 || strings.ContainsAny(u, "$`*?[") {
			continue
		}
		if strings.IndexByte(u, '.') < 0 {
			u += ".service"
		}
		names := []string{u}
		// An instance such as backup@home.service is run from the template
		// backup@.service.
		if at := strings.IndexByte(u, '@'); at >= 0 {
			if dot := strings.LastIndexByte(u, '.'); dot > at+1 {
				names = append(names, u[:at+1]+u[dot:])
			}
		}
		for _, name := range names {
			for _, dir := range unitDirs {
				if t := w.ss.get(dir + "/" + name); t != nil {
					w.raise(t, v, dir+"/"+name, how, true)
				}
			}
		}
	}
}

// ran raises the session rules when the file p, read in cs.cwd, is one
// the session wrote. unit says it is run as a systemd unit.
func (w *walk) ran(cs *catState, v *view, p, how string, unit bool) {
	if t := w.lookup(fileKey(cs.cwd, p)); t != nil {
		w.raise(t, v, p, how, unit)
	}
}

// lookup finds the file with the key k among the session's: by the key,
// by name when the directory of one of the two is not known, or as a file
// under a directory a download filled.
func (w *walk) lookup(k string) *tracked {
	ss := w.session()
	if ss == nil || k == "" {
		return nil
	}
	if t := ss.get(k); t != nil {
		return t
	}
	if t := ss.names[baseName(k)]; t != nil && nameMatch(t.key, k) {
		return ss.get(t.key)
	}
	if ss.dirs == 0 {
		return nil
	}
	for i, n := len(k), 0; n < maxAncestors; n++ {
		i = strings.LastIndexByte(k[:i], '/')
		if i <= 0 {
			break
		}
		if t := ss.get(k[:i]); t != nil && t.dir {
			return t
		}
	}
	return nil
}

// raise records that v runs the tracked file t, shown as p. A file whose
// content this very event wrote is left to the rules that read one
// command.
func (w *walk) raise(t *tracked, v *view, p, how string, unit bool) {
	earlier := false
	for _, s := range t.seqs {
		earlier = earlier || s != w.seq
	}
	if !earlier {
		return
	}
	sev := t.severity()
	if t.downloaded {
		from := ", which an earlier command of the session downloaded; its content is not known"
		if t.dir {
			from = ", in a directory that an earlier command of the session downloaded; its content is not known"
		}
		w.hit(ruleExecutesDownloadedFile, t.dlSev, how+" "+p+from, t, v)
	}
	switch {
	case sev >= Medium:
		w.hit(ruleExecutesFlaggedFile, sev, how+" "+p+t.describe(), t, v)
	case unit && !t.downloaded:
		w.hit(rulePersistenceSystemd, High, how+" "+p+", written earlier in the session", t, v)
	}
}

// describe says what is known about the content of t, for a message.
func (t *tracked) describe() string {
	var sb strings.Builder
	switch {
	case t.decoded:
		sb.WriteString(", which an earlier command of the session wrote with decoded data")
	case len(t.found) > 0:
		sb.WriteString(", written earlier in the session with content that raised ")
		top := append([]stored(nil), t.found...)
		sort.SliceStable(top, func(i, j int) bool { return top[i].sev > top[j].sev })
		n := 0
		for _, f := range top {
			if f.sev < Medium || n == 4 {
				break
			}
			if n > 0 {
				sb.WriteString(", ")
			}
			sb.WriteString(f.rule + " (" + f.sev.String() + ")")
			n++
		}
	default:
		sb.WriteString(", written earlier in the session")
	}
	if t.unread {
		sb.WriteString("; its content was not analysed, the command that wrote it wrote more files than are read")
	}
	if t.cut {
		sb.WriteString("; only the first 256 KiB of the content was analysed")
	}
	return sb.String()
}

// hit adds a run to the finding of rule. On a Weak layer, which may never
// run, the finding is capped at medium, as the category rules' are.
func (w *walk) hit(rule string, sev Severity, msg string, t *tracked, v *view) {
	if w.layer.Weak {
		sev = min(sev, Medium)
		msg += weakSuffix
	}
	h := w.hits[rule]
	if h == nil {
		if w.hits == nil {
			w.hits = map[string]*hit{}
		}
		h = &hit{layer: w.layer.Depth, files: map[*tracked]bool{}}
		w.hits[rule] = h
	}
	if h.msg == "" || sev > h.sev {
		h.sev, h.msg, h.ev = sev, msg, v.evidence()
	}
	h.layer = min(h.layer, w.layer.Depth)
	if h.files[t] {
		return
	}
	h.files[t] = true
	for _, s := range t.seqs {
		known := s == w.seq
		for _, r := range h.related {
			known = known || r == s
		}
		if !known && len(h.related) < maxRelated {
			h.related = append(h.related, s)
		}
	}
}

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
