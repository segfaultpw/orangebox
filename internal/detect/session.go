package detect

import (
	"container/list"
	"sort"
	"strconv"
	"strings"
	"time"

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
