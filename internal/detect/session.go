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
	// maxContentBytes is how much of one content is analysed: all of it
	// up to this size, and past it the first headBytes and the last
	// tailBytes, a line break between them: maxParseBytes together, so
	// that the parser reads it, which no time limit cuts short.
	maxContentBytes = 256 << 10
	headBytes       = 192 << 10
	tailBytes       = maxContentBytes - headBytes - 1
	// maxStoredFindings bounds the findings kept for one reading of a file.
	maxStoredFindings = 64
	// maxEventContents bounds the different contents one event may have
	// analysed, and maxContentBytes their size together. Every analysis
	// has a fixed cost and a command can write many thousands of small
	// files, and what an analysis costs beyond that grows with its text.
	// The one content of a Write or Edit is analysed whatever the count.
	maxEventContents = 64
	// maxWriters bounds the writing entries remembered for one file.
	maxWriters = 4
	// maxAncestors bounds the directories above a path that are looked up
	// as a downloaded or linked directory.
	maxAncestors = 16
	// maxNames bounds the files remembered under one base name for the
	// match by name.
	maxNames = 4
	// maxFileText is the most text kept for one file, and maxSessionText
	// for one session. Text is what lets a file written in parts be
	// analysed as a whole, and read the way the program that uses it does.
	maxFileText    = 64 << 10
	maxSessionText = 4 << 20
	// maxSessionBytes bounds what one session keeps, text included, and
	// maxTotalBytes what all sessions keep together, as size accounts it.
	maxSessionBytes = 6 << 20
	maxTotalBytes   = 40 << 20
	// fileOverhead is what a tracked file costs beyond its key, text and
	// findings: the struct, its list elements and its entries in the
	// indexes, as measured by TestSessionMemoryBound.
	fileOverhead = 488
	// maxRelated bounds the entries one finding links to.
	maxRelated = 16
	// maxInspectDepth bounds how far the reading of one file follows the
	// tracked files it runs.
	maxInspectDepth = 3
	// maxEventLines bounds the commands of one event that are analysed
	// one by one, each being not complete in itself; past it such a
	// command gets the text rules only, and its file is marked. The lines of the files read whole as shell text have
	// the same allowance, apart: they are no commands, and take nothing
	// from those that are.
	maxEventLines = 256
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
// given for the shell text of a file.
//
// When the analysis stops at a limit, one analysis-limit finding says so:
// a text that was not read in full is not a text that was found clean.
func analyzeText(text string, ind *indicators) []Finding { return analyzeBounded(text, ind, nil) }

// analyzeBounded is analyzeText under the clock of an event, nil for
// none.
func analyzeBounded(text string, ind *indicators, clk *clock) (out []Finding) {
	defer func() {
		if p := recover(); p != nil {
			out = append(out, analysisError("analysis", p, origLayer(text)))
		}
	}()
	p := &pass{ind: ind, clk: clk}
	skipped := clk.skips()
	p.shell(text, &out)
	why := p.limits
	if clk.skips() > skipped {
		why = append(why, "the "+eventBudget.String()+" allowed for one event ran out")
	}
	if len(why) > 0 {
		out = append(out, limitFinding(text, why))
	}
	return out
}

// stored is a finding kept for a file: its rule and severity.
type stored struct {
	rule string
	sev  Severity
}

// gap says what about a file's content is not known.
type gap uint16

const (
	// gapCut: the content was too long to analyse whole.
	gapCut gap = 1 << iota
	// gapUnread: the content was not analysed, see maxEventContents.
	gapUnread
	// gapChanged: a program changed the file after it was analysed, or
	// text was added to a file whose earlier text was not kept, so that
	// the parts were analysed apart.
	gapChanged
	// gapEvicted: the text was dropped to make room; the findings are
	// those of the readings made then.
	gapEvicted
	// gapLong: the text is not kept, and the file is used by a program
	// whose reading of it was not made when the text was dropped.
	gapLong
	// gapBase: the text is not kept, and the reading made when it was
	// dropped has the file's commands run in another directory than the
	// program that uses it now does.
	gapBase
	// gapCommands: the file holds more commands than are read.
	gapCommands
	// gapIncludes, gapPattern, gapPatterns, gapClosure: the file includes
	// more files than are read, by itself, by one pattern, by more
	// patterns than are tried, or with what they include in turn.
	gapIncludes
	gapPattern
	gapPatterns
	gapClosure
	// gapReduced: the write reached the recorder as a reduced copy, so
	// the text known is the head of what was written.
	gapReduced
)

// gapsOfReading are the gaps a reading of a text leaves, which a new text
// takes away.
const gapsOfReading = gapCut | gapUnread | gapCommands | gapIncludes | gapReduced

// reading is the findings of a file's text read as one language, or by
// one consumer whose commands run in the directory base, the files the
// text has that consumer include, and what the reading left unread.
type reading struct {
	lang, base string
	found      []stored
	includes   []string
	gaps       gap
}

// tracked is a file, or a directory, written during a session.
type tracked struct {
	key string
	// seqs are the entries that wrote what the file holds, the oldest
	// first; at most maxWriters, the first and the latest kept.
	seqs []uint64
	// lang is what the content is read as when nothing else says: by its
	// path and first line, see scriptLanguage.
	lang string
	// text is the known content, kept while hasText is set. found are the
	// findings of its reading as lang, made when the file is written and
	// there once done is set, and includes the files that reading
	// includes. readings are its other readings: one is made when the
	// file is first used so, and those of the consumers whose file it may
	// be, see formats, are made when the text is dropped, so that the file
	// can still be read as theirs.
	text     string
	hasText  bool
	found    []stored
	includes []string
	done     bool
	readings []reading
	// always marks the one content of a Write or Edit, which is analysed
	// whatever else the event analyses.
	always bool
	// busy marks a file whose text is being read, to stop a file that
	// runs itself.
	busy bool
	gaps gap
	// downloaded: a download wrote it; dlSev is the severity of running
	// it. dir marks a directory a download filled, as git clone does.
	// reported says the run of it has been raised once in the session.
	downloaded bool
	dlSev      Severity
	dir        bool
	reported   bool
	// decoded: decoder output was written to it.
	decoded bool
	// loud marks a directory that a download from a raw IP address, a
	// paste site or a listed host was unpacked or copied into: running a
	// file under it is raised even by the command that unpacked it, which
	// no rule that reads one command sees as a download run.
	loud bool
	// made marks a directory a command of the session created, and
	// nothing else: a download into it is a download of the directory.
	made bool
	// alias, when set, is the key of the directory or file this path is a
	// link to or a copy of: what is tracked under it is found through
	// this path too.
	alias string
	// at orders what the session recorded: it grows with each record.
	at uint64

	el, textEl *list.Element
}

func (t *tracked) size() int {
	n := len(t.key) + len(t.alias) + 24*len(t.found) + fileOverhead
	for _, inc := range t.includes {
		n += len(inc) + 16
	}
	for _, r := range t.readings {
		n += 24*len(r.found) + len(r.base) + 96
		for _, inc := range r.includes {
			n += len(inc) + 16
		}
	}
	if t.hasText {
		n += len(t.text)
	}
	return n
}

// severityOf is the most severe of what is known about a content: its
// findings, and medium at least where part of it is not known. Reading a
// .env file, credential-access at medium, is what an ordinary script does
// and does not count.
func severityOf(found []stored, gaps gap, decoded bool) Severity {
	sev := Info
	for _, f := range found {
		if f.rule == ruleCredentialAccess && f.sev <= Medium {
			continue
		}
		sev = max(sev, f.sev)
	}
	if gaps != 0 {
		sev = max(sev, Medium)
	}
	if decoded {
		sev = Critical
	}
	return sev
}

// addStored merges more into found, one per rule and the most severe, up
// to maxStoredFindings.
func addStored(found, more []stored) []stored {
	for _, m := range more {
		at := -1
		for i, f := range found {
			if f.rule == m.rule {
				at = i
				break
			}
		}
		switch {
		case at >= 0:
			found[at].sev = max(found[at].sev, m.sev)
		case len(found) < maxStoredFindings:
			found = append(found, m)
		}
	}
	return found
}

// keepFindings is the first maxStoredFindings of fs as stored findings.
func keepFindings(fs []Finding) []stored {
	var out []stored
	for _, f := range fs[:min(len(fs), maxStoredFindings)] {
		out = addStored(out, []stored{{f.Rule, f.Severity}})
	}
	return out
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

// rank is how severe running t is known to be, for the choice among
// files of one name: unknown, for a file not read yet, ranks above all.
func (t *tracked) rank() Severity {
	r := Info
	switch {
	case t.alias != "" || t.dir:
	case !t.done && t.hasText:
		return Critical + 1
	default:
		r = severityOf(t.found, t.gaps, t.decoded)
	}
	if t.downloaded {
		r = max(r, t.dlSev)
	}
	return r
}

// copyTo is what is known about t, at another key.
func (t *tracked) copyTo(key string) *tracked {
	return &tracked{
		key: key, seqs: append([]uint64(nil), t.seqs...), lang: t.lang, text: t.text, hasText: t.hasText,
		found: append([]stored(nil), t.found...), includes: t.includes, done: t.done, readings: append([]reading(nil), t.readings...),
		gaps: t.gaps, downloaded: t.downloaded, dlSev: t.dlSev, dir: t.dir, decoded: t.decoded, alias: t.alias,
	}
}

// session is the files one session of one harness has written.
type session struct {
	id    string
	files map[string]*tracked
	// order holds the files, the most recently used first, and texts
	// those that have text, the most recently written first.
	order, texts *list.List
	// names maps a base name to the files of that name recorded last, at
	// most maxNames, for the match by name when a directory is not known.
	names map[string][]*tracked
	// hooks counts, per directory, the files named as git hooks are.
	// dropins holds, per directory named NAME.d, its files, at most
	// maxNames: the drop-ins of the unit NAME.
	hooks   map[string]int
	dropins map[string][]*tracked
	// dirs counts the directories and aliases among the files; bytes sums
	// the sizes of the files and text those of their texts.
	dirs, bytes, text int
	// clock counts the records made, see tracked.at.
	clock uint64
}

// get returns the file with key k and marks it used.
func (ss *session) get(k string) *tracked {
	t, ok := ss.files[k]
	if !ok {
		return nil
	}
	ss.order.MoveToFront(t.el)
	return t
}

// parentKey is the directory of a key, empty when it has none.
func parentKey(k string) string {
	if i := strings.LastIndexByte(k, '/'); i > 0 {
		return k[:i]
	}
	return ""
}

// sessions is the state of the cross-call correlation: for each session
// of each harness, the files its tool calls wrote or downloaded, with
// their text while it fits and what its analysis found. A later call that
// runs one of them raises executes-flagged-file or
// executes-downloaded-file.
//
// It keeps at most maxSessions sessions and maxFiles files in each, the
// least recently used going first, at most maxFileText of text for a file
// and maxSessionText for a session. A session is bounded by
// maxSessionBytes and all of them together by maxTotalBytes, 40 MiB as
// the files' sizes are accounted, which TestSessionMemoryBound measures
// as under 64 MiB of live heap. When the total is passed, the least
// recently used session gives up its texts, then its files, and is then
// removed, and so on with the next: with sessions that each hold several
// megabytes, about seven of them fit, and an older one is gone whole. A
// file whose text is dropped keeps the findings of the readings made
// then, and is marked so that running it raises medium at least. The
// strings kept are copies, never parts of an event's text.
//
// A sessions is used from one goroutine, the daemon's observer goroutine,
// and has no lock.
type sessions struct {
	maxSessions, maxFiles int
	byID                  map[string]*list.Element
	// order holds the *session, the most recently used first.
	order *list.List
	// total sums the bytes of the sessions.
	total int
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
	ss := &session{
		id: id, files: map[string]*tracked{}, order: list.New(), texts: list.New(),
		names: map[string][]*tracked{}, hooks: map[string]int{}, dropins: map[string][]*tracked{},
	}
	s.byID[id] = s.order.PushFront(ss)
	for s.order.Len() > s.maxSessions {
		s.remove(s.order.Back())
	}
	return ss
}

func (s *sessions) remove(e *list.Element) {
	ss := e.Value.(*session)
	s.total -= ss.bytes
	delete(s.byID, ss.id)
	s.order.Remove(e)
}

// drop takes the file with key k out of ss.
func (s *sessions) drop(ss *session, k string) {
	t, ok := ss.files[k]
	if !ok {
		return
	}
	ss.order.Remove(t.el)
	if t.textEl != nil {
		ss.texts.Remove(t.textEl)
		ss.text -= len(t.text)
	}
	t.el, t.textEl = nil, nil
	delete(ss.files, k)
	base := baseName(k)
	unlist(ss.names, base, t)
	if dir := parentKey(k); strings.HasSuffix(dir, ".d") {
		unlist(ss.dropins, dir, t)
	}
	if gitHookNames[base] {
		if dir := parentKey(k); ss.hooks[dir] <= 1 {
			delete(ss.hooks, dir)
		} else {
			ss.hooks[dir]--
		}
	}
	if t.dir || t.alias != "" {
		ss.dirs--
	}
	n := t.size()
	ss.bytes -= n
	s.total -= n
}

// unlist takes t out of the list of m at k.
func unlist(m map[string][]*tracked, k string, t *tracked) {
	list := m[k]
	if len(list) == 0 {
		return
	}
	kept := list[:0]
	for _, o := range list {
		if o != t {
			kept = append(kept, o)
		}
	}
	if len(kept) == 0 {
		delete(m, k)
	} else {
		m[k] = kept
	}
}

// put records t in ss in place of any file with its key. The key and
// the other names t holds are copied: they are often parts of a command,
// which they would keep in memory whole.
func (s *sessions) put(ss *session, t *tracked) {
	s.drop(ss, t.key)
	t.key, t.alias = strings.Clone(t.key), strings.Clone(t.alias)
	ss.clock++
	t.at = ss.clock
	ss.files[t.key] = t
	t.el = ss.order.PushFront(t)
	if t.hasText {
		t.textEl = ss.texts.PushFront(t)
		ss.text += len(t.text)
	}
	base := baseName(t.key)
	// Of the files of one name the least severe gives way when there are
	// too many, the oldest of several, and never one more severe than
	// the newcomer.
	list := ss.names[base]
	if len(list) >= maxNames {
		at := 0
		for i, o := range list {
			if o.rank() < list[at].rank() {
				at = i
			}
		}
		if list[at].rank() <= t.rank() {
			list = append(append(list[:at:at], list[at+1:]...), t)
		}
	} else {
		list = append(list, t)
	}
	ss.names[base] = list
	if dir := parentKey(t.key); strings.HasSuffix(dir, ".d") && len(ss.dropins[dir]) < maxNames {
		ss.dropins[dir] = append(ss.dropins[dir], t)
	}
	if gitHookNames[base] {
		ss.hooks[parentKey(t.key)]++
	}
	if t.dir || t.alias != "" {
		ss.dirs++
	}
	n := t.size()
	ss.bytes += n
	s.total += n
}

// resize accounts a change of delta bytes in the size of a file of ss.
func (s *sessions) resize(ss *session, delta int) {
	ss.bytes += delta
	s.total += delta
}

// observe reads one event of a session.
//
// A tool call that writes a file records it: Write, Edit, MultiEdit and
// NotebookEdit with the text they are given, an MCP tool whose name says
// it writes or edits, and a shell command with the text it shows, a
// redirection, tee, dd or install fed a here-document, echo or printf, or
// a python -c program that writes a string. The text of a file is kept
// while it fits, with appends added and edits applied, so that it is read
// as a whole. A command also records the files it downloads (curl, wget,
// aria2c, scp and rsync from another machine, gh release download, the
// archive of a download extracted), the directories it clones, and the
// files it writes decoder output to. cp, mv, install, ln, cat and dd carry
// what is known to the new name.
//
// A shell command that runs a file an earlier entry of the session wrote
// gives the findings. A file is read, when it is written, as what its
// path and first line say it is: a shell script, analysed with analyze; a
// program in another language, by the text rules, with the commands it
// hands to a shell read as shell; or the file of a program that runs
// commands from it. When it is used by another program it is read as
// that program reads it. The file of crontab, ssh, systemd, make or
// docker build is read twice and the findings joined: for the commands
// its program is known to take from it, and as a whole as shell text,
// without the rules that would then take any word for a file read; the
// files it includes are read with it. Each of those commands is read as
// run in the shell of its own that the program gives it: the directory
// or the variable one of them sets is not the next one's, and each
// starts where the program runs it, a recipe where make runs, a step in
// the WORKDIR of the image with the files its COPY steps took from the
// build directory, a unit's command in its WorkingDirectory.
//
// executes-flagged-file is raised at the most severe finding of the
// reading, when it is medium or more, and at medium at least when part
// of the content is not known. executes-downloaded-file is raised once
// for a downloaded file, at high, and once at low for a cloned
// repository or a directory made for a download; either is critical when
// it came from a raw IP address, a paste site or a listed host. What was
// unpacked or copied from such a source makes any directory it went into
// one: running a file under it is critical once, also in the command
// that unpacked it, and also a file the session wrote there before. A unit
// systemctl enables, starts, restarts or links, written this session
// with nothing found, is persistence-systemd at high, and so is a launchd
// job launchctl loads or starts persistence-launchd. Related holds the
// writing entries.
//
// A file written and run by the same command is the category rules' to
// report, and gives nothing here. Only tool_pre events are read;
// session_end forgets the session. A panic is recovered: the findings
// made before it are kept, with one analysis-error finding, and the state
// stays usable.
func (s *sessions) observe(seq uint64, ev event.Event, analyze func(text string) []Finding) []Finding {
	return s.observeTimed(seq, ev, analyze, nil, nil)
}

// observeTimed is observe under the clock of the event, nil for none:
// once it has run out the layers and pipelines not yet read are left out,
// and the clock says so. pre, when set, is the pass that analysed the
// event's command, whose layers are read here as they are.
func (s *sessions) observeTimed(seq uint64, ev event.Event, analyze func(text string) []Finding, clk *clock, pre *pass) (out []Finding) {
	w := &walk{s: s, seq: seq, analyze: analyze, caps: &eventCaps{}, clk: clk, pre: pre}
	defer func() {
		if p := recover(); p != nil {
			w.fail("session", p)
			out = w.findings()
		}
	}()
	w.event(ev)
	w.flush()
	return w.findings()
}

// observeRaw is observe without the recovers, for the fuzz targets;
// analyze must not recover either.
func (s *sessions) observeRaw(seq uint64, ev event.Event, analyze func(text string) []Finding) []Finding {
	w := &walk{s: s, seq: seq, analyze: analyze, raw: true, caps: &eventCaps{}}
	w.event(ev)
	w.flush()
	return w.findings()
}

// eventCaps is what the analyses of one event have spent.
type eventCaps struct {
	// contents holds the findings of the contents analysed so far, so
	// that a content is analysed once however many files hold it.
	contents map[contentKey]analysed
	// written counts the analyses made for what the event writes, and
	// read their size; used and usedBytes the same for the readings made
	// when a file is used. scans is the number of searches of the
	// session's file names made for find.
	written, read, used, usedBytes, scans int
	// lines counts the commands analysed one by one, and textLines the
	// lines of files read whole as shell text, see maxEventLines.
	lines, textLines int
	failed           *Finding
	// closures holds, for a file read as a consumer's, the reading of it
	// with all it includes, for as long as the event changes no file.
	closures map[closureKey]closure
	// dirty holds the files the event wrote whose reading is still to be
	// made: once, when the event has been read, or before if one is used.
	dirty []*tracked
}

// capKind says which of an event's allowances an analysis draws on.
type capKind uint8

const (
	// capAlways is the one content of a Write or Edit.
	capAlways capKind = iota
	// capWrite is what a command writes, and capUse the readings made
	// when a file is used.
	capWrite
	capUse
)

// walk is the reading of one event, or of the text of one file for the
// tracked files it runs.
type walk struct {
	s       *sessions
	seq     uint64
	analyze func(text string) []Finding
	raw     bool
	caps    *eventCaps
	// clk, when set, is the clock of the event, and pre the pass that
	// analysed its command, see observeTimed.
	clk *clock
	pre *pass
	// inspect is set when the text of a file is read for what it runs:
	// nothing is recorded then. depth counts such readings in progress.
	inspect bool
	depth   int
	// id is the key of the event's session; ss the session once it is
	// known to exist.
	id string
	ss *session
	// start is the directory the event's command starts in, as a key;
	// empty when the event does not say. For the commands of a
	// Dockerfile's steps it is a directory of the image. also is then the
	// build directory, which they are tried in as well, and mapped gives,
	// for a path of the image that a COPY step filled, the file or
	// directory of the build directory it stands for, key to key, the
	// root of the image being the empty key.
	start, also string
	mapped      map[string]string
	// layer is the layer being read; moved says a command of it changes
	// directory.
	layer Layer
	moved bool
	// local holds the commands ssh is seen to give to this machine.
	local map[string]bool
	// catted holds the files cat printed in the layer so far, which a
	// group of commands may be passing on.
	catted []string
	// gitSSH is the ssh configuration file an exported GIT_SSH_COMMAND of
	// the layer names.
	gitSSH string
	// run bounds the expansion of echo and printf arguments.
	run     *run
	hits    map[string]*hit
	command string
	// fresh holds the keys the pipeline being read has recorded, in any of
	// the directories it is tried in, and ambiguous says it is tried in
	// more than one; see forget.
	fresh     map[string]bool
	ambiguous bool
}

// fail records the first panic of the event as its analysis-error.
func (w *walk) fail(family string, p any) {
	if w.caps.failed == nil {
		f := analysisError(family+" rules", p, Layer{Depth: w.layer.Depth, Text: w.command})
		w.caps.failed = &f
	}
}

// findings is the event's findings: one per rule, the most severe run,
// linked to the writing entries of every file the rule saw run.
func (w *walk) findings() []Finding {
	var out []Finding
	for _, rule := range []string{ruleExecutesFlaggedFile, ruleExecutesDownloadedFile, rulePersistenceSystemd, rulePersistenceLaunchd} {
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
	if w.caps.failed != nil {
		out = append(out, *w.caps.failed)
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

// record puts t among the session's files, and makes room for it.
func (w *walk) record(t *tracked) {
	if w.inspect {
		return
	}
	if w.ss == nil {
		w.ss = w.s.open(w.id)
	}
	w.s.put(w.ss, t)
	w.caps.closures = nil
	if w.fresh == nil {
		w.fresh = map[string]bool{}
	}
	w.fresh[t.key] = true
	w.fit()
}

// fit brings the event's session, then all of them, within their bounds:
// texts go before files, and the least recently used first.
func (w *walk) fit() {
	ss, s := w.ss, w.s
	for ss.text > maxSessionText && ss.texts.Len() > 0 {
		w.settle(ss, ss.texts.Back().Value.(*tracked), gapEvicted)
	}
	for ss.order.Len() > 1 && (ss.order.Len() > s.maxFiles || ss.bytes > maxSessionBytes) {
		if ss.bytes > maxSessionBytes && ss.texts.Len() > 0 {
			w.settle(ss, ss.texts.Back().Value.(*tracked), gapEvicted)
			continue
		}
		s.drop(ss, ss.order.Back().Value.(*tracked).key)
	}
	for s.total > maxTotalBytes {
		e := s.order.Back()
		old := e.Value.(*session)
		switch {
		case old.texts.Len() > 0:
			w.settle(old, old.texts.Back().Value.(*tracked), gapEvicted)
		case old.order.Len() > 1 || old != ss && old.order.Len() > 0:
			s.drop(old, old.order.Back().Value.(*tracked).key)
		case old != ss:
			s.remove(e)
		default:
			return
		}
	}
}

// flush makes the reading of every file the event wrote, as what its
// path and first line say it is: what is found then is what running the
// file raises, whatever else a later command runs first.
func (w *walk) flush() {
	for i := 0; i < len(w.caps.dirty); i++ {
		if t := w.caps.dirty[i]; w.ss != nil && w.ss.files[t.key] == t && !t.done && t.hasText {
			w.read(t, "", "")
		}
	}
	w.caps.dirty = nil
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
	// A session_end event ends nothing here: any process can send one for
	// any session, and a session that forgot what it wrote and downloaded
	// would then run it unseen. The bounds on sessions and on their files
	// are what limits the memory.
	if ev.Event != event.ToolPre {
		return
	}
	w.id = sessionKey(ev.Harness, ev.SessionID)
	if ev.CWD != "" && ev.CWD[0] == '/' && len(ev.CWD) <= maxPathLen && !strings.ContainsAny(ev.CWD, "$`") {
		w.start = canonical(ev.CWD)
	}
	switch ev.ToolKind {
	case event.KindFileWrite, event.KindFileEdit:
		for _, fw := range ev.Writes {
			one := ev
			one.Paths, one.Content, one.Strings = []string{fw.Path}, fw.Content, nil
			w.fileTool(one, fw.Edit)
		}
		if len(ev.Writes) == 0 {
			w.fileTool(ev, ev.ToolKind == event.KindFileEdit || ev.ToolName == "NotebookEdit")
		}
	case event.KindShell:
		w.command = ev.Command
		w.shell(ev.Command)
	case event.KindMCP, event.KindOther:
		if ev.Command != "" {
			w.command = ev.Command
			w.shell(ev.Command)
		}
		// A tool whose name says it writes or edits is given a file and
		// its text; the harness tools that keep the agent's notes are not.
		if name := strings.ToLower(ev.ToolName); !bookkeeping[ev.ToolName] && (strings.Contains(name, "write") || strings.Contains(name, "edit")) {
			w.fileTool(ev, strings.Contains(name, "edit"))
		}
	}
}

// shell reads a command layer by layer. A layer that ssh runs on another
// machine names that machine's files, and is not read, nor is any found
// inside it. A python program given on the command line is read for the
// strings it writes to files.
func (w *walk) shell(cmd string) {
	if cmd == "" {
		return
	}
	var layers []Layer
	switch {
	case w.pre != nil && w.pre.text == cmd && w.pre.layers != nil:
		layers = w.pre.layers
	case w.raw:
		layers, _ = unwrap(cmd, newRun(DefaultLimits()))
	default:
		layers, _ = Unwrap(cmd, DefaultLimits())
	}
	// The text echo and printf print is bounded by the command, not by a
	// deadline: content cut short by one would be analysed as if whole.
	w.run = newRun(Limits{MaxBytes: DefaultLimits().MaxBytes, Budget: time.Hour})
	remote, moved := make([]bool, len(layers)), make([]bool, len(layers))
	for i, l := range layers {
		if l.Parent >= 0 && l.Parent < i {
			remote[i] = remote[l.Parent] || l.Via == ViaSSH && !w.local[l.Text]
			moved[i] = moved[l.Parent]
		}
		if remote[i] || l.Data {
			continue
		}
		dir := ""
		var dirs []string
		// A layer starts where the event says, unless a layer above changes
		// directory before it runs.
		if !moved[i] {
			dir = w.start
			for _, d := range []string{w.start, w.also} {
				if d != "" && (len(dirs) == 0 || dirs[0] != d) {
					dirs = append(dirs, d)
				}
			}
		}
		w.layer, w.moved, w.catted, w.gitSSH = l, false, nil, ""
		if l.Lang == LangPython {
			w.pythonWrites(dir, l.Text)
			continue
		}
		if !isShellCode(l) {
			continue
		}
		if w.clk.expired(cutSession) {
			break
		}
		sc, ok := w.pre.script(cmd, i)
		if !ok {
			sc = ParseShell(l.Text)
		}
		cs := newCatState(&rules{category: true}, w.s.ind, len(l.Text))
		if cs.ind == nil {
			cs.ind = builtinIndicators
		}
		cs.sess, cs.clk = w, w.clk
		cs.place(sc)
		if !w.raw {
			cs.fail = w.fail
		}
		if dirs != nil {
			cs.dirs[0] = dirs
		}
		cs.read(sc)
		moved[i] = moved[i] || w.moved
	}
}
