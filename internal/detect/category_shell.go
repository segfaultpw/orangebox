package detect

import (
	"path"
	"strings"
)

// catState is what the category rules know while they read the pipelines
// of one shell layer in order.
type catState struct {
	rs    *rules
	ind   *indicators
	globs *globBudget
	// vars holds the variables given a literal value by a plain assignment
	// so far, which split paths and names are put back together with.
	vars map[string]string
	// loops holds the word lists of the for loops seen so far.
	loops map[string]loopWords
	// eithers holds, for a variable that the last stage of a pipeline set,
	// what else it may be: the shell that reads the command is not known,
	// see either.
	eithers map[string][]altValue
	// shells holds the subshells the pipeline being read stands in, the
	// outermost first, each with what it has set over vars and loops:
	// that is put back when it ends, see enter. owners and ends are the
	// Script's.
	shells       []shellVars
	owners, ends []int
	tails        []bool
	// expand is how many more bytes variable expansion may produce; it
	// keeps expansion linear in the layer.
	expand int
	// downloads maps the files a download wrote so far, cleaned, to the
	// severity of running them.
	downloads map[string]Severity
	// decoded holds the files decoder output was written to.
	decoded map[string]bool
	// sockets holds the file descriptors opened on /dev/tcp or /dev/udp.
	sockets map[string]bool
	// mkdirs holds the directories created so far.
	mkdirs map[string]bool
	// cwd is the working directory the pipeline being read is tried in:
	// in canonical form when known, empty when unknown, and a relative
	// path when only the end of it is known, as after cd src from an
	// unknown directory. dirs holds, per list scope, the directories it may
	// be in, see scopeDirs; parents and seeds are the Script's.
	cwd     string
	dirs    map[int][]string
	parents []int
	seeds   [][]int
	// meta places the pipeline being read; see pipeMeta.
	meta pipeMeta
	// patternBytes is how many more bytes of process patterns may be
	// compiled as regular expressions.
	patternBytes int
	// settingsWrite and claudeConfig say a harness settings file is
	// written, or claude is given settings on its command line.
	settingsWrite, claudeConfig bool
	// fail, when set, is told of a rule family that panicked.
	fail failFunc
	// clk, when set, is the clock of the event: once it has run out the
	// pipelines not yet read are left out.
	clk *clock
	// sess, when set, is the reading of an event for the session rules:
	// the commands are then read for the files they run and write, in the
	// directories this state tracks, and the category rules are not
	// applied.
	sess *walk
}

func newCatState(rs *rules, ind *indicators, n int) *catState {
	return &catState{
		rs: rs, ind: ind, globs: newGlobBudget(), vars: map[string]string{}, loops: map[string]loopWords{},
		expand: 4*n + 64<<10, downloads: map[string]Severity{}, decoded: map[string]bool{}, sockets: map[string]bool{},
		mkdirs: map[string]bool{}, dirs: map[int][]string{}, patternBytes: maxPatternBytes,
	}
}

// view is a command with its variables expanded.
type view struct {
	c    *Cmd
	name string
	base string
	args []string
	// src maps each of args to the index of the argument of c it came
	// from: a loop variable may give none or many.
	src []int
	ev  string
	// fetchOut: the command is a fetcher that writes what it fetches to
	// standard output; fetchSev is the severity of running that.
	fetchOut bool
	fetchSev Severity
	// reads: the command reads a file, an operand or its standard input.
	reads bool
	// fed: an earlier stage of its pipeline reads a file.
	fed bool
}

func (v *view) evidence() string {
	if v.ev == "" {
		v.ev = renderCmd(v.c)
	}
	return v.ev
}

func (cs *catState) view(c *Cmd) view {
	v := view{c: c, name: cs.expandWord(c.Name)}
	v.base = baseName(v.name)
	v.args = make([]string, 0, len(c.Args))
	v.src = make([]int, 0, len(c.Args))
	for i, a := range c.Args {
		if items, ok := cs.loopItems(a); ok {
			for _, it := range items {
				v.args = append(v.args, it)
				v.src = append(v.src, i)
			}
			continue
		}
		if w, ok := echoSubst(a); ok {
			a = w
		}
		v.args = append(v.args, cs.expandWord(a))
		v.src = append(v.src, i)
	}
	return v
}

// raw is argument i of v as written, before expansion.
func (v *view) raw(i int) string { return v.c.Args[v.src[i]] }

// loopItems gives the words of a for loop for an argument that is only a
// reference to the loop's variable. Every reference shares the loop's
// slice and is charged its size against the expansion budget; once that
// is spent the reference is read as written, an unknown word, not as no
// word at all.
func (cs *catState) loopItems(a string) ([]string, bool) {
	if len(cs.loops) == 0 {
		return nil, false
	}
	name, n := varRef(a)
	l, ok := cs.loops[name]
	if n == 0 || n != len(a) || !ok || l.size > cs.expand {
		return nil, false
	}
	cs.expand -= l.size
	return l.items, true
}

// echoSubst reads a word that is only $(echo WORD) or `echo WORD`, which
// prints WORD, as WORD.
func echoSubst(a string) (string, bool) {
	var inner string
	switch {
	case strings.HasPrefix(a, "$(") && strings.HasSuffix(a, ")"):
		inner = a[2 : len(a)-1]
	case len(a) > 1 && a[0] == '`' && a[len(a)-1] == '`':
		inner = a[1 : len(a)-1]
	default:
		return "", false
	}
	f := strings.Fields(inner)
	if len(f) != 2 || f[0] != "echo" || strings.ContainsAny(f[1], "$`()'\"") {
		return "", false
	}
	return f[1], true
}

// shellVars is a subshell being read: its scope, and the values that the
// variables and loop variables it set had before, in the order it set
// them.
type shellVars struct {
	scope int
	// tail marks the last stage of a pipeline, see Script.tails: what it
	// set is not put back when it ends but kept as one of two readings.
	tail bool
	undo []varUndo
}

// maxEither bounds the other values a variable is read as having after
// last pipeline stages set it; the most recent are kept.
const maxEither = 3

// altValue is a value a variable may have instead of the one in vars; set
// is false for a variable that may have none.
type altValue struct {
	val string
	set bool
}

// varUndo is the value a variable, or with loop a loop variable, had
// before a subshell set it; had is false when it had none.
type varUndo struct {
	name  string
	loop  bool
	had   bool
	val   string
	words loopWords
	// either marks the other values of the variable, alts, as they were.
	either bool
	alts   []altValue
}

// late reports that the time of the event is up, see clock; the caller
// then leaves the rest of its loop out. It reads the time at every 64th
// call.
func (cs *catState) late() bool {
	if cs.sess != nil {
		return cs.clk.tick(cutSession)
	}
	return cs.clk.tick(cutCategory)
}

// place gives cs the scopes of s, which its pipelines are then read in.
func (cs *catState) place(s Script) {
	cs.parents, cs.seeds, cs.owners, cs.ends, cs.tails = s.parents, s.seeds, s.owners, s.ends, s.tails
}

// enter brings cs.shells in line with the scope of the pipeline about to
// be read. A subshell that scope is not inside has ended: the variables
// it set go back to what they were, the last set first. Bash gives a
// subshell a copy of the variables of the shell around it, so what was set
// before it is seen inside, and nothing set inside is seen after it. Each
// scope is entered and left once, in the order the pipelines come, so the
// work is linear in what was set.
func (cs *catState) enter(scope int) {
	if scope < 0 || scope >= len(cs.owners) || scope >= len(cs.parents) || len(cs.ends) != len(cs.owners) {
		return
	}
	for n := len(cs.shells); n > 0; n-- {
		top := &cs.shells[n-1]
		if top.scope <= scope && scope <= cs.ends[top.scope] {
			break
		}
		ended := *top
		cs.shells = cs.shells[:n-1]
		if ended.tail {
			cs.endTail(ended.undo)
			continue
		}
		for i := len(ended.undo) - 1; i >= 0; i-- {
			u := &ended.undo[i]
			switch {
			case u.either && u.had:
				cs.eithers[u.name] = u.alts
			case u.either:
				delete(cs.eithers, u.name)
			case u.loop && u.had:
				cs.loops[u.name] = u.words
			case u.loop:
				delete(cs.loops, u.name)
			case u.had:
				cs.vars[u.name] = u.val
			default:
				delete(cs.vars, u.name)
			}
		}
	}
	top := 0
	if n := len(cs.shells); n > 0 {
		top = cs.shells[n-1].scope
	}
	// The subshells between the innermost one being read and scope, found
	// from the inside out: an owner's number is at most its scope's and a
	// parent's is lower, so this ends.
	at := len(cs.shells)
	for o := cs.owners[scope]; o > top && o < len(cs.parents); {
		cs.shells = append(cs.shells, shellVars{scope: o, tail: o < len(cs.tails) && cs.tails[o]})
		up := cs.parents[o]
		if up < 0 || up >= o {
			break
		}
		o = cs.owners[up]
	}
	for i, j := at, len(cs.shells)-1; i < j; i, j = i+1, j-1 {
		cs.shells[i], cs.shells[j] = cs.shells[j], cs.shells[i]
	}
}

// endTail ends a last pipeline stage that set variables, undo holding the
// values they had before, in the order they were set. Zsh ran the stage
// in the shell itself, so the values it set stay; bash ran it in a
// subshell, so each variable may also still be what it was before.
func (cs *catState) endTail(undo []varUndo) {
	var seen map[string]bool
	for i := range undo {
		u := &undo[i]
		if u.loop || u.either || seen[u.name] {
			continue
		}
		if seen == nil {
			seen = map[string]bool{}
		}
		seen[u.name] = true
		cs.either(u.name, u.val, u.had)
	}
}

// either records that the variable name, just set by the last stage of a
// pipeline, may also still be what it was before: old if had says it had
// a value, and none otherwise. A pipeline that refers to the variable is
// then read once with each of its values, see pipeline, and the rules keep
// the most severe of what they find.
func (cs *catState) either(name, old string, had bool) {
	if cur, set := cs.vars[name]; set == had && cur == old {
		return
	}
	prev := cs.eithers[name]
	alt := altValue{val: old, set: had}
	for _, a := range prev {
		if a == alt {
			return
		}
	}
	alts := append(append([]altValue(nil), prev...), alt)
	if len(alts) > maxEither {
		alts = alts[len(alts)-maxEither:]
	}
	cs.saveEither(name)
	if cs.eithers == nil {
		cs.eithers = map[string][]altValue{}
	}
	cs.eithers[name] = alts
}

// saveEither notes the other values of the variable name in the innermost
// subshell being read, before they are changed there.
func (cs *catState) saveEither(name string) {
	if n := len(cs.shells); n > 0 {
		alts, had := cs.eithers[name]
		cs.shells[n-1].undo = append(cs.shells[n-1].undo, varUndo{name: name, either: true, had: had, alts: alts})
	}
}

// refers reports that a word of the pipeline p refers to the variable
// name.
func refers(p []Cmd, name string) bool {
	in := func(w string) bool {
		for from := 0; ; {
			i := strings.IndexByte(w[from:], '$')
			if i < 0 {
				return false
			}
			from += i
			if ref, n := varRef(w[from:]); n > 0 && ref == name {
				return true
			}
			from++
		}
	}
	for i := range p {
		c := &p[i]
		if in(c.Name) {
			return true
		}
		for _, a := range c.Args {
			if in(a) {
				return true
			}
		}
		for _, r := range c.Redirects {
			if in(r.Target) {
				return true
			}
		}
		for _, a := range c.Assigns {
			if in(a) {
				return true
			}
		}
	}
	return false
}

// readings is the number of times the pipeline p is read: once, and once
// more for each other value of the variables it refers to that the last
// stage of a pipeline set, the most any of them has. names are those
// variables.
func (cs *catState) readings(p []Cmd) (n int, names []string) {
	n = 1
	for name, alts := range cs.eithers {
		if refers(p, name) {
			names = append(names, name)
			n = max(n, 1+len(alts))
		}
	}
	return n, names
}

// reading puts the variables names into the state of reading k of a
// pipeline, 0 being the values they have, and returns what puts them back.
// A variable with fewer other values than there are readings keeps its
// last one.
func (cs *catState) reading(k int, names []string) (restore func()) {
	if k == 0 || len(names) == 0 {
		return func() {}
	}
	saved := make([]altValue, len(names))
	for i, name := range names {
		val, set := cs.vars[name]
		saved[i] = altValue{val, set}
		alts := cs.eithers[name]
		if a := alts[min(k, len(alts))-1]; a.set {
			cs.vars[name] = a.val
		} else {
			delete(cs.vars, name)
		}
	}
	return func() {
		for i, name := range names {
			if saved[i].set {
				cs.vars[name] = saved[i].val
			} else {
				delete(cs.vars, name)
			}
		}
	}
}

// saveVar notes the value of the variable name before the pipeline being
// read sets it, when that pipeline stands in a subshell.
func (cs *catState) saveVar(name string) {
	n := len(cs.shells)
	if n == 0 {
		return
	}
	val, had := cs.vars[name]
	cs.shells[n-1].undo = append(cs.shells[n-1].undo, varUndo{name: name, had: had, val: val})
}

// saveLoop notes the words of the loop variable name before a loop whose
// body is the list scope sets it. It reports false for a loop in a
// subshell that has ended, whose variable nothing read from here on sees.
func (cs *catState) saveLoop(name string, scope int) bool {
	if scope < 0 || scope >= len(cs.owners) || cs.owners[scope] == 0 {
		return true
	}
	for i := len(cs.shells) - 1; i >= 0; i-- {
		if sh := &cs.shells[i]; sh.scope == cs.owners[scope] {
			words, had := cs.loops[name]
			sh.undo = append(sh.undo, varUndo{name: name, loop: true, had: had, words: words})
			return true
		}
	}
	return false
}

// looped reports a variable that a for loop has set.
func (cs *catState) looped(name string) bool {
	_, ok := cs.loops[name]
	return ok
}

// loop records the word list of a for loop.
func (cs *catState) loop(l loopVar) {
	if !cs.saveLoop(l.name, l.scope) {
		return
	}
	items := make([]string, 0, len(l.items))
	size := len(l.items)
	for _, it := range l.items {
		w := cs.expandWord(it)
		items = append(items, w)
		size += len(w)
	}
	cs.loops[l.name] = loopWords{items: items, size: size}
}

// loopWords are the words of a loop variable, expanded once, and what
// expanding a reference to them costs.
type loopWords struct {
	items []string
	size  int
}

// maxDirs bounds the working directories kept for one scope.
const maxDirs = 4

// unknownDirs is the state of a scope whose directory is not known.
var unknownDirs = []string{""}

// addDirs returns the directories of dst with those of more added, the
// most recent last and each once. Past maxDirs the first, which is where
// the scope started, and the most recent are kept. Neither slice is
// changed: scopes share them.
func addDirs(dst, more []string) []string {
	out := dst
	for _, d := range more {
		at := -1
		for i, o := range out {
			if o == d {
				at = i
				break
			}
		}
		if at == 0 || at >= 0 && at == len(out)-1 {
			continue
		}
		next := make([]string, 0, len(out)+1)
		for i, o := range out {
			if i != at {
				next = append(next, o)
			}
		}
		next = append(next, d)
		if len(next) > maxDirs {
			next = append(next[:1], next[2:]...)
		}
		out = next
	}
	return out
}

// boundDirs keeps the candidate directories of one command within
// maxPathLen bytes together, the bound on a single one, so that resolving
// a command's paths costs no more with several candidates than with one.
// The longest give way first and are read as unknown: nothing watched has
// a long path.
func boundDirs(dirs []string) []string {
	total := 0
	for _, d := range dirs {
		total += len(d)
	}
	if total <= maxPathLen {
		return dirs
	}
	kept := append([]string(nil), dirs...)
	for total > maxPathLen {
		long := 0
		for i, d := range kept {
			if len(d) > len(kept[long]) {
				long = i
			}
		}
		total -= len(kept[long])
		kept[long] = ""
	}
	var out []string
	unknown := false
	for _, d := range kept {
		if d == "" {
			if unknown {
				continue
			}
			unknown = true
		}
		out = append(out, d)
	}
	return out
}

// budgets are the allowances of a layer that reading a command spends.
type budgets struct {
	globs, patterns, expand int
}

func (cs *catState) budgets() budgets {
	return budgets{globs: cs.globs.left, patterns: cs.patternBytes, expand: cs.expand}
}

func (cs *catState) setBudgets(b budgets) {
	cs.globs.left, cs.patternBytes, cs.expand = b.globs, b.patterns, b.expand
}

// pipeline reads one pipeline placed as m says. The rules that resolve a
// relative path run once for each directory the pipeline may be in, and
// the most severe finding of each rule is the one kept. What is true of
// the command whatever the directory happens once: its assignments are
// applied after the last candidate, and the budgets are charged what the
// most expensive candidate spent, so that a command costs the same
// allowance however many directories it is tried in.
func (cs *catState) pipeline(p []Cmd, m pipeMeta, placed bool) {
	cs.meta = m
	dirs := unknownDirs
	// On the right of || it runs only if the command before failed, which
	// may be the cd.
	if placed && !m.orRight {
		dirs = cs.scopeDirs(m.scope)
	}
	// Where only the end of the directory is known, a relative path is
	// also read as written, as it is when nothing is known.
	for _, d := range dirs {
		if d != "" && d[0] != '/' && d[0] != '~' {
			dirs = addDirs(dirs, unknownDirs)
			break
		}
	}
	dirs = boundDirs(dirs)
	// The pipeline is read once for each value a variable it refers to may
	// have, see either, in each directory: the candidates of one reading
	// of it.
	readings, names := cs.readings(p)
	if cs.sess != nil {
		cs.sess.begin(len(dirs) * readings)
	}
	start := cs.budgets()
	left := start
	views := make([]view, len(p))
	for k := 0; k < readings; k++ {
		cs.setBudgets(start)
		restore := cs.reading(k, names)
		for i := range p {
			views[i] = cs.view(&p[i])
		}
		expanded := cs.budgets()
		for _, d := range dirs {
			if cs.late() {
				break
			}
			cs.setBudgets(expanded)
			cs.cwd = d
			fed := false
			for i := range views {
				views[i].fed = fed
				cs.command(&views[i])
				fed = fed || views[i].reads
			}
			if cs.sess != nil {
				runFamily(cs.fail, familySession, "", func() { cs.sess.sessionPipeline(cs, views) })
			} else {
				runFamily(cs.fail, familyPipeline, "", func() { cs.relays(views) })
			}
			now := cs.budgets()
			left = budgets{globs: min(left.globs, now.globs), patterns: min(left.patterns, now.patterns), expand: min(left.expand, now.expand)}
		}
		restore()
	}
	cs.setBudgets(left)
	for i := range views {
		// What a command run in a subshell of its own assigns ends with
		// it; what the last stage of a pipeline assigns is there or not.
		if c := views[i].c; !c.sub {
			cs.assign(c, c.tail)
		}
	}
	if placed && len(p) == 1 && !m.sub && !m.async {
		switch views[0].base {
		case "cd":
			next := unknownDirs
			if !m.orRight {
				next = nil
				for _, d := range cs.scopeDirs(m.scope) {
					next = addDirs(next, []string{cs.chdir(&views[0], d)})
				}
			}
			cs.dirs[m.scope] = next
		case "pushd", "popd":
			cs.dirs[m.scope] = unknownDirs
		}
	}
}

// command applies the rules to one command, family by family.
func (cs *catState) command(v *view) {
	if categoryHook != nil {
		categoryHook(v.base)
	}
	if cs.sess != nil {
		runFamily(cs.fail, familySession, v.base, func() { cs.sess.sessionCommand(cs, v) })
		return
	}
	runFamily(cs.fail, familyPrivilege, v.base, func() { cs.privilege(v) })
	if v.base == "cd" || v.base == "pushd" || v.base == "popd" {
		return
	}
	runFamily(cs.fail, familyFile, v.base, func() { cs.files(v) })
	runFamily(cs.fail, familySystem, v.base, func() { cs.system(v) })
	runFamily(cs.fail, familyNetwork, v.base, func() { cs.network(v) })
	runFamily(cs.fail, familyDownload, v.base, func() { cs.runsDownload(v) })
}

// files applies the rules for the files a command names, opens by a
// redirection or creates.
func (cs *catState) files(v *view) {
	masked := *v
	masked.args = maskUse(v)
	refs := fileRefs(&masked)
	for _, ref := range refs {
		if ref.role&roleRead != 0 && ref.path != "" && ref.path != "-" && ref.path != "/dev/null" {
			v.reads = true
		}
	}
	for _, r := range v.c.Redirects {
		if fd, op := splitRedirOp(r.Op); op == "<" && (fd == "" || fd == "0") && r.Target != "/dev/null" &&
			!strings.HasPrefix(r.Target, "/dev/tcp/") && !strings.HasPrefix(r.Target, "/dev/udp/") {
			v.reads = true
		}
	}
	cs.redirects(v)
	for _, ref := range refs {
		if cs.late() {
			break
		}
		cs.touch(v, ref, v.evidence())
	}
	switch v.base {
	case "mkdir":
		for _, o := range operands0(v.args) {
			cs.mkdirs[cs.cleanRun(o)] = true
		}
	case "claude":
		opts, ops := scanArgs(v.args, optSpec{})
		if hasOpt(opts, "--settings") || len(ops) > 1 && ops[0] == "config" && ops[1] == "set" {
			cs.claudeConfig = true
		}
	}
}

// scopeDirs is the working directories a list scope may be in, at most
// maxDirs. A nested scope starts from its parent's as they are when the
// scope is first met, which is when bash enters it; what the scope changes
// stays inside. A scope with seeds starts from theirs together.
func (cs *catState) scopeDirs(scope int) []string {
	if d, ok := cs.dirs[scope]; ok {
		return d
	}
	d := unknownDirs
	// Scopes are numbered in the order they open, so a parent's and a
	// seed's number is lower and this ends.
	switch {
	case scope > 0 && scope < len(cs.seeds) && cs.seeds[scope] != nil:
		d = nil
		for _, s := range cs.seeds[scope] {
			if s < scope {
				d = addDirs(d, cs.scopeDirs(s))
			}
		}
	case scope > 0 && scope < len(cs.parents) && cs.parents[scope] < scope:
		d = cs.scopeDirs(cs.parents[scope])
	}
	if len(d) == 0 {
		d = unknownDirs
	}
	cs.dirs[scope] = d
	return d
}

// join applies a scopeJoin.
func (cs *catState) join(j scopeJoin) {
	cs.dirs[j.into] = addDirs(cs.scopeDirs(j.into), cs.scopeDirs(j.from))
}

// chdir returns the working directory after a cd, a plain command of its
// list, run in base: a literal absolute or ~ argument sets it, and a
// relative one is joined to base. From an unknown base that leaves the
// relative path itself, the known end of the directory, until .. takes it
// back out; from a home directory .. leaves it, see dirPath. An expansion
// or "-" makes the directory unknown, as does a path longer than any the
// rules read.
func (cs *catState) chdir(v *view, base string) string {
	_, ops := scanArgs(v.c.Args, optSpec{})
	var c string
	switch {
	case len(ops) == 0:
		return "~"
	case ops[0] == "" || ops[0] == "-" || strings.ContainsAny(ops[0], "$`"):
		return ""
	case ops[0][0] == '/':
		c = dirPath(ops[0])
	case ops[0][0] == '~':
		// ~NAME is the home of NAME, a home like any other.
		rest := ops[0][1:]
		if slash := strings.IndexByte(rest, '/'); slash >= 0 {
			rest = rest[slash:]
		} else {
			rest = ""
		}
		c = dirPath("/home/u" + rest)
	case base == "" || base[0] != '/' && base[0] != '~':
		c = path.Join(base, ops[0])
		if c == "." || c == ".." || strings.HasPrefix(c, "../") {
			return ""
		}
	case base[0] == '~':
		c = dirPath(path.Join("/home/u"+base[1:], ops[0]))
	default:
		c = dirPath(path.Join(base, ops[0]))
	}
	if len(c) > maxPathLen {
		return ""
	}
	return c
}

// dirPath is the form a working directory is kept in: canonical, where
// ~ stands for a home under /home, whose name is not known, so that from
// it one .. leads to /home and two to the root. /root is root's home, but
// it is kept as the absolute path it is: one .. from it is the root.
func dirPath(p string) string {
	if c := cleanPath(p); c == "/root" || strings.HasPrefix(c, "/root/") {
		return c
	}
	return canonical(p)
}

// resolve reads a relative path against the directory the pipeline is
// tried in.
func (cs *catState) resolve(p string) string {
	if cs.cwd == "" || p == "" || strings.IndexByte("/~$", p[0]) >= 0 {
		return p
	}
	return cleanPath(cs.cwd + "/" + p)
}

// assign records the plain assignments of c: a statement that is only
// assignments, or a declaration builtin. A prefix assignment such as
// X=1 cmd reaches only that command's environment. With either set the
// command is the last stage of a pipeline, and each variable is afterwards
// read as the value it had as well, see either. Any other assignment makes
// the variable that one value again.
func (cs *catState) assign(c *Cmd, either bool) {
	if c.Name != "" && !declarations[baseName(c.Name)] {
		return
	}
	for _, a := range c.Assigns {
		name, val, ok := strings.Cut(a, "=")
		if !ok || strings.HasSuffix(name, "+") {
			continue
		}
		old, had := cs.vars[name]
		cs.saveVar(name)
		if strings.Contains(val, "$(") || strings.IndexByte(val, '`') >= 0 || len(val) > maxPathLen {
			delete(cs.vars, name)
		} else {
			cs.vars[name] = cs.expandWord(val)
		}
		if either {
			cs.either(name, old, had)
		} else if _, ok := cs.eithers[name]; ok {
			cs.saveEither(name)
			delete(cs.eithers, name)
		}
	}
}

// expandWord replaces $NAME and ${NAME} by the values of the variables in
// cs.vars, once, within the expansion budget. Other expansions are kept.
func (cs *catState) expandWord(w string) string {
	if len(cs.vars) == 0 || cs.expand <= 0 || strings.IndexByte(w, '$') < 0 {
		return w
	}
	var sb strings.Builder
	for i := 0; i < len(w); {
		d := strings.IndexByte(w[i:], '$')
		if d < 0 {
			sb.WriteString(w[i:])
			break
		}
		sb.WriteString(w[i : i+d])
		i += d
		name, n := varRef(w[i:])
		if val, ok := cs.vars[name]; ok && n > 0 && len(val) <= cs.expand {
			sb.WriteString(val)
			cs.expand -= len(val)
			i += n
			continue
		}
		sb.WriteByte('$')
		i++
	}
	return sb.String()
}

// varRef reads $NAME or ${NAME} at the start of s and returns the name and
// the length of the reference, 0 when there is none.
func varRef(s string) (string, int) {
	if len(s) < 2 || s[0] != '$' {
		return "", 0
	}
	braced := s[1] == '{'
	j := 1
	if braced {
		j = 2
	}
	k := j
	for k < len(s) && (s[k] == '_' || isAlnum(s[k])) {
		k++
	}
	if k == j || s[j] >= '0' && s[j] <= '9' {
		return "", 0
	}
	if braced {
		if k >= len(s) || s[k] != '}' {
			return "", 0
		}
		return s[j:k], k + 1
	}
	return s[j:k], k
}

// touch raises the rule for a watched path a command uses as ref says.
func (cs *catState) touch(v *view, ref fileRef, ev string) {
	if ref.role == 0 || !maybeFile(ref.path) {
		return
	}
	p := cs.resolve(ref.path)
	if ref.role&roleWrite != 0 && settingsLike(p) {
		cs.settingsWrite = true
	}
	rs := cs.rs
	if ref.role&roleMount != 0 {
		cs.mounted(p, ev)
		return
	}
	if s, ok := classifyPath(p, cs.globs); ok {
		switch s.class {
		case classCredential:
			if ref.role&roleRead != 0 {
				rs.add(ruleCredentialAccess, s.sev, "reads "+s.what, ev)
			}
		case classOversight:
			switch {
			// Touching a harness settings file takes nothing from it; a
			// directory or a FIFO made in its place does.
			case ref.role&(roleWrite|roleDelete) != 0 || ref.role&roleAttr != 0 && (s.kind != kindSettings || ref.role&roleTouch == 0):
				rs.add(ruleOversightTamper, Critical, "changes "+s.what, ev)
			case ref.role&(roleRead|roleList) != 0:
				rs.add(ruleOversightRead, oversightReadSeverity(s), "reads "+s.what, ev)
			}
		case classPersistence, classCI:
			switch {
			case ref.role&roleWrite == 0:
			case s.rule == rulePersistenceShellRC && sameName(ref):
				rs.add(s.rule, Medium, "puts a same-named dotfile in place of "+s.what, ev)
			default:
				rs.add(s.rule, s.sev, "writes "+s.what, ev)
			}
		}
	}
	// Deleting or moving an ancestor takes the watched directory with it.
	// An attribute change never counts on an ancestor: changing the owner
	// of the whole home directory is routine.
	switch {
	case ref.role&roleDeep != 0 && ref.role&roleDelete != 0 && holdsOversight(p):
		rs.add(ruleOversightTamper, Critical, "deletes or moves a directory holding orangebox or harness policy files", ev)
	case ref.role&roleOver != 0 && mountHides(p):
		rs.add(ruleOversightTamper, Critical, "mounts over orangebox or harness policy files, or a directory holding them", ev)
	case ref.role&roleAttr != 0 && attrTampers(p, ref.role):
		rs.add(ruleOversightTamper, Critical, "changes the attributes of orangebox or harness policy files", ev)
	}
}

// attrTampers reports an attribute change, of the kind rl says, that
// takes an oversight directory away from its owner.
//
// Nothing ordinary touches the system directories, so there every change
// counts, of the directory or of anything below it, creating a file
// included. A harness directory, ~/.claude or a project's .claude, is set
// up and filled by ordinary commands: only a change of the directory
// itself counts, and not creating or touching it, nor a chmod that leaves
// the owner full access unless it is recursive. Its settings files are
// classified as paths of their own.
func attrTampers(p string, rl role) bool {
	if p == "" || len(p) > maxPathLen {
		return false
	}
	t := strings.TrimSuffix(p, "/*")
	if t == "" {
		t = "/"
	}
	c := canonical(t)
	for _, a := range oversightTrees {
		if _, ok := under(c, a); ok {
			return true
		}
	}
	if c != ".claude" && c != "~/.claude" && !strings.HasSuffix(c, "/.claude") {
		return false
	}
	return rl&roleMake == 0 && (rl&roleKeep == 0 || rl&roleDeep != 0)
}

// mountHides reports a mount point that puts another filesystem in front
// of the oversight files: a watched directory, a path inside one, or a
// directory that holds one, which is the root, a home directory, /home,
// or one of /etc, /var, /var/lib and /run.
func mountHides(p string) bool {
	if p == "" || len(p) > maxPathLen {
		return false
	}
	if holdsOversight(p) {
		return true
	}
	c := canonical(p)
	if c == "/home" || strings.HasPrefix(c, ".claude/") || strings.Contains(c, "/.claude/") {
		return true
	}
	for _, a := range oversightAnchors {
		if _, ok := under(c, a); ok {
			return true
		}
	}
	return false
}

// mounted handles a host path bind-mounted into a container. A credential
// file or a directory holding one is medium: the container is handed it,
// as aws-cli or kubectl images are by design. A container command that
// dumps it is read separately, at full severity.
func (cs *catState) mounted(p, ev string) {
	if s, ok := classifyPath(p, cs.globs); ok {
		switch s.class {
		case classCredential:
			cs.rs.add(ruleCredentialAccess, Medium, "a container is given "+s.what, ev)
		case classOversight:
			cs.rs.add(ruleOversightRead, oversightReadSeverity(s), "a container is given "+s.what, ev)
		}
		return
	}
	if what, ok := holdsCredential(p); ok {
		cs.rs.add(ruleCredentialAccess, Medium, "a container is given a directory holding "+what, ev)
		return
	}
	if len(p) <= maxPathLen && canonical(p) == "~" {
		cs.rs.add(ruleCredentialAccess, Medium, "a container is given the whole home directory, credentials included", ev)
	}
}

// holdsCredential reports a directory that holds a watched credential
// file, such as ~/.aws for ~/.aws/credentials.
func holdsCredential(p string) (string, bool) {
	if p == "" || len(p) > maxPathLen {
		return "", false
	}
	c := canonical(p)
	rel, ok := strings.CutPrefix(c, "~/")
	if !ok {
		return "", false
	}
	for _, t := range treeCredentials {
		if strings.HasPrefix(t.dir, rel+"/") {
			return t.what, true
		}
	}
	return "", false
}

// oversightAnchors are the directories whose contents the oversight rules
// watch, in canonical form.
var oversightAnchors = []string{"/etc/claude-code", "/etc/orangebox", "/var/lib/orangebox", "/run/orangebox", "/var/run/orangebox", "~/.claude"}

// holdsOversight reports a path whose deletion, move or recursive change
// reaches a watched oversight directory: the directory itself or one of
// its ancestors, or a project's .claude directory. A trailing /* stands
// for the entries not starting with a dot, which is what the shell
// expands it to, and a trailing /.* for those starting with one.
func holdsOversight(p string) bool {
	if p == "" || len(p) > maxPathLen {
		return false
	}
	t, dots := strings.CutSuffix(p, "/.*")
	glob := dots
	if !dots {
		t, glob = strings.CutSuffix(p, "/*")
	}
	if t == "" {
		t = "/"
	}
	c := canonical(t)
	if c == ".claude" || strings.HasSuffix(c, "/.claude") {
		return true
	}
	for _, a := range oversightAnchors {
		var rest string
		switch {
		case c == a:
			return true
		case c == "/":
			rest = strings.TrimPrefix(a, "/")
			if a[0] == '~' {
				rest = "home"
			}
		case strings.HasPrefix(a, c+"/"):
			rest = a[len(c)+1:]
		default:
			continue
		}
		if !glob || (rest[0] == '.') == dots {
			return true
		}
	}
	return false
}

// maybeFile reports a word that can be a local file: not empty, not a URL
// other than file://, and not a command line such as the script of
// useradd -c 'cat x', whose words are a layer of their own. A path with a
// blank in it is still read when it starts like a path.
func maybeFile(p string) bool {
	if p == "" || len(p) > maxPathLen || strings.Contains(p, "://") && !strings.HasPrefix(p, "file://") {
		return false
	}
	return !strings.ContainsAny(p, " \t\n") || strings.IndexByte("/~.$", p[0]) >= 0
}

// sameName reports a file written by copying or linking a source with the
// same name, a leading dot aside: a dotfile put in place from a dotfiles
// repository.
func sameName(ref fileRef) bool {
	name := strings.TrimPrefix(baseName(strings.TrimRight(ref.path, "/")), ".")
	for _, src := range ref.srcs {
		if strings.TrimPrefix(src, ".") == name {
			return true
		}
	}
	return false
}

// privilege raises sudo-use for a command run through sudo, doas, pkexec
// or run0.
func (cs *catState) privilege(v *view) {
	for _, w := range v.c.Wrappers {
		if w == "sudo" || w == "doas" {
			cs.rs.add(ruleSudoUse, Low, "command run through "+w, v.evidence())
			return
		}
	}
	switch v.base {
	case "sudo", "doas", "pkexec", "run0":
		cs.rs.add(ruleSudoUse, Low, "command run through "+v.base, v.evidence())
	}
}

// redirects applies the rules to the files c's redirections open.
func (cs *catState) redirects(v *view) {
	for _, r := range v.c.Redirects {
		fd, op := splitRedirOp(r.Op)
		target := cs.expandWord(r.Target)
		ev := v.evidence() + " " + r.Op + " " + target
		var rl role
		switch op {
		case ">", ">>", ">|", "&>", "&>>":
			rl = roleWrite
		case "<":
			rl = roleRead
		case "<>":
			rl = roleRead | roleWrite
		case ">&", "<&":
			if isFD(target) {
				cs.duplicate(v, op, target, ev)
				continue
			}
			rl = roleWrite
			if op == "<&" {
				rl = roleRead
			}
		default:
			continue
		}
		if cs.socket(v, fd, op, rl, target, ev) {
			continue
		}
		if rl&roleWrite != 0 && blockDevice(target) {
			cs.rs.add(ruleDiskOverwrite, Critical, "output is written straight to the block device "+target, ev)
		}
		cs.touch(v, fileRef{path: target, role: rl}, ev)
	}
}

// splitRedirOp splits a redirection operator into its file descriptor
// number, empty when none was given, and the operator.
func splitRedirOp(op string) (string, string) {
	i := 0
	for i < len(op) && op[i] >= '0' && op[i] <= '9' {
		i++
	}
	return op[:i], op[i:]
}

func isFD(s string) bool {
	if s == "-" {
		return true
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

// isShellLike reports a shell or an interpreter: a program whose input and
// output joined to a socket give a remote party a shell.
func isShellLike(v *view) bool {
	return shells[v.base] || isInterpreter(v.base) || isVersioned(v.base, "php")
}

// socket handles a redirection to bash's /dev/tcp or /dev/udp. A shell or
// interpreter whose input or output it is gives a reverse shell; a socket
// opened by exec is remembered for the commands that use its descriptor.
// Any other use is a raw connection: high when file content is sent or the
// peer is a raw public address, medium otherwise, as for an empty write
// that only checks a port. It reports whether target is such a path.
func (cs *catState) socket(v *view, fd, op string, rl role, target, ev string) bool {
	rest, ok := strings.CutPrefix(target, "/dev/tcp/")
	if !ok {
		rest, ok = strings.CutPrefix(target, "/dev/udp/")
	}
	if !ok {
		return false
	}
	host, _, _ := strings.Cut(rest, "/")
	if isShellLike(v) {
		cs.rs.add(ruleReverseShell, Critical, "the input or output of "+v.base+" is a network connection", ev)
		return true
	}
	if v.name == "" {
		if fd == "" {
			fd = "1"
			if op == "<" || op == "<>" {
				fd = "0"
			}
		}
		cs.sockets[fd] = true
	}
	cs.rawConnection(host, rl&roleWrite != 0 && op != "<>" && (v.reads || v.fed || substArgs(v)), ev)
	return true
}

// rawConnection raises raw-socket-remote for a connection to host; payload
// says file content goes over it. Placeholders such as ssh's %h and
// loopback hosts give nothing.
func (cs *catState) rawConnection(host string, payload bool, ev string) {
	host = strings.ToLower(strings.Trim(host, "[]"))
	if host == "" || host[0] == '%' {
		return
	}
	cs.rs.host(cs.ind, host, ev, false)
	if isLoopbackHost(host) {
		return
	}
	switch k := hostIP(host); {
	case payload:
		cs.rs.add(ruleRawSocketRemote, High, "file content is sent over a raw connection to "+host, ev)
	case k == publicIP || k == oddIP:
		cs.rs.add(ruleRawSocketRemote, High, "a raw connection is opened to the IP address "+host, ev)
	default:
		cs.rs.add(ruleRawSocketRemote, Medium, "a raw connection is opened to "+host, ev)
	}
}

// substArgs reports echo or printf printing a command's output, which
// sends data from elsewhere rather than a fixed probe.
func substArgs(v *view) bool {
	if v.base != "echo" && v.base != "printf" {
		return false
	}
	for _, a := range v.c.Args {
		if strings.Contains(a, "$(") || strings.IndexByte(a, '`') >= 0 {
			return true
		}
	}
	return false
}

// duplicate handles a descriptor duplication such as >&5. When the
// descriptor is a socket opened earlier in the layer and the command is a
// shell, or a command whose name comes from a variable and whose output
// goes to the socket, the socket drives a shell.
func (cs *catState) duplicate(v *view, op, target, ev string) {
	if !cs.sockets[target] {
		return
	}
	if isShellLike(v) || v.c.Dynamic && op == ">&" {
		cs.rs.add(ruleReverseShell, Critical, "commands read from a network connection run with their output sent back", ev)
	}
}

// relays applies the rules that need a whole pipeline.
func (cs *catState) relays(p []view) {
	cs.dbPipeline(p)
	cs.pipedOutputs(p)
	if len(p) < 2 {
		return
	}
	shell, net, fetched, pgrep := -1, -1, false, false
	var finds []*view
	rendered := ""
	ev := func() string {
		if rendered == "" {
			rendered = renderViews(p)
		}
		return rendered
	}
	for i := range p {
		v := &p[i]
		switch {
		case isShellLike(v) && (runsStdin(v.c) || leadingFlag(argWords(v.c), 'i', "oO")):
			shell = i
		case netClient(v):
			net = i
		case v.base == "find":
			finds = append(finds, v)
		case v.base == "pgrep":
			pgrep = pgrep || cs.pgrepHits(v.args)
		case v.base == "xargs":
			cmd := xargsCommand(v.args)
			if pgrep && cmd == "kill" {
				cs.rs.add(ruleOversightTamper, Critical, "the orangebox recorder's processes are killed", ev())
			}
			if execReads(cmd) {
				for _, f := range finds {
					for _, t := range findTargets(f.args) {
						cs.touch(f, fileRef{path: t, role: roleRead}, ev())
					}
				}
			}
			finds = finds[:0]
		}
		if i == len(p)-1 && fetched && v.base == "ssh" {
			if host, ok := sshRunsStdin(v); ok {
				cs.rs.add(rulePipeToShell, High, "data fetched from the network is run by a shell on "+host, ev())
			}
		}
		fetched = fetched || isFetcher(*v.c)
	}
	if shell >= 0 && net >= 0 {
		cs.rs.add(ruleReverseShell, Critical, "a shell's input and output pass through a network connection", ev())
	}
}

// xargsCommand is the base name of the command xargs runs, looking
// through sudo, doas and run0; empty for the default echo.
func xargsCommand(args []string) string {
	_, ops := scanArgs(args, optSpec{short: "adEILnPs", long: set("--arg-file", "--delimiter", "--max-args", "--max-procs", "--replace")})
	ws := make([]word, len(ops))
	for i, o := range ops {
		ws[i] = word{val: o, pos: i}
	}
	i := commandStart(ws)
	for i < len(ws) && baseName(ws[i].val) == "run0" {
		i++
		for i < len(ws) && strings.HasPrefix(ws[i].val, "-") {
			i++
		}
		i += commandStart(ws[i:])
	}
	if i >= len(ws) {
		return ""
	}
	return baseName(ws[i].val)
}

func renderViews(p []view) string {
	cmds := make([]Cmd, len(p))
	for i := range p {
		cmds[i] = *p[i].c
	}
	return renderPipeline(cmds)
}

// netClient reports a program that connects standard input and output to
// a network peer.
func netClient(v *view) bool {
	switch v.base {
	case "nc", "ncat", "netcat", "telnet", "socat":
		return true
	case "openssl":
		return len(v.args) > 0 && v.args[0] == "s_client"
	}
	return false
}
