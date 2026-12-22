package detect

import (
	"path"
	"strings"
	"time"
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
	// bash and bashLoops hold the variables and loop variables that have
	// two values, because the shell that reads the command is not known:
	// bash runs the last stage of a pipeline in a subshell and zsh in the
	// shell itself. vars and loops hold what they are in zsh, these what
	// they are in bash; a variable that is the same in both is in neither.
	// A pipeline that refers to one is read once as each shell reads it,
	// see readings.
	bash      map[string]altValue
	bashLoops map[string]loopAlt
	// feeds and docs are the Script's, and fedLines counts the lines read
	// took from each, by scope.
	feeds    map[int]Cmd
	docs     map[int]hereDoc
	fedLines map[int]int
	// fn is the function definition being read, with what the dot-name
	// option was in each shell when it began, and fnDots holds, for the
	// functions read so far, what their bodies leave the option as in zsh
	// and in bash, see startFn.
	fn     *funcSpan
	fnWas  [2]altValue
	fnDots map[string][2]string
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

// altValue is the value of a variable in one reading; set is false for a
// variable that has none, or one that is not known.
type altValue struct {
	val string
	set bool
}

// loopAlt is the words of a loop variable in one reading; set is false for
// a variable no loop has set.
type loopAlt struct {
	words loopWords
	set   bool
}

func (a loopAlt) same(b loopAlt) bool {
	if a.set != b.set || len(a.words.items) != len(b.words.items) {
		return false
	}
	for i, it := range a.words.items {
		if it != b.words.items[i] {
			return false
		}
	}
	return true
}

// What a varUndo holds.
const (
	undoVar uint8 = iota
	undoLoop
	undoBash
	undoBashLoop
)

// varUndo is what one of vars, loops, bash or bashLoops held for a name
// before a subshell changed it; had is false when it held nothing.
type varUndo struct {
	kind  uint8
	name  string
	had   bool
	val   string
	words loopWords
	alt   altValue
	lalt  loopAlt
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
	cs.parents, cs.seeds, cs.owners, cs.ends, cs.tails, cs.feeds, cs.docs = s.parents, s.seeds, s.owners, s.ends, s.tails, s.feeds, s.docs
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
			cs.endTail(ended)
			continue
		}
		for i := len(ended.undo) - 1; i >= 0; i-- {
			u := &ended.undo[i]
			switch {
			case u.kind == undoBash && u.had:
				cs.bash[u.name] = u.alt
			case u.kind == undoBash:
				delete(cs.bash, u.name)
			case u.kind == undoBashLoop && u.had:
				cs.bashLoops[u.name] = u.lalt
			case u.kind == undoBashLoop:
				delete(cs.bashLoops, u.name)
			case u.kind == undoLoop && u.had:
				cs.loops[u.name] = u.words
			case u.kind == undoLoop:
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

// endTail ends a compound command that was the last stage of a pipeline.
// Zsh ran it in the shell itself, so what it set stays in vars and loops,
// and a directory it changed to is one the shell may be in. Bash ran it in
// a subshell, so in bash every variable it set is what it was before: the
// value bash had for it if it had two already, which no number of last
// stages changes, and else the value it had.
//
// The subshell the stage stands in is handed what every variable held
// when the stage began. If that is a subshell in both shells it puts them
// back when it ends, whatever the stage did; if it is a last stage too,
// that is what the variables held when it began itself, unless it has an
// older note of its own.
func (cs *catState) endTail(ended shellVars) {
	if o := ended.scope; o > 0 && o < len(cs.parents) && cs.parents[o] >= 0 {
		if d, ok := cs.dirs[o]; ok {
			up := cs.parents[o]
			cs.dirs[up] = addDirs(cs.scopeDirs(up), d)
		}
	}
	// The first note of each kind for a name is what it held when the
	// stage began.
	type before struct {
		value, bash, loop, bashLoop *varUndo
	}
	var first map[string]*before
	var order []string
	for i := range ended.undo {
		u := &ended.undo[i]
		if first == nil {
			first = map[string]*before{}
		}
		b := first[u.name]
		if b == nil {
			b = &before{}
			first[u.name] = b
			order = append(order, u.name)
		}
		switch {
		case u.kind == undoVar && b.value == nil:
			b.value = u
		case u.kind == undoBash && b.bash == nil:
			b.bash = u
		case u.kind == undoLoop && b.loop == nil:
			b.loop = u
		case u.kind == undoBashLoop && b.bashLoop == nil:
			b.bashLoop = u
		}
	}
	var around *shellVars
	if n := len(cs.shells); n > 0 && n <= maxHandedDepth {
		around = &cs.shells[n-1]
	}
	for _, name := range order {
		b := first[name]
		// Before the notes made below, which are undone first.
		for _, u := range [...]*varUndo{b.value, b.bash, b.loop, b.bashLoop} {
			if around != nil && u != nil {
				around.undo = append(around.undo, *u)
			}
		}
		switch {
		case b.bash != nil && b.bash.had:
			cs.setBash(name, b.bash.alt)
		case b.value != nil:
			cs.setBash(name, altValue{b.value.val, b.value.had})
		}
		switch {
		case b.bashLoop != nil && b.bashLoop.had:
			cs.setBashLoop(len(cs.shells)-1, name, b.bashLoop.lalt)
		case b.loop != nil:
			cs.setBashLoop(len(cs.shells)-1, name, loopAlt{b.loop.words, b.loop.had})
		}
	}
}

// maxHandedDepth bounds the subshells in one another within which the end
// of a last stage hands its notes on, see endTail: each level hands on
// what it was handed, so without a bound the work would be the depth times
// the variables. Deeper than this a variable set in a last stage may keep
// its value past the subshell around the stage.
const maxHandedDepth = 16

// endLoop takes the value away from the variables a read in the condition
// of a loop that has ended read into: the read that ended it left them
// empty, in whichever shell ran the loop. A loop that was itself the last
// stage of a pipeline ran in a subshell in bash, so there the variables
// are what they were before it, as endTail has noted. The caller has made
// the shell the loop stands in the innermost one being read; were that
// one over, nothing would change here.
func (cs *catState) endLoop(l loopEnd) {
	if l.scope < 0 || l.scope >= len(cs.owners) {
		return
	}
	if o := cs.owners[l.scope]; o != 0 {
		alive := false
		for i := range cs.shells {
			alive = alive || cs.shells[i].scope == o
		}
		if !alive {
			return
		}
	}
	for _, name := range l.names {
		var bash altValue
		if l.tail {
			val, set := cs.vars[name]
			bash = altValue{val, set}
			if b, ok := cs.bash[name]; ok {
				bash = b
			}
		}
		cs.set(name, altValue{}, bash, false)
	}
}

// setBash records what the variable name is in bash, which vars does not
// say: nothing, when that is what vars holds.
func (cs *catState) setBash(name string, alt altValue) {
	cur, set := cs.vars[name]
	old, had := cs.bash[name]
	same := alt == altValue{cur, set} || !alt.set && !set
	if same && !had || !same && had && old == alt {
		return
	}
	if n := len(cs.shells); n > 0 {
		cs.shells[n-1].undo = append(cs.shells[n-1].undo, varUndo{kind: undoBash, name: name, had: had, alt: old})
	}
	if same {
		delete(cs.bash, name)
		return
	}
	if cs.bash == nil {
		cs.bash = map[string]altValue{}
	}
	cs.bash[name] = alt
}

// setBashLoop is setBash for the words of a loop variable; shell is the
// index in cs.shells of the subshell the loop stands in, -1 for none.
func (cs *catState) setBashLoop(shell int, name string, alt loopAlt) {
	words, set := cs.loops[name]
	old, had := cs.bashLoops[name]
	same := alt.same(loopAlt{words, set})
	if same && !had {
		return
	}
	if shell >= 0 && shell < len(cs.shells) {
		cs.shells[shell].undo = append(cs.shells[shell].undo, varUndo{kind: undoBashLoop, name: name, had: had, lalt: old})
	}
	if same {
		delete(cs.bashLoops, name)
		return
	}
	if cs.bashLoops == nil {
		cs.bashLoops = map[string]loopAlt{}
	}
	cs.bashLoops[name] = alt
}

// twoValued adds to names the variables the word w refers to that have
// two values, once for each reference: every one of them, however many,
// since a reading that had some variables as one shell has them and some
// as the other would be the reading of neither.
func (cs *catState) twoValued(names []string, w string) []string {
	for from := 0; ; {
		i := strings.IndexByte(w[from:], '$')
		if i < 0 {
			break
		}
		from += i
		name, n := varRef(w[from:])
		from++
		if n == 0 {
			continue
		}
		_, two := cs.bash[name]
		if _, loop := cs.bashLoops[name]; two || loop {
			names = append(names, name)
		}
	}
	return names
}

// readings is the number of times the pipeline p is read, and the
// variables that differ between the readings: once, or when it refers to
// variables with two values twice, as zsh and as bash read it. The rules
// keep the most severe of what the readings find.
func (cs *catState) readings(p []Cmd) (n int, names []string) {
	if len(cs.bash)+len(cs.bashLoops) == 0 {
		return 1, nil
	}
	for i := range p {
		c := &p[i]
		names = cs.twoValued(names, c.Name)
		for _, a := range c.Args {
			names = cs.twoValued(names, a)
		}
		for _, r := range c.Redirects {
			names = cs.twoValued(names, r.Target)
		}
		for _, a := range c.Assigns {
			names = cs.twoValued(names, a)
		}
	}
	// The option for dot names is one of them when the shells differ on it.
	if _, ok := cs.bash[dotsVar]; ok {
		names = append(names, dotsVar)
	}
	if len(names) == 0 {
		return 1, nil
	}
	return 2, names
}

// reading puts the variables names into the state of reading k, 0 for
// zsh, which is the state they are in, and 1 for bash, and returns what
// puts them back.
func (cs *catState) reading(k int, names []string) (restore func()) {
	if k == 0 || len(names) == 0 {
		return func() {}
	}
	type saved struct {
		val   altValue
		words loopAlt
	}
	was := make([]saved, len(names))
	for i, name := range names {
		val, set := cs.vars[name]
		words, looped := cs.loops[name]
		was[i] = saved{altValue{val, set}, loopAlt{words, looped}}
		if a, ok := cs.bash[name]; ok {
			cs.put(name, a)
		}
		if a, ok := cs.bashLoops[name]; ok {
			cs.putLoop(name, a)
		}
	}
	// A name that is there twice was noted the second time as the first
	// had left it: put back last first, it ends as it began.
	return func() {
		for i := len(names) - 1; i >= 0; i-- {
			cs.put(names[i], was[i].val)
			cs.putLoop(names[i], was[i].words)
		}
	}
}

func (cs *catState) put(name string, a altValue) {
	if a.set {
		cs.vars[name] = a.val
	} else {
		delete(cs.vars, name)
	}
}

func (cs *catState) putLoop(name string, a loopAlt) {
	if a.set {
		cs.loops[name] = a.words
	} else {
		delete(cs.loops, name)
	}
}

// set gives the variable name a value: zsh in vars, and bash as what it
// is in bash. With tail set the assignment is the last stage of a
// pipeline, which bash runs in a subshell: in bash the variable stays
// what it was.
func (cs *catState) set(name string, zsh, bash altValue, tail bool) {
	if tail {
		old, had := cs.vars[name]
		bash = altValue{old, had}
		if b, ok := cs.bash[name]; ok {
			bash = b
		}
	}
	cs.saveVar(name)
	cs.put(name, zsh)
	cs.setBash(name, bash)
}

// value is the value an assignment of the text val gives, in zsh and in
// bash: not known when a substitution makes it.
func (cs *catState) value(val string) (zsh, bash altValue) {
	if strings.Contains(val, "$(") || strings.IndexByte(val, '`') >= 0 || len(val) > maxPathLen {
		return altValue{}, altValue{}
	}
	zsh = altValue{cs.expandWord(val), true}
	bash = zsh
	if len(cs.bash) > 0 {
		if names := cs.twoValued(nil, val); len(names) > 0 {
			restore := cs.reading(1, names)
			bash = altValue{cs.expandWord(val), true}
			restore()
		}
	}
	return zsh, bash
}

// dotsVar is the name under which vars and bash hold whether an option
// has patterns match names that start with a dot. It is kept with the
// variables because it is scoped as they are: set in a subshell it ends
// with it, and set in the last stage of a pipeline it is set in zsh only.
// No variable of the shell can have this name. The value "1" is on; none
// is off, and so is "0"; startFn gives it two more.
const dotsVar = "*dots"

// dotsValue is the value of dotsVar for the option turned on or off. In a
// function definition off is written out, to tell it from untouched.
func (cs *catState) dotsValue(on bool) altValue {
	switch {
	case on:
		return altValue{"1", true}
	case cs.fn != nil:
		return altValue{"0", true}
	}
	return altValue{}
}

// setDots turns the matching of dot names on or off; tail says the command
// that does is the last stage of a pipeline.
func (cs *catState) setDots(on, tail bool) {
	v := cs.dotsValue(on)
	cs.set(dotsVar, v, v, tail)
}

// dotsNow is the value of dotsVar in zsh and in bash.
func (cs *catState) dotsNow() (zsh, bash altValue) {
	val, set := cs.vars[dotsVar]
	zsh = altValue{val, set}
	bash = zsh
	if b, ok := cs.bash[dotsVar]; ok {
		bash = b
	}
	return zsh, bash
}

// startFn begins the body of the function definition f. Its commands are
// read where it is defined, with the option as it is there, but what they
// do to the option happens only where the function is called: the option
// is marked as untouched, "?1" for on and "?0" for off, so that endFn can
// tell what the body made of it, in each shell.
func (cs *catState) startFn(f *funcSpan) {
	cs.enter(f.scope)
	zsh, bash := cs.dotsNow()
	cs.fn, cs.fnWas = f, [2]altValue{zsh, bash}
	// A second definition takes the place of the first.
	delete(cs.fnDots, f.name)
	mark := func(a altValue) altValue {
		if a.val == "1" {
			return altValue{"?1", true}
		}
		return altValue{"?0", true}
	}
	cs.set(dotsVar, mark(zsh), mark(bash), false)
}

// endFn ends the body of the function definition being read: what it left
// the option as is noted for the calls of the function, and the option is
// again what it was before the definition. A definition that was itself a
// subshell, a pipeline stage, has ended with it and left nothing.
func (cs *catState) endFn() {
	f := cs.fn
	if f.scope <= 0 || f.scope >= len(cs.parents) || f.scope >= len(cs.owners) || cs.parents[f.scope] < 0 {
		cs.fn = nil
		return
	}
	cs.enter(cs.parents[f.scope])
	zsh, bash := cs.dotsNow()
	cs.fn = nil
	if cs.owners[f.scope] == f.scope {
		return
	}
	if explicitDots(zsh.val) || explicitDots(bash.val) {
		if cs.fnDots == nil {
			cs.fnDots = map[string][2]string{}
		}
		cs.fnDots[f.name] = [2]string{zsh.val, bash.val}
	}
	cs.set(dotsVar, cs.fnWas[0], cs.fnWas[1], false)
}

func explicitDots(v string) bool { return v == "1" || v == "0" }

// callFn applies what the body of a function left the option as, where a
// shell has it touched; tail says the call is the last stage of a pipeline.
func (cs *catState) callFn(left [2]string, tail bool) {
	zsh, bash := cs.dotsNow()
	if explicitDots(left[0]) {
		zsh = cs.dotsValue(left[0] == "1")
	}
	if explicitDots(left[1]) {
		bash = cs.dotsValue(left[1] == "1")
	}
	cs.set(dotsVar, zsh, bash, tail)
}

// globOptions notes a command that turns on or off the matching of names
// that start with a dot by patterns: shopt -s or -u dotglob in bash, and
// setopt, unsetopt or set -o and +o with globdots or dotglob in zsh, in any
// case and with or without underscores. A shopt that only asks, with -q,
// -p or no option, changes nothing. Unsetting GLOBIGNORE turns the matching
// off in bash, however it was turned on.
func (cs *catState) globOptions(v *view, tail bool) {
	const (
		ask = iota
		on
		off
	)
	mode := ask
	switch v.base {
	case "setopt":
		mode = on
	case "unsetopt":
		mode = off
	case "unset":
		for _, a := range v.args {
			if a == "GLOBIGNORE" {
				cs.setDots(false, tail)
			}
		}
		return
	}
	for _, a := range v.args {
		flag := len(a) > 1 && (a[0] == '-' || a[0] == '+')
		switch {
		case v.base == "shopt" && flag:
			for i := 1; i < len(a) && a[0] == '-'; i++ {
				switch a[i] {
				case 's':
					mode = on
				case 'u':
					mode = off
				}
			}
			continue
		case v.base == "set" && a == "--":
			return
		case v.base == "set" && flag:
			// Only the word after -o or +o names an option.
			mode = ask
			if a[len(a)-1] == 'o' {
				mode = on
				if a[0] == '+' {
					mode = off
				}
			}
			continue
		}
		if mode != ask {
			switch strings.ToLower(strings.ReplaceAll(a, "_", "")) {
			case "dotglob", "globdots":
				cs.setDots(mode == on, tail)
			case "nodotglob", "noglobdots":
				cs.setDots(mode == off, tail)
			}
		}
		if v.base == "set" {
			mode = ask
		}
	}
}

// homeItself reports a path that is a home directory, the whole of it.
func homeItself(p string) bool {
	if p == "" || len(p) > maxPathLen {
		return false
	}
	c := canonical(strings.TrimRight(p, "/"))
	return c == "~" || c == "/root"
}

// holdsHomes reports a path that is a directory holding the home
// directories: the root, /home or /Users.
func holdsHomes(p string) bool {
	if p == "" || len(p) > maxPathLen {
		return false
	}
	c := canonical(p)
	return c == "/" || c == "/home" || c == "/Users"
}

// homeRead raises credential-access for who, a command that reads the
// path p and everything below it, when p is a home directory or holds
// them, and reports whether it did. The keys and the credential files are
// in what the command takes.
func (cs *catState) homeRead(who, p, ev string) bool {
	switch r := cs.resolve(p); {
	case homeItself(r):
		cs.rs.add(ruleCredentialAccess, High, who+" reads the whole home directory, the key and credential directories included", ev)
	case holdsHomes(r):
		cs.rs.add(ruleCredentialAccess, High, who+" reads every home directory, the key and credential directories included", ev)
	default:
		return false
	}
	return true
}

// wholeHome applies homeRead to the commands that read a directory and
// everything below it: tar and 7z writing an archive, zip -r, a recursive
// cp, rsync or scp -r, with the directory as a source. Listing a directory
// or an archive, searching by name and an rsync dry run read no file.
func (cs *catState) wholeHome(v *view, refs []fileRef) {
	var srcs []string
	flag := func(letters string, long ...string) bool {
		for _, a := range v.args {
			switch {
			case len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.ContainsAny(a[1:], letters):
				return true
			case len(a) > 2 && a[:2] == "--":
				for _, l := range long {
					if a == l {
						return true
					}
				}
			}
		}
		return false
	}
	fromRefs := false
	switch v.base {
	case "tar", "bsdtar":
		srcs = tarMembers(v.args)
	case "7z", "7za", "7zr", "7zz":
		if _, ops := scanArgs(v.args, optSpec{}); len(ops) > 2 && (ops[0] == "a" || ops[0] == "u") {
			srcs = ops[2:]
		}
	case "zip":
		fromRefs = flag("r", "--recurse-paths")
	case "cp":
		fromRefs = flag("rRa", "--recursive", "--archive")
	case "rsync", "scp":
		if v.base == "rsync" && (!flag("ar", "--recursive", "--archive") || flag("n", "--dry-run")) || v.base == "scp" && !flag("r") {
			return
		}
		spec := scpSpec
		if v.base == "rsync" {
			spec = rsyncSpec
		}
		if _, ops := scanArgs(v.args, spec); len(ops) > 1 {
			for _, s := range ops[:len(ops)-1] {
				if _, remote := remoteHost(s); !remote {
					srcs = append(srcs, s)
				}
			}
		}
	default:
		return
	}
	for _, ref := range refs {
		if fromRefs && ref.role&roleRead != 0 && ref.role&(roleWrite|roleDelete) == 0 {
			srcs = append(srcs, ref.path)
		}
	}
	for _, s := range srcs {
		if cs.homeRead(v.base, s, v.evidence()) {
			return
		}
	}
}

// credentialWords are what a search for keys, tokens and passwords looks
// for, in lower case.
var credentialWords = []string{
	"begin openssh private key", "begin rsa private key", "begin private key", "akia", "aws_secret_access_key",
	"password", "passwd", "secret", "token", "api_key", "apikey",
}

// homeSearch raises credential-access for a recursive search of a whole
// home directory for credential material: grep -r, rg, ag or ack with a
// pattern that has one of credentialWords in it, in any case. The same
// search of a project, and any other search of a home directory, is
// ordinary.
func (cs *catState) homeSearch(v *view) {
	if !patternFirst[v.base] {
		return
	}
	opts, ops := scanArgs(v.args, grepSpec)
	switch v.base {
	case "rg", "ag", "ack":
	default:
		if !hasOpt(opts, "-r", "-R", "--recursive", "--dereference-recursive") {
			return
		}
	}
	var patterns []string
	for _, o := range opts {
		if (o.name == "-e" || o.name == "--regexp") && o.hasVal {
			patterns = append(patterns, o.val)
		}
	}
	if len(patterns) == 0 && !hasOpt(opts, "-f", "--file") && len(ops) > 0 {
		patterns, ops = ops[:1], ops[1:]
	}
	found := false
	for _, pat := range patterns {
		found = found || containsAny(strings.ToLower(pat), credentialWords...)
	}
	if !found {
		return
	}
	// With no directory named the search is of the working directory.
	if len(ops) == 0 {
		ops = []string{"."}
	}
	for _, d := range ops {
		if homeItself(cs.resolve(d)) {
			cs.rs.add(ruleCredentialAccess, Medium, v.base+" searches the whole home directory for credential material", v.evidence())
			return
		}
	}
}

// maxFedText bounds the words of an echo or printf that are read as the
// text a read is given.
const maxFedText = 4096

// printed is the text the command c prints when that is written out in
// it: the output of an echo or a printf with no expansion left in it.
func (cs *catState) printed(c *Cmd) (text string, ok bool) {
	v := cs.view(c)
	n := 0
	for _, a := range v.args {
		if n += len(a); n > maxFedText || strings.ContainsAny(a, "$`") {
			return "", false
		}
	}
	r := newRun(Limits{MaxBytes: 4 * maxFedText, Budget: time.Hour})
	switch v.base {
	case "echo":
		text, _ = echoOutput(words(v.args), r)
		return text, true
	case "printf":
		text, _, ok = r.printf(words(v.args))
		return text, ok
	}
	return "", false
}

// maxDocDepth bounds the scopes looked through for the here-document a
// read is given.
const maxDocDepth = 8

// docOf is the scope of the compound command whose own redirection gives
// a read in scope its standard input: the innermost around the read, in
// the shell that runs it.
func (cs *catState) docOf(scope int) (int, bool) {
	if len(cs.docs) == 0 {
		return 0, false
	}
	for n := 0; n < maxDocDepth && scope > 0 && scope < len(cs.parents) && scope < len(cs.owners); n++ {
		if _, ok := cs.docs[scope]; ok {
			return scope, true
		}
		if cs.owners[scope] == scope {
			break
		}
		scope = cs.parents[scope]
	}
	return 0, false
}

// reads applies a read: its variables are set from the text it is given, a
// line of it split at blanks as read does, when that is written out in the
// command: a here-string or here-document of its own or of the compound
// command it stands in, or the echo or printf before it in the pipeline.
//
// A read that is the last stage of a pipeline, or stands in a compound
// command that is, sets them in zsh; in bash they stay what they were, as
// with any assignment there. Text that is not seen leaves them not known.
// A read anywhere else is read only when its text is seen: a file or a
// terminal leaves the variables as they were, the reading that finds the
// most.
func (cs *catState) reads(p []Cmd, i int, scope int) {
	c := &p[i]
	owner := 0
	if scope >= 0 && scope < len(cs.owners) {
		owner = cs.owners[scope]
	}
	inTail := owner > 0 && owner < len(cs.tails) && cs.tails[owner]
	if c.sub {
		return
	}
	names, array := readVars(argWords(c))
	// read -a is an error in zsh, and bash runs a last stage in a subshell.
	if len(names) == 0 || array && c.tail {
		return
	}
	text, seen := "", false
	// Each read of a compound command takes the next line.
	next := func(key int) {
		for n := cs.fedLines[key]; n > 0 && seen; n-- {
			_, text, _ = strings.Cut(text, "\n")
		}
		if cs.fedLines == nil {
			cs.fedLines = map[int]int{}
		}
		cs.fedLines[key]++
	}
	docScope, hasDoc := 0, false
	if !stdinRedirected(c) {
		docScope, hasDoc = cs.docOf(scope)
	}
	switch feed, fed := cs.feeds[owner]; {
	case c.Heredoc != "":
		text, seen = c.Heredoc, !strings.ContainsAny(c.Heredoc, "$`")
	case c.tail && i > 0:
		text, seen = cs.printed(&p[i-1])
	case hasDoc:
		text, seen = cs.docs[docScope].text, cs.docs[docScope].seen
		next(docScope)
	case fed:
		text, seen = cs.printed(&feed)
		next(owner)
	}
	if !seen && !c.tail && !inTail {
		return
	}
	line, _, _ := strings.Cut(text, "\n")
	fields := strings.Fields(line)
	for k, name := range names {
		val := altValue{set: seen}
		switch {
		case !seen || k >= len(fields):
		case k == len(names)-1 && !array:
			val.val = strings.Join(fields[k:], " ")
		default:
			val.val = fields[k]
		}
		cs.set(name, val, val, c.tail)
	}
}

// stdinRedirected reports a command with a redirection of its own for
// standard input.
func stdinRedirected(c *Cmd) bool {
	for _, r := range c.Redirects {
		if fd, op := splitRedirOp(r.Op); (fd == "" || fd == "0") && (op == "<" || op == "<&" || op == "<>") {
			return true
		}
	}
	return false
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

// loopShell is the index in cs.shells of the subshell that a loop whose
// body is the list scope stands in, -1 when it stands in none. ok is false
// for a loop in a subshell that has ended, whose variable nothing read
// from here on sees.
func (cs *catState) loopShell(scope int) (shell int, ok bool) {
	if scope < 0 || scope >= len(cs.owners) || cs.owners[scope] == 0 {
		return -1, true
	}
	for i := len(cs.shells) - 1; i >= 0; i-- {
		if cs.shells[i].scope == cs.owners[scope] {
			return i, true
		}
	}
	return -1, false
}

// looped reports a variable that a for loop has set.
func (cs *catState) looped(name string) bool {
	_, ok := cs.loops[name]
	return ok
}

// loop records the word list of a for loop.
func (cs *catState) loop(l loopVar) {
	shell, ok := cs.loopShell(l.scope)
	if !ok {
		return
	}
	expand := func() loopWords {
		items := make([]string, 0, len(l.items))
		size := len(l.items)
		for _, it := range l.items {
			w := cs.expandWord(it)
			items = append(items, w)
			size += len(w)
		}
		return loopWords{items: items, size: size}
	}
	zsh := expand()
	// A list that refers to a variable with two values has two readings.
	bash := zsh
	if len(cs.bash) > 0 {
		var names []string
		for _, it := range l.items {
			names = cs.twoValued(names, it)
		}
		if len(names) > 0 {
			restore := cs.reading(1, names)
			bash = expand()
			restore()
		}
	}
	if shell >= 0 {
		words, had := cs.loops[l.name]
		cs.shells[shell].undo = append(cs.shells[shell].undo, varUndo{kind: undoLoop, name: l.name, had: had, words: words})
	}
	cs.loops[l.name] = zsh
	cs.setBashLoop(shell, l.name, loopAlt{bash, true})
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
	// The pipeline is read as each shell reads it where it refers to a
	// variable with two values, see readings, in each directory: the
	// candidates of one reading of it.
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
		cs.globs.dots = cs.vars[dotsVar] == "1" || cs.vars[dotsVar] == "?1"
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
		// it; what the last stage of a pipeline assigns is there in zsh.
		if c := views[i].c; !c.sub {
			cs.assign(c, c.tail)
			switch views[i].base {
			case "read":
				cs.reads(p, i, m.scope)
			case "shopt", "setopt", "unsetopt", "set", "unset":
				cs.globOptions(&views[i], c.tail)
			}
			if left, ok := cs.fnDots[views[i].name]; ok {
				cs.callFn(left, c.tail)
			}
		}
	}
	// A cd that is the last stage of a pipeline changes the directory in
	// zsh, and in bash leaves it: both are where the shell may be.
	if last := &views[len(views)-1]; placed && len(p) > 1 && last.c.tail && !last.c.sub && !m.async {
		switch last.base {
		case "cd":
			next := cs.scopeDirs(m.scope)
			for _, d := range cs.scopeDirs(m.scope) {
				next = addDirs(next, []string{cs.chdir(last, d)})
			}
			cs.dirs[m.scope] = next
		case "pushd":
			// pushd with a directory is a cd to it; any other form goes
			// where the stack says.
			next := cs.scopeDirs(m.scope)
			_, ops := scanArgs(last.c.Args, optSpec{})
			for _, d := range cs.scopeDirs(m.scope) {
				to := ""
				if len(ops) > 0 && ops[0] != "" && ops[0][0] != '+' && ops[0][0] != '-' {
					to = cs.chdir(last, d)
				}
				next = addDirs(next, []string{to})
			}
			cs.dirs[m.scope] = next
		case "popd":
			cs.dirs[m.scope] = addDirs(cs.scopeDirs(m.scope), unknownDirs)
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
	cs.wholeHome(v, refs)
	cs.homeSearch(v)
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
// X=1 cmd reaches only that command's environment. With tail set the
// command is the last stage of a pipeline, see set. A value made from a
// variable with two values has two itself.
func (cs *catState) assign(c *Cmd, tail bool) {
	if c.Name != "" && !declarations[baseName(c.Name)] {
		return
	}
	for _, a := range c.Assigns {
		name, val, ok := strings.Cut(a, "=")
		if !ok || strings.HasSuffix(name, "+") {
			continue
		}
		zsh, bash := cs.value(val)
		cs.set(name, zsh, bash, tail)
		// A GLOBIGNORE that is set turns dotglob on in bash.
		if name == "GLOBIGNORE" && val != "" {
			cs.setDots(true, tail)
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
	for _, d := range macHomeCredentials {
		if strings.HasPrefix(d.dir, rel+"/") {
			return d.what, true
		}
	}
	return "", false
}

// oversightAnchors are the directories whose contents the oversight rules
// watch, in canonical form.
var oversightAnchors = []string{
	"/etc/claude-code", "/etc/codex", "/etc/gemini-cli", "/etc/opencode", "/etc/orangebox", "/var/lib/orangebox", "/run/orangebox", "/var/run/orangebox", "~/.claude",
	// macOS, see oversightTrees.
	"/var/db/orangebox", "/opt/orangebox", "/Library/Managed Preferences",
	"/Library/Application Support/ClaudeCode", "/Library/Application Support/GeminiCli", "/Library/Application Support/opencode",
}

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
		case v.base == "cpio" && cpioWrites(v.args):
			// find names the files and cpio reads every one of them.
			for _, f := range finds {
				for _, s := range findStarts(f.args) {
					if cs.homeRead("cpio", s, ev()) {
						break
					}
				}
			}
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

// cpioWrites reports a cpio told to write an archive, with -o or --create.
func cpioWrites(args []string) bool {
	for _, a := range args {
		if a == "--create" || len(a) > 1 && a[0] == '-' && a[1] != '-' && strings.IndexByte(a, 'o') > 0 {
			return true
		}
	}
	return false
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
