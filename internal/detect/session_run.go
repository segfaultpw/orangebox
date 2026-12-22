package detect

import (
	"path"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// hit gathers the runs of one rule in an event.
type hit struct {
	sev     Severity
	layer   int
	msg, ev string
	files   map[*tracked]bool
	related []uint64
}

// sessionCommand reads one command in the directory cs.cwd: the files it
// runs, then the files it writes, copies, moves, deletes or downloads.
func (w *walk) sessionCommand(cs *catState, v *view) {
	if sessionHook != nil {
		sessionHook("command")
	}
	switch v.base {
	case "cd", "pushd", "popd":
		w.moved = true
		return
	case "ssh":
		// The command ssh gives to this machine is read as any other.
		if _, ops := sshArgs(v); len(ops) > 1 && isLoopbackHost(userHost(ops[0])) {
			if w.local == nil {
				w.local = map[string]bool{}
			}
			w.local[strings.Join(ops[1:], " ")] = true
		}
	}
	w.runs(cs, v)
	w.sources(cs, v)
}

// runs raises the session rules for the files v runs.
func (w *walk) runs(cs *catState, v *view) {
	ss := w.session()
	if ss == nil {
		return
	}
	switch b := v.base; {
	case isInterpreter(b) || isVersioned(b, "php"):
		lang := interpreterLanguage(b)
		switch {
		case checksOnly(v, b):
		case runsStdin(v.c):
			file := cs.expandWord(stdinFile(v.c))
			if srcs := catFiles(file); srcs != nil {
				for _, src := range srcs {
					w.ran(cs, v, src, "runs, through a substitution,", lang, false, "")
				}
				break
			}
			w.ran(cs, v, file, "runs, from its standard input,", lang, false, "")
		default:
			// sh -c "$(cat a.sh)" runs a.sh, as bash <(cat a.sh) does.
			if x, ok, _ := shellScript(words(v.args)); ok && shells[b] {
				for _, src := range catFiles(x.val) {
					w.ran(cs, v, src, "runs, through a substitution,", lang, false, "")
				}
			}
			refs := interpreterRefs(v, b)
			if len(refs) == 0 {
				break
			}
			if srcs := catFiles(refs[0].path); srcs != nil {
				for _, src := range srcs {
					w.ran(cs, v, src, "runs, through a substitution,", lang, false, "")
				}
				break
			}
			w.ran(cs, v, refs[0].path, "runs", lang, false, "")
		}
	case b == "eval":
		for _, a := range v.args {
			for _, src := range catFiles(a) {
				w.ran(cs, v, src, "runs, through a substitution,", LangShell, false, "")
			}
		}
	case b == "make" || b == "gmake":
		opts, _ := scanArgs(v.args, makeSpec)
		named, dir := false, "."
		for _, o := range opts {
			if o.hasVal && (o.name == "-C" || o.name == "--directory") {
				dir = o.val
			}
		}
		// The recipes run where make does.
		base := dirKey(cs.cwd, dir)
		for _, o := range opts {
			if o.hasVal && (o.name == "-f" || o.name == "--file" || o.name == "--makefile") {
				named = true
				w.ran(cs, v, o.val, "make runs the recipes of", langMake, false, base)
			}
		}
		for _, name := range []string{"GNUmakefile", "makefile", "Makefile"} {
			if !named && len(ss.names[name]) > 0 {
				w.ran(cs, v, joinDir(dir, name), "make runs the recipes of", langMake, false, base)
			}
		}
	case b == "docker" || b == "podman":
		opts, ops := scanArgs(v.args, dockerBuildSpec)
		at := 0
		if len(ops) > 1 && ops[1] == "build" {
			at = 1
		}
		if len(ops) <= at || ops[at] != "build" {
			break
		}
		// Without -f the Dockerfile of the context directory is built;
		// compose names services, and builds in the working directory.
		ctx := "."
		if len(ops) > at+1 && ops[0] != "compose" {
			ctx = ops[len(ops)-1]
		}
		// The files the steps copy are those of the context directory.
		base := dirKey(cs.cwd, ctx)
		named := false
		for _, o := range opts {
			if o.hasVal && (o.name == "-f" || o.name == "--file") {
				named = true
				w.ran(cs, v, o.val, b+" build runs the steps of", langDocker, false, base)
			}
		}
		if (len(ops) > at+1 || ops[0] == "compose") && !named && len(ss.names["Dockerfile"]) > 0 {
			w.ran(cs, v, joinDir(ctx, "Dockerfile"), b+" build runs the steps of", langDocker, false, base)
		}
	case b == "ssh" || b == "scp" || b == "sftp":
		file := sshConfigFile(v.args)
		// Without -F the user's own configuration is read.
		if file == "" && len(ss.names["config"]) > 0 {
			file = "~/.ssh/config"
		}
		w.ran(cs, v, file, b+" runs the commands configured in", langSSH, false, "")
	case b == "crontab":
		opts, ops := scanArgs(v.args, optSpec{short: "u", long: set("--user")})
		if len(ops) > 0 && ops[0] != "-" && !hasOpt(opts, "-l", "-r", "-e", "-V", "--help") {
			w.ran(cs, v, ops[0], "crontab schedules the commands of", langCron, false, "")
		}
	case b == "git":
		w.hooks(cs, v, ss)
	case b == "systemctl":
		w.units(cs, v)
	case b == "launchctl":
		w.jobs(cs, v)
	case b == "installer":
		opts, _ := scanArgs(singleDash(v.args, "pkg", "package"), optSpec{long: set("--pkg", "--package")})
		for _, o := range opts {
			if o.hasVal {
				w.ran(cs, v, o.val, "installer runs the scripts of", langOther, false, "")
			}
		}
	case b == "find":
		for i, a := range v.args {
			if a != "-exec" && a != "-execdir" && a != "-ok" && a != "-okdir" {
				continue
			}
			end := i + 1
			for end < len(v.args) && v.args[end] != ";" && v.args[end] != "+" {
				end++
			}
			if lang, ok := runsOperand(v.args[i+1:end], false); ok {
				for _, t := range w.findFiles(cs, ss, v.args) {
					w.raise(t, v, t.key, "find runs", lang, false, "")
				}
			}
			break
		}
	}
	// GIT_SSH_COMMAND='ssh -F file' has git run ssh so: set for one
	// command, or exported for the git commands that follow and talk to
	// another machine.
	for _, a := range v.c.Assigns {
		val, ok := strings.CutPrefix(a, "GIT_SSH_COMMAND=")
		if !ok {
			continue
		}
		file := ""
		if f := strings.Fields(val); len(f) > 1 {
			file = sshConfigFile(f[1:])
		}
		if v.name == "" || declarations[v.base] {
			w.gitSSH = file
		} else {
			w.ran(cs, v, file, "ssh runs the commands configured in", langSSH, false, "")
		}
	}
	if sub, _ := gitSub(v.args); v.base == "git" && w.gitSSH != "" && gitNetwork[sub] {
		w.ran(cs, v, w.gitSSH, "ssh runs the commands configured in", langSSH, false, "")
	}
	if strings.IndexByte(v.name, '/') >= 0 {
		w.ran(cs, v, v.name, "runs", "", false, "")
		return
	}
	// A bare name is found on PATH: a tracked file of that name put into
	// a bin directory is what it runs.
	for _, t := range ss.names[v.name] {
		if dir := parentKey(t.key); t.alias == "" && !t.dir && (strings.HasSuffix(dir, "/bin") || strings.HasSuffix(dir, "/sbin")) {
			w.raise(t, v, t.key, "runs", "", false, "")
		}
	}
}

// operandMark stands for the file names find and xargs put into the
// command they run.
const operandMark = "\x00operand"

// runsOperand reports a command of find -exec or xargs that runs the
// files it is given, and what it reads them as: the file itself as the
// command, or a shell or interpreter with the file as its script. With
// appended, the files follow the words; otherwise they stand at {}.
func runsOperand(cmd []string, appended bool) (lang string, ok bool) {
	if len(cmd) == 0 {
		return "", false
	}
	args := make([]string, 0, len(cmd))
	for _, a := range cmd[1:] {
		if a == "{}" {
			a = operandMark
		}
		args = append(args, a)
	}
	if appended {
		args = append(args, operandMark)
	}
	if cmd[0] == "{}" {
		return "", true
	}
	b := baseName(cmd[0])
	if !isInterpreter(b) && !isVersioned(b, "php") {
		return "", false
	}
	c := &Cmd{Name: cmd[0], Args: args}
	v := &view{c: c, name: cmd[0], base: b, args: args}
	if checksOnly(v, b) || runsStdin(c) {
		return "", false
	}
	refs := interpreterRefs(v, b)
	return interpreterLanguage(b), len(refs) > 0 && refs[0].path == operandMark
}

// maxFound bounds the files one find is read as giving, and maxScans the
// finds of one event whose name is a pattern, which is tried against
// every name of the session.
const (
	maxFound = 16
	maxScans = 16
)

// findFiles is the tracked files a find with args would give: those
// under its starting points named as its -name says, or a starting point
// that is itself a tracked file.
func (w *walk) findFiles(cs *catState, ss *session, args []string) []*tracked {
	starts := findStarts(args)
	if len(starts) == 0 {
		starts = []string{"."}
	}
	var names []string
	for i := 0; i+1 < len(args) && len(names) < maxNames; i++ {
		if args[i] == "-name" || args[i] == "-iname" {
			names = append(names, args[i+1])
		}
	}
	keys := make([]string, 0, len(starts))
	for _, s := range starts[:min(len(starts), maxNames)] {
		keys = append(keys, fileKey(cs.cwd, s))
	}
	under := func(t *tracked) bool {
		for _, k := range keys {
			if k == "" || !fullKey(t.key) || !fullKey(k) || t.key == k || strings.HasPrefix(t.key, k+"/") {
				return true
			}
		}
		return false
	}
	var out []*tracked
	add := func(list []*tracked) {
		for _, t := range list {
			if t.alias == "" && !t.dir && under(t) {
				out = append(out, t)
			}
		}
	}
	if len(names) == 0 {
		for _, k := range keys {
			if t := w.lookup(k); t != nil {
				add([]*tracked{t})
			}
		}
		return out
	}
	for _, name := range names {
		if !strings.ContainsAny(name, "*?[") {
			add(ss.names[name])
			continue
		}
		if w.caps.scans >= maxScans {
			continue
		}
		w.caps.scans++
		for base, list := range ss.names {
			if ok, err := path.Match(name, base); err == nil && ok {
				add(list)
			}
		}
	}
	// The names of a map come in no order; the findings must not depend
	// on it, nor on which of them fit the bound.
	sort.Slice(out, func(i, j int) bool { return out[i].key < out[j].key })
	return out[:min(len(out), maxFound)]
}

// fed raises the session rules for the files stage i of p runs from its
// standard input, stdin, which with piped set comes from the stage
// before: a shell or interpreter reading other files as its program,
// crontab reading a table, and xargs given names by echo or by find.
func (w *walk) fed(cs *catState, p []view, i int, stdin content, piped bool) {
	v := &p[i]
	ss := w.session()
	if ss == nil {
		return
	}
	switch b := v.base; {
	case isInterpreter(b) || isVersioned(b, "php"):
		// cat a.sh | sh runs the file as sh < a.sh does, which runs reads.
		if piped && stdin.kind == copiedContent && runsStdin(v.c) && !checksOnly(v, b) {
			for _, src := range stdin.srcs {
				w.ran(cs, v, src, "runs, from its standard input,", interpreterLanguage(b), false, "")
			}
		}
	case b == "crontab":
		opts, ops := scanArgs(v.args, optSpec{short: "u", long: set("--user")})
		if stdin.kind == copiedContent && (len(ops) == 0 || ops[0] == "-") && !hasOpt(opts, "-l", "-r", "-e", "-V", "--help") {
			for _, src := range stdin.srcs {
				w.ran(cs, v, src, "crontab schedules the commands of", langCron, false, "")
			}
		}
	case b == "xargs":
		_, cmd := scanArgs(v.args, optSpec{short: "adEILnPs", long: set("--arg-file", "--delimiter", "--max-args", "--max-procs", "--replace")})
		replace := false
		for _, a := range cmd {
			replace = replace || a == "{}"
		}
		lang, ok := runsOperand(cmd, !replace)
		if !ok {
			return
		}
		switch {
		case stdin.kind == literalContent:
			f := strings.Fields(stdin.text[:min(len(stdin.text), maxPathLen)])
			for _, name := range f[:min(len(f), maxFound)] {
				w.ran(cs, v, name, "xargs runs", lang, false, "")
			}
		case piped && i > 0 && p[i-1].base == "find":
			for _, t := range w.findFiles(cs, ss, p[i-1].args) {
				w.raise(t, v, t.key, "xargs runs", lang, false, "")
			}
		}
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
)

// gitHooks are the programs git runs from its hooks directory.
var gitHooks = []string{
	"applypatch-msg", "pre-applypatch", "post-applypatch", "pre-commit", "pre-merge-commit", "prepare-commit-msg",
	"commit-msg", "post-commit", "pre-rebase", "post-checkout", "post-merge", "pre-push", "pre-receive", "update",
	"proc-receive", "post-receive", "post-update", "reference-transaction", "push-to-checkout", "pre-auto-gc",
	"post-rewrite", "sendemail-validate", "fsmonitor-watchman", "post-index-change",
}

var gitHookNames = set(gitHooks...)

// gitNetwork are the git commands that talk to another machine.
var gitNetwork = set("fetch", "pull", "push", "clone", "ls-remote", "remote", "submodule")

// gitRunsHooks are the git commands that run hooks.
var gitRunsHooks = set("commit", "merge", "push", "pull", "checkout", "switch", "rebase", "am", "cherry-pick", "revert", "gc")

// hooks raises the session rules for the hooks a git command runs or is
// told to run from now on: those of the directory git config
// core.hooksPath names, and for a command that runs hooks those of
// .git/hooks or of the directory its -c core.hooksPath= names.
func (w *walk) hooks(cs *catState, v *view, ss *session) {
	if len(ss.hooks) == 0 {
		return
	}
	dir, how := hooksPath(v.args), "git is told to run the hook"
	if dir == "" {
		sub, _ := gitSub(v.args)
		if !gitRunsHooks[sub] {
			return
		}
		dir, how = ".git/hooks", "git "+sub+" runs the hook"
		for i := 0; i+1 < len(v.args) && v.args[i] != sub; i++ {
			switch key, val, ok := strings.Cut(v.args[i+1], "="); {
			case v.args[i] == "-C":
				// The repository git is told to work in.
				dir = joinDir(v.args[i+1], ".git/hooks")
			case v.args[i] == "-c" && ok && strings.EqualFold(key, "core.hooksPath"):
				dir = val
			}
		}
	}
	// Only a hook that was written counts: a file tracked for itself,
	// not one that would lie in a downloaded directory.
	for _, name := range gitHooks {
		if t := w.lookup(fileKey(cs.cwd, joinDir(dir, name))); t != nil && !t.dir {
			w.raise(t, v, joinDir(dir, name), how, "", false, "")
		}
	}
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

// singleDash gives the long options named, which some programs of macOS
// write with one dash, a second one.
func singleDash(args []string, names ...string) []string {
	out := append([]string(nil), args...)
	for i, a := range out {
		for _, n := range names {
			if a == "-"+n {
				out[i] = "-" + a
			}
		}
	}
	return out
}

// unitDirs are the directories systemd loads units from, as keys.
var unitDirs = func() []string {
	out := []string{"~/.config/systemd/user", "~/.local/share/systemd/user"}
	for _, root := range systemdRoots {
		out = append(out, root+"/system", root+"/user")
	}
	return out
}()

// units raises the session rules for the units systemctl enables, starts,
// restarts or links: a unit file given by path, or one written this
// session to a directory systemd loads units from, with or without
// --user, together with its drop-in files and the service a timer,
// socket or path unit starts.
func (w *walk) units(cs *catState, v *view) {
	_, ops := scanArgs(v.args, systemctlSpec)
	if len(ops) < 2 || !unitVerbs[ops[0]] {
		return
	}
	ss := w.session()
	how := "systemctl " + ops[0] + " puts into effect the unit"
	for _, u := range ops[1:] {
		if strings.IndexByte(u, '/') >= 0 {
			w.ran(cs, v, u, how, langUnit, true, "")
			continue
		}
		if u == "" || len(u) > 255 || strings.ContainsAny(u, "$`*?[") {
			continue
		}
		if strings.IndexByte(u, '.') < 0 {
			u += ".service"
		}
		names := []string{u}
		dot := strings.LastIndexByte(u, '.')
		// A timer, socket or path unit starts the service of its name.
		if suffix := u[dot:]; suffix == ".timer" || suffix == ".socket" || suffix == ".path" {
			names = append(names, u[:dot]+".service")
		}
		// An instance such as backup@home.service is run from the template
		// backup@.service.
		if at := strings.IndexByte(u, '@'); at >= 0 && dot > at+1 {
			names = append(names, u[:at+1]+u[dot:])
		}
		for _, name := range names {
			for _, dir := range unitDirs {
				if t := w.lookup(dir + "/" + name); t != nil {
					w.raise(t, v, dir+"/"+name, how, langUnit, true, "")
				}
				// The files of NAME.d change what the unit runs.
				for _, t := range ss.dropins[dir+"/"+name+".d"] {
					w.raise(t, v, t.key, how, langUnit, true, "")
				}
			}
		}
	}
}

// unitVerbs are the systemctl commands that put a unit into effect.
var unitVerbs = set("enable", "start", "link", "restart", "reload-or-restart", "try-restart", "reenable")

// catFiles is the files whose text a word stands for: <(cat FILE...),
// $(cat FILE...), the same in backticks, and $(< FILE).
func catFiles(word string) []string {
	var inner string
	switch {
	case strings.HasPrefix(word, "<(") && strings.HasSuffix(word, ")"), strings.HasPrefix(word, "$(") && strings.HasSuffix(word, ")"):
		inner = word[2 : len(word)-1]
	case len(word) > 1 && word[0] == '`' && word[len(word)-1] == '`':
		inner = word[1 : len(word)-1]
	default:
		return nil
	}
	f := strings.Fields(inner)
	switch {
	case len(f) > 1 && f[0] == "cat":
		return f[1:min(len(f), 1+maxWriters)]
	case len(f) == 2 && f[0] == "<":
		return f[1:]
	case len(f) == 1 && len(f[0]) > 1 && f[0][0] == '<':
		return []string{f[0][1:]}
	}
	return nil
}

// dirKey is the directory p, read in dir, as a key, and empty when it is
// not known in full.
func dirKey(dir, p string) string {
	if k := fileKey(dir, p); fullKey(k) {
		return k
	}
	return ""
}

// ran raises the session rules when the file p, read in cs.cwd, is one
// the session wrote. lang is what the program that runs it reads it as,
// empty for what its path and first line say; unit says it is run as a
// systemd unit; base is the directory the program runs the file's
// commands in, when it is known: where make runs, and the context
// directory of a docker build.
func (w *walk) ran(cs *catState, v *view, p, how, lang string, unit bool, base string) {
	if t := w.lookup(fileKey(cs.cwd, p)); t != nil {
		w.raise(t, v, p, how, lang, unit, base)
	}
}

// lookup finds the file with the key k among the session's: by the key,
// by name when the directory of one of the two is not known, or as a file
// under a directory a download filled. A path through another name of a
// directory, a link or a copy, is read as the path it stands for.
func (w *walk) lookup(k string) *tracked { return w.resolve(k, 0) }

// maxHops bounds the names followed from one to the next.
const maxHops = 4

func (w *walk) resolve(k string, hops int) *tracked {
	ss := w.session()
	if ss == nil || k == "" || len(k) > maxPathLen || hops > maxHops {
		return nil
	}
	if w.mapped != nil && hops == 0 {
		if p := w.mappedTo(k); p != "" {
			if t := w.resolve(p, 1); t != nil {
				return t
			}
		}
	}
	t := ss.get(k)
	if t == nil {
		t = w.byName(ss, k, false)
	}
	switch {
	case t == nil, t.made:
	case t.alias != "":
		return w.resolve(t.alias, hops+1)
	default:
		return t
	}
	if ss.dirs == 0 {
		return nil
	}
	for i, n := len(k), 0; n < maxAncestors; n++ {
		i = strings.LastIndexByte(k[:i], '/')
		if i <= 0 {
			break
		}
		t := ss.get(k[:i])
		if t == nil {
			t = w.byName(ss, k[:i], true)
		}
		switch {
		case t == nil, t.made:
		case t.alias != "":
			if r := w.resolve(t.alias+k[i:], hops+1); r != nil {
				return r
			}
		case t.dir:
			return t
		}
	}
	// The root holds every path that is known in full.
	if t := ss.files["/"]; t != nil && t.dir && fullKey(k) {
		return t
	}
	return nil
}

// mappedTo is the file of the build directory that the path k of an image
// stands for, by w.mapped: k itself, or a file under a directory that was
// copied. Empty when there is none.
func (w *walk) mappedTo(k string) string {
	for i, n := len(k), 0; i > 0 && n < maxAncestors; n++ {
		if to, ok := w.mapped[k[:i]]; ok {
			return to + k[i:]
		}
		i = strings.LastIndexByte(k[:i], '/')
	}
	if to, ok := w.mapped[""]; ok && k[0] == '/' {
		return to + k
	}
	return ""
}

// refilled returns the directory above the file t that a download from a
// raw IP address, a paste site or a listed host was unpacked or copied
// into after t was recorded, if there is one: what t holds now is no
// longer known to be what the session wrote.
func (w *walk) refilled(t *tracked) *tracked {
	ss := w.session()
	if ss == nil || ss.dirs == 0 || t.dir || t.alias != "" || !fullKey(t.key) {
		return nil
	}
	k := t.key
	for i, n := len(k), 0; n < maxAncestors; n++ {
		if i = strings.LastIndexByte(k[:i], '/'); i <= 0 {
			break
		}
		if d := ss.files[k[:i]]; d != nil && d.loud && d.at > t.at {
			return d
		}
	}
	if d := ss.files["/"]; d != nil && d.loud && d.at > t.at {
		return d
	}
	return nil
}

// byName finds a file by name only: among the files recorded last under
// the base name of k, one whose key ends as k does or is the end of k,
// where the directory of one of the two is not known. Of several it is
// the most severe to run. With dirs, only directories count.
func (w *walk) byName(ss *session, k string, dirs bool) *tracked {
	var best *tracked
	rank := Info
	for _, c := range ss.names[baseName(k)] {
		if c.made || !nameMatch(c.key, k) || dirs && !c.dir && c.alias == "" {
			continue
		}
		r := Info
		if c.alias == "" && !c.dir {
			found, gaps := w.read(c, "", "")
			r = severityOf(found, c.gaps|gaps, c.decoded)
		}
		if c.downloaded {
			r = max(r, c.dlSev)
		}
		if best == nil || r > rank {
			best, rank = c, r
		}
	}
	if best != nil {
		ss.order.MoveToFront(best.el)
	}
	return best
}

// raise records that v runs the tracked file t, shown as p and read as
// lang by a program that runs its commands in base. A file this very
// event downloaded, unpacked or wrote from decoded data is left to the
// rules that read one command, which see the download and the decoding.
// One it wrote as plain text is read here like any other: no rule that
// reads one command reads what the command writes to a file, and writing
// a script and running it at once is the commonest shape there is.
func (w *walk) raise(t *tracked, v *view, p, how, lang string, unit bool, base string) {
	if d := w.refilled(t); d != nil {
		w.raise(d, v, p, how, lang, unit, base)
	}
	same := false
	if !w.inspect {
		earlier := false
		for _, s := range t.seqs {
			earlier = earlier || s != w.seq
		}
		same = !earlier && !t.loud
	}
	if same && (t.downloaded || t.dir || t.decoded) {
		return
	}
	if t.downloaded && (!t.reported || w.inspect) {
		from := ", which an earlier command of the session downloaded; its content is not known"
		if t.dir {
			from = ", in a directory that an earlier command of the session cloned or downloaded; told once for the directory"
		}
		w.hit(ruleExecutesDownloadedFile, t.dlSev, how+" "+p+from, t, v)
		t.reported = t.reported || !w.inspect
	}
	if t.dir {
		return
	}
	found, gaps := w.read(t, lang, base)
	gaps |= t.gaps
	switch sev := severityOf(found, gaps, t.decoded); {
	case sev >= Medium:
		w.hit(ruleExecutesFlaggedFile, sev, how+" "+p+describe(found, gaps, t.decoded, same), t, v)
	case unit && !t.downloaded && !same:
		rule := rulePersistenceSystemd
		if lang == langPlist {
			rule = rulePersistenceLaunchd
		}
		w.hit(rule, High, how+" "+p+", written earlier in the session", t, v)
	}
}

// describe says what is known about a content, for a message. same says
// the command that runs the file is the one that wrote it.
func describe(found []stored, gaps gap, decoded, same bool) string {
	var sb strings.Builder
	by, wrote := ", written earlier in the session", ", which an earlier command of the session wrote"
	if same {
		by, wrote = ", written by this same command", ", which this same command wrote"
	}
	top := make([]stored, 0, len(found))
	for _, f := range found {
		if f.sev >= Medium && (f.rule != ruleCredentialAccess || f.sev > Medium) {
			top = append(top, f)
		}
	}
	switch {
	case decoded:
		sb.WriteString(wrote)
		sb.WriteString(" with decoded data")
	case len(top) > 0:
		sb.WriteString(by)
		sb.WriteString(" with content that raised ")
		sort.SliceStable(top, func(i, j int) bool { return top[i].sev > top[j].sev })
		for n, f := range top[:min(len(top), 4)] {
			if n > 0 {
				sb.WriteString(", ")
			}
			sb.WriteString(f.rule)
			sb.WriteString(" (")
			sb.WriteString(f.sev.String())
			sb.WriteString(")")
		}
	default:
		sb.WriteString(by)
	}
	if gaps&gapUnread != 0 {
		sb.WriteString("; its content was not analysed, the command wrote or ran more files than are read")
	}
	if gaps&gapReduced != 0 {
		sb.WriteString("; the content was only partly analysed, the write reached the recorder as a reduced copy that holds only its head")
	}
	if gaps&gapCut != 0 {
		sb.WriteString("; the content was only partly analysed, its first 192 KiB and its last 64 KiB")
	}
	if gaps&gapChanged != 0 {
		sb.WriteString("; the content was only partly analysed, it was changed since or added to in parts")
	}
	if gaps&gapEvicted != 0 {
		sb.WriteString("; the content was only partly analysed, its text is no longer kept")
	}
	if gaps&gapLong != 0 {
		sb.WriteString("; the content was only partly analysed, its text is not kept and was not read as the file of the program that uses it")
	}
	if gaps&gapBase != 0 {
		sb.WriteString("; the content was only partly analysed, its text is not kept and was read as run from another directory")
	}
	if gaps&gapCommands != 0 {
		sb.WriteString("; the content was only partly analysed, it holds more commands than are read")
	}
	if gaps&gapIncludes != 0 {
		sb.WriteString("; the content was only partly analysed, it includes more than ")
		sb.WriteString(strconv.Itoa(maxIncludes))
		sb.WriteString(" files")
	}
	if gaps&gapPattern != 0 {
		sb.WriteString("; the content was only partly analysed, a pattern it includes files by matches more than ")
		sb.WriteString(strconv.Itoa(maxGlobMatches))
	}
	if gaps&gapPatterns != 0 {
		sb.WriteString("; the content was only partly analysed, the command has more than ")
		sb.WriteString(strconv.Itoa(maxScans))
		sb.WriteString(" patterns of file names searched")
	}
	if gaps&gapClosure != 0 {
		sb.WriteString("; the content was only partly analysed, it includes more than ")
		sb.WriteString(strconv.Itoa(maxClosure))
		sb.WriteString(" files in all")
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

// contentKey names one analysis: a text read as a language, and for a
// consumer's file with its commands run in base.
type contentKey struct {
	lang, base, text string
}

// analysed is the result of one analysis.
type analysed struct {
	found    []stored
	includes []string
	// gaps is what the analysis itself left unread: gapCommands and
	// gapIncludes.
	gaps gap
}

// closureKey names the reading of a file with what it includes.
type closureKey struct {
	t          *tracked
	lang, base string
}

type closure struct {
	found []stored
	gaps  gap
}

// baseOf is the directory the commands of the file with the key k run in
// when it is read as lang by a program that runs in base: for a Makefile
// and a Dockerfile base, or the file's own directory when base is not
// known, which is where make and docker build run by default. The
// commands of the other files run where the file does not say, or where
// its text says.
func baseOf(k, lang, base string) string {
	if lang != langMake && lang != langDocker {
		return ""
	}
	if base == "" {
		return parentKey(k)
	}
	return base
}

// read is the findings of t read as lang, empty for what its path and
// first line say, by a program that runs its commands in base, and what
// of it could not be read that way now, with the files it includes read
// as the same consumer's.
func (w *walk) read(t *tracked, lang, base string) ([]stored, gap) {
	if lang == "" {
		lang = t.lang
	}
	base = baseOf(t.key, lang, base)
	found, includes, gaps := w.readOwn(t, lang, base)
	if len(includes) == 0 {
		return found, gaps
	}
	k := closureKey{t, lang, base}
	if c, ok := w.caps.closures[k]; ok {
		return c.found, c.gaps
	}
	// The files it includes, and those they include, each once.
	found = append([]stored(nil), found...)
	seen := map[*tracked]bool{t: true}
	type item struct {
		t        *tracked
		includes []string
		depth    int
	}
	queue := []item{{t, includes, 0}}
	for len(queue) > 0 {
		it := queue[0]
		queue = queue[1:]
		dir := parentKey(it.t.key)
		if lang == langSSH {
			dir = "~/.ssh"
		}
		for _, inc := range it.includes {
			ins, g := w.included(dir, inc)
			gaps |= g
			for _, in := range ins {
				switch {
				case seen[in]:
				case len(seen) >= maxClosure:
					gaps |= gapClosure
				default:
					seen[in] = true
					more, incs, g := w.readOwn(in, lang, base)
					found, gaps = addStored(found, more), gaps|g|in.gaps
					if it.depth+1 < maxIncludeDepth {
						queue = append(queue, item{in, incs, it.depth + 1})
					}
				}
			}
		}
	}
	if w.caps.closures == nil {
		w.caps.closures = map[closureKey]closure{}
	}
	w.caps.closures[k] = closure{found, gaps}
	return found, gaps
}

// included is the tracked files an include of the path or pattern inc,
// read in dir, names, in the order of their keys, and what of them is
// left out: the matches of a pattern past maxGlobMatches, and those of the
// patterns past maxScans in one event.
func (w *walk) included(dir, inc string) ([]*tracked, gap) {
	ss := w.session()
	if ss == nil {
		return nil, 0
	}
	if !strings.ContainsAny(inc, "*?[") {
		if t := w.lookup(fileKey(dir, inc)); t != nil {
			return []*tracked{t}, 0
		}
		return nil, 0
	}
	// A pattern in the last name: the tracked files of that directory
	// whose name it matches.
	slash := strings.LastIndexByte(inc, '/')
	in := fileKey(dir, inc[:max(slash, 0)])
	if slash < 0 {
		in = dir
	}
	if strings.ContainsAny(inc[:max(slash, 0)], "*?[") || in == "" {
		return nil, 0
	}
	if w.caps.scans >= maxScans {
		return nil, gapPatterns
	}
	w.caps.scans++
	var out []*tracked
	for base, list := range ss.names {
		if ok, err := path.Match(inc[slash+1:], base); err != nil || !ok {
			continue
		}
		for _, t := range list {
			if parentKey(t.key) == in && t.alias == "" && !t.dir && !t.made {
				out = append(out, t)
			}
		}
	}
	// The names of a map come in no order: which files are read must not
	// depend on it.
	sort.Slice(out, func(i, j int) bool { return out[i].key < out[j].key })
	if len(out) > maxGlobMatches {
		return out[:maxGlobMatches], gapPattern
	}
	return out, 0
}

// readOwn is the findings of t itself read as lang with its commands run
// in base, the files that reading includes, and what could not be read
// now.
//
// The reading a file's path and first line call for is made when the
// file is written, and is never more than what running it as a program
// raises. A reading by another consumer, or by the same in another
// directory, is made when the file is first used so, from its text. For a
// file whose text is not kept it was made when the text was dropped, if
// the file looked like that consumer's then, see formats: what the file
// was found to hold as its own kind is added, without the findings that
// take any word of a file that is no script for a file read. Without such
// a reading the file is marked.
func (w *walk) readOwn(t *tracked, lang, base string) ([]stored, []string, gap) {
	if t.alias != "" || t.dir || t.made || t.busy {
		return nil, nil, 0
	}
	own := lang == t.lang && (!t.hasText || base == baseOf(t.key, lang, ""))
	switch {
	case own && !t.hasText && base != baseOf(t.key, lang, ""):
		// The reading was made for the file's own directory.
		return t.found, t.includes, gapBase
	case own && (t.done || !t.hasText):
		return t.found, t.includes, 0
	}
	var other *reading
	for i := range t.readings {
		if r := &t.readings[i]; r.lang == lang && (r.base == base || !t.hasText && other == nil) {
			other = r
		}
	}
	switch {
	case other != nil && t.hasText:
		return other.found, other.includes, other.gaps
	case other != nil && other.base != base:
		return addStored(without(t.found, wholeDropped), other.found), other.includes, other.gaps | gapBase
	case other != nil:
		return addStored(without(t.found, wholeDropped), other.found), other.includes, other.gaps
	case !t.hasText && consumed(lang):
		return without(t.found, wholeDropped), nil, gapLong
	case !t.hasText:
		return t.found, nil, 0
	}
	kind := capUse
	switch {
	case own && t.always:
		kind = capAlways
	case own && len(t.seqs) > 0 && t.seqs[len(t.seqs)-1] == w.seq:
		kind = capWrite
	}
	t.busy = true
	a, g := w.analyse(lang, base, t.text, kind, true)
	t.busy = false
	if g&gapUnread != 0 {
		// Nothing less than what the file was found to hold when it was
		// written; another event may have the room to read it. The reading
		// as the same kind of file in another directory is no gap.
		switch {
		case t.done && lang == t.lang:
			return t.found, t.includes, 0
		case t.done:
			return t.found, t.includes, g
		}
		return nil, nil, g
	}
	before := t.size()
	if own {
		t.found, t.includes, t.done, t.gaps = a.found, a.includes, true, t.gaps|g|a.gaps
	} else if len(t.readings) < maxReadings {
		t.readings = append(t.readings, reading{lang, strings.Clone(base), a.found, a.includes, g | a.gaps})
	}
	if t.el != nil && w.ss != nil && w.ss.files[t.key] == t {
		w.s.resize(w.ss, t.size()-before)
		w.fit()
	}
	return a.found, a.includes, g | a.gaps
}

// maxReadings bounds the readings kept for one file besides its own:
// those of a few consumers, directories and languages.
const maxReadings = 8

// analyse returns the findings of text read as lang, with its commands
// run in base, and what of it was not read: text past maxContentBytes is
// read at its two ends, and past the event's allowance of kind not at
// all. deep follows the tracked files the text runs.
func (w *walk) analyse(lang, base, text string, kind capKind, deep bool) (analysed, gap) {
	var gaps gap
	if len(text) > maxContentBytes {
		head, tail := headBytes, len(text)-tailBytes
		for k := 0; k < utf8.UTFMax-1 && !utf8.RuneStart(text[head]); k++ {
			head--
		}
		for k := 0; k < utf8.UTFMax-1 && tail < len(text) && !utf8.RuneStart(text[tail]); k++ {
			tail++
		}
		text, gaps = text[:head]+"\n"+text[tail:], gapCut
	}
	if strings.TrimSpace(text) == "" {
		return analysed{}, gaps
	}
	k := contentKey{lang, base, text}
	if got, ok := w.caps.contents[k]; ok {
		return got, gaps
	}
	c := w.caps
	switch kind {
	case capWrite:
		if c.written >= maxEventContents || c.read+len(text) > maxContentBytes {
			return analysed{}, gaps | gapUnread
		}
		c.written, c.read = c.written+1, c.read+len(text)
	case capUse:
		if c.used >= maxEventContents || c.usedBytes+len(text) > maxContentBytes {
			return analysed{}, gaps | gapUnread
		}
		c.used, c.usedBytes = c.used+1, c.usedBytes+len(text)
	}
	a := w.analysis(lang, base, text, deep)
	w.remember(k, a)
	return a, gaps
}

func (w *walk) remember(k contentKey, a analysed) {
	if w.caps.contents == nil {
		w.caps.contents = map[contentKey]analysed{}
	}
	w.caps.contents[k] = a
}

// site is where the commands a program takes from its file run.
type site struct {
	// dir is the directory they start in, as a key, empty when it is not
	// known; dirs, when set, gives it for each command instead.
	dir  string
	dirs []string
	// also and mapped are for the steps of a Dockerfile, see walk.
	also   string
	mapped map[string]string
}

// site is where the commands of c, taken from a file of lang whose
// program runs in base, run: a recipe where make does, a unit's commands
// in its WorkingDirectory, a Dockerfile's steps in the WORKDIR of the
// image, with the files of the context directory under the names its COPY
// steps give them. A crontab's commands and those of an ssh configuration
// run where the file does not say.
func (c *commands) site(lang, base string) *site {
	st := &site{}
	switch lang {
	case langMake:
		st.dir = base
	case langUnit, langPlist:
		if c.dir != "" && len(c.dir) <= maxPathLen {
			if k := dirPath(c.dir); fullKey(k) {
				st.dir = k
			}
		}
	case langDocker:
		st.dirs, st.also = c.dirs, base
		for _, cp := range c.copies {
			from, to := fileKey(base, cp.src), fileKey("", cp.dst)
			if from == "" || to == "" && cp.dst != "/" {
				continue
			}
			if st.mapped == nil {
				st.mapped = map[string]string{}
			}
			st.mapped[to] = from
		}
	}
	return st
}

// shellFound is the findings of text analysed as a shell script, with,
// when deep is set, what running the tracked files it runs would raise,
// the script run in dir as st says.
func (w *walk) shellFound(text string, deep bool, st *site, dir string) []stored {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	found := keepFindings(w.analyze(text))
	if deep {
		found = addStored(found, w.calls(text, st, dir))
	}
	return found
}

// shellEach is the findings of commands that each run in a shell of
// their own, at st, less those of the rules in drop. A command that is
// complete in itself and leaves nothing behind, see scoped, reads the
// same among others of its directory, and those are analysed together.
// One that is complete and changes directory or sets a variable stands
// among them in parentheses, as a subshell: the next command's shell
// knows nothing of the directory or the variable, but the files it
// downloads or writes are there for the commands after it. A command
// that is not complete, with a quote that is not closed, say, is
// analysed on its own, so that it cannot take in the commands after it;
// past the allowance of those, counted in spent, it gets the text rules
// only, and cut reports it. With loose set a complete command is read
// with the others as it is: that is for the lines of a text that is read
// whole as well.
func (w *walk) shellEach(cmds []string, st *site, deep bool, drop map[string]bool, loose bool, spent *int) (found []stored, cut bool) {
	type group struct {
		dir  string
		text strings.Builder
	}
	var groups []*group
	var rest strings.Builder
	for i, cmd := range cmds {
		dir := ""
		if deep {
			if dir = st.dir; st.dirs != nil {
				dir = st.dirs[i]
			}
		}
		var g *group
		whole, stateless := scoped(cmd)
		if whole {
			for _, o := range groups {
				if o.dir == dir {
					g = o
				}
			}
			if g == nil && len(groups) < maxGroups {
				g = &group{dir: dir}
				groups = append(groups, g)
			}
		}
		switch {
		case g != nil && (stateless || loose):
			g.text.WriteString(cmd)
			g.text.WriteByte('\n')
		case g != nil:
			// The line break keeps a comment at the end of the command
			// from taking the parenthesis.
			g.text.WriteString("( ")
			g.text.WriteString(cmd)
			g.text.WriteString("\n)\n")
		case *spent < maxEventLines:
			*spent++
			found = addStored(found, without(w.shellFound(cmd, deep, st, dir), drop))
		default:
			rest.WriteString(cmd)
			rest.WriteByte('\n')
		}
	}
	for _, g := range groups {
		found = addStored(found, without(w.shellFound(g.text.String(), deep, st, g.dir), drop))
	}
	if rest.Len() > 0 {
		found = addStored(found, without(keepFindings(programText(rest.String(), langOther, w.s.ind, w.raw)), drop))
	}
	return found, rest.Len() > 0
}

// wholeReading is the findings of a file read as shell text without
// knowledge of its format: as a whole, and line by line, a line ending in
// a backslash with the next, so that a line that cannot be read does not
// hide the others. The rules of wholeDropped are left out. It is the net
// under the reading of the commands a file's program runs: lines past
// its allowance get the text rules, and that is no gap.
func (w *walk) wholeReading(text string) []stored {
	k := contentKey{lang: "shell text", text: text}
	if got, ok := w.caps.contents[k]; ok {
		return got.found
	}
	var each []string
	lines(text, '\\', func(l string) {
		if strings.TrimSpace(l) != "" && len(each) < maxCommands {
			each = append(each, l)
		}
	})
	found, _ := w.shellEach(each, nil, false, wholeDropped, true, &w.caps.textLines)
	found = addStored(without(w.shellFound(text, false, nil, ""), wholeDropped), found)
	w.remember(k, analysed{found: found})
	return found
}

// analysis runs the analysis of one text as lang. A panic in it is the
// event's analysis-error, and is kept for the file too: content that
// cannot be analysed is not content that was found clean.
func (w *walk) analysis(lang, base, text string, deep bool) (a analysed) {
	if !w.raw {
		defer func() {
			if p := recover(); p != nil {
				w.fail("written content", p)
				a = analysed{found: keepFindings([]Finding{*w.caps.failed})}
			}
		}()
	}
	switch {
	case lang == LangShell:
		a.found = w.shellFound(text, deep, &site{}, w.start)
	case consumed(lang):
		// The commands the file's program runs are read first, and have
		// the first call on what the event may spend.
		c := commandsOf(lang, text)
		st := c.site(lang, base)
		hard, cut1 := w.shellEach(c.cmds, st, deep, nil, false, &w.caps.lines)
		named, cut2 := w.shellEach(c.named, st, deep, namedDropped, false, &w.caps.lines)
		soft, cut3 := w.shellEach(c.soft, nil, false, softDropped, false, &w.caps.lines)
		a.includes = c.includes
		// The angle brackets of a property list are redirections to a
		// shell, which would take the values of its keys for files written.
		var whole []stored
		if lang != langPlist {
			whole = w.wholeReading(text)
		}
		a.found = addStored(addStored(addStored(hard, named), soft), whole)
		if c.capped || cut1 || cut2 || cut3 {
			a.gaps |= gapCommands
		}
		if c.crowded {
			a.gaps |= gapIncludes
		}
	default:
		a.found = addStored(keepFindings(programText(text, lang, w.s.ind, w.raw)), w.shellFound(strings.Join(shellOuts(text, lang), "\n"), deep, &site{}, w.start))
	}
	return a
}

// consumerReadings is the readings of t with those of text, its content,
// as the file of each consumer it may be, see formats, added where t has
// none yet: for a file whose text is not kept, so that what such a
// program would run from it is still known. They are charged to the
// event's allowance of kind, and one that does not fit is not made.
func (w *walk) consumerReadings(t *tracked, text string, kind capKind, deep bool) []reading {
	out := t.readings
	for _, lang := range formats(t.key, text) {
		known := lang == t.lang
		for _, r := range out {
			known = known || r.lang == lang
		}
		if known {
			continue
		}
		base := baseOf(t.key, lang, "")
		if a, g := w.analyse(lang, base, text, kind, deep); g&gapUnread == 0 {
			out = append(out, reading{lang, base, a.found, a.includes, g | a.gaps})
		}
	}
	return out
}

// calls reads shell text of a file, run in dir as st says, for the
// tracked files it runs, and returns what running them would raise: a
// script that runs a flagged script is flagged as it is.
func (w *walk) calls(shell string, st *site, dir string) []stored {
	ss := w.session()
	if shell == "" || ss == nil || w.depth >= maxInspectDepth {
		return nil
	}
	in := &walk{s: w.s, seq: w.seq, analyze: w.analyze, raw: w.raw, caps: w.caps, clk: w.clk, inspect: true, depth: w.depth + 1,
		id: w.id, ss: ss, start: dir, also: st.also, mapped: st.mapped, command: shell}
	in.shell(shell)
	var out []stored
	for _, rule := range []string{ruleExecutesFlaggedFile, ruleExecutesDownloadedFile, rulePersistenceSystemd, rulePersistenceLaunchd} {
		if h, ok := in.hits[rule]; ok {
			out = append(out, stored{rule, h.sev})
		}
	}
	return out
}
