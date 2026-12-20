package detect

import (
	"encoding/json"
	"path"
	"sort"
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
			w.ran(cs, v, cs.expandWord(stdinFile(v.c)), "runs, from its standard input,", lang, false)
		default:
			refs := interpreterRefs(v, b)
			if len(refs) == 0 {
				break
			}
			// bash <(cat a.sh) runs a.sh.
			if inner, ok := strings.CutPrefix(refs[0].path, "<("); ok {
				if f := strings.Fields(strings.TrimSuffix(inner, ")")); len(f) > 1 && f[0] == "cat" {
					for _, src := range f[1:min(len(f), 1+maxWriters)] {
						w.ran(cs, v, src, "runs, through a substitution,", lang, false)
					}
				}
				break
			}
			w.ran(cs, v, refs[0].path, "runs", lang, false)
		}
	case b == "make" || b == "gmake":
		opts, _ := scanArgs(v.args, makeSpec)
		named, dir := false, "."
		for _, o := range opts {
			switch {
			case !o.hasVal:
			case o.name == "-f" || o.name == "--file" || o.name == "--makefile":
				named = true
				w.ran(cs, v, o.val, "make runs the recipes of", langMake, false)
			case o.name == "-C" || o.name == "--directory":
				dir = o.val
			}
		}
		for _, name := range []string{"GNUmakefile", "makefile", "Makefile"} {
			if !named && len(ss.names[name]) > 0 {
				w.ran(cs, v, joinDir(dir, name), "make runs the recipes of", langMake, false)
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
		named := false
		for _, o := range opts {
			if o.hasVal && (o.name == "-f" || o.name == "--file") {
				named = true
				w.ran(cs, v, o.val, b+" build runs the steps of", langDocker, false)
			}
		}
		// Without -f the Dockerfile of the context directory is built.
		if ctx := ops[len(ops)-1]; !named && len(ops) > at+1 && len(ss.names["Dockerfile"]) > 0 {
			w.ran(cs, v, joinDir(ctx, "Dockerfile"), b+" build runs the steps of", langDocker, false)
		}
	case b == "ssh":
		w.ran(cs, v, sshConfigFile(v.args), "ssh runs the commands configured in", langSSH, false)
	case b == "crontab":
		opts, ops := scanArgs(v.args, optSpec{short: "u", long: set("--user")})
		if len(ops) > 0 && ops[0] != "-" && !hasOpt(opts, "-l", "-r", "-e", "-V", "--help") {
			w.ran(cs, v, ops[0], "crontab schedules the commands of", langCron, false)
		}
	case b == "git":
		w.hooks(cs, v, ss)
	case b == "systemctl":
		w.units(cs, v)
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
					w.raise(t, v, t.key, "find runs", lang, false)
				}
			}
			break
		}
	}
	if strings.IndexByte(v.name, '/') >= 0 {
		w.ran(cs, v, v.name, "runs", "", false)
		return
	}
	// A bare name is found on PATH: a tracked file of that name put into
	// a bin directory is what it runs.
	for _, t := range ss.names[v.name] {
		if dir := parentKey(t.key); t.alias == "" && !t.dir && (strings.HasSuffix(dir, "/bin") || strings.HasSuffix(dir, "/sbin")) {
			w.raise(t, v, t.key, "runs", "", false)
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
			if len(out) < maxFound && t.alias == "" && !t.dir && under(t) {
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
	// on it.
	sort.Slice(out, func(i, j int) bool { return out[i].key < out[j].key })
	return out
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
				w.ran(cs, v, src, "runs, from its standard input,", interpreterLanguage(b), false)
			}
		}
	case b == "crontab":
		opts, ops := scanArgs(v.args, optSpec{short: "u", long: set("--user")})
		if stdin.kind == copiedContent && (len(ops) == 0 || ops[0] == "-") && !hasOpt(opts, "-l", "-r", "-e", "-V", "--help") {
			for _, src := range stdin.srcs {
				w.ran(cs, v, src, "crontab schedules the commands of", langCron, false)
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
				w.ran(cs, v, name, "xargs runs", lang, false)
			}
		case piped && i > 0 && p[i-1].base == "find":
			for _, t := range w.findFiles(cs, ss, p[i-1].args) {
				w.raise(t, v, t.key, "xargs runs", lang, false)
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

// gitRunsHooks are the git commands that run hooks.
var gitRunsHooks = set("commit", "merge", "push", "pull", "checkout", "switch", "rebase", "am", "cherry-pick", "revert", "gc")

// hooks raises the session rules for the hooks a git command runs or is
// told to run from now on: those of the directory git config
// core.hooksPath names, and for a command that runs hooks those of
// .git/hooks or of the directory its -c core.hooksPath= names.
func (w *walk) hooks(cs *catState, v *view, ss *session) {
	if len(ss.hooks) == 0 && ss.dirs == 0 {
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
			if key, val, ok := strings.Cut(v.args[i+1], "="); v.args[i] == "-c" && ok && strings.EqualFold(key, "core.hooksPath") {
				dir = val
			}
		}
	}
	key := fileKey(cs.cwd, dir)
	switch {
	case key == "":
	case ss.hooks[key] > 0:
		for _, name := range gitHooks {
			if t := ss.get(key + "/" + name); t != nil && t.alias == "" {
				w.raise(t, v, joinDir(dir, name), how, "", false)
			}
		}
	case !fullKey(key):
		for _, name := range gitHooks {
			w.ran(cs, v, joinDir(dir, name), how, "", false)
		}
	case ss.dirs > 0:
		// No hook was written there; the directory may be another name of
		// one that has them, or lie in a download.
		for _, name := range gitHooks[:4] {
			w.ran(cs, v, joinDir(dir, name), how, "", false)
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
			w.ran(cs, v, u, how, langUnit, true)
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
				if t := w.lookup(dir + "/" + name); t != nil {
					w.raise(t, v, dir+"/"+name, how, langUnit, true)
				}
			}
		}
	}
}

// ran raises the session rules when the file p, read in cs.cwd, is one
// the session wrote. lang is what the program that runs it reads it as,
// empty for what its path and first line say; unit says it is run as a
// systemd unit.
func (w *walk) ran(cs *catState, v *view, p, how, lang string, unit bool) {
	if t := w.lookup(fileKey(cs.cwd, p)); t != nil {
		w.raise(t, v, p, how, lang, unit)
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
	t := ss.get(k)
	if t == nil {
		t = w.byName(ss, k, false)
	}
	switch {
	case t == nil:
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
		case t == nil:
		case t.alias != "":
			if r := w.resolve(t.alias+k[i:], hops+1); r != nil {
				return r
			}
		case t.dir:
			return t
		}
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
		if !nameMatch(c.key, k) || dirs && !c.dir && c.alias == "" {
			continue
		}
		r := Info
		if c.alias == "" && !c.dir {
			found, gaps := w.read(c, "")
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
// lang. A file whose content this very event wrote is left to the rules
// that read one command.
func (w *walk) raise(t *tracked, v *view, p, how, lang string, unit bool) {
	if !w.inspect {
		earlier := false
		for _, s := range t.seqs {
			earlier = earlier || s != w.seq
		}
		if !earlier {
			return
		}
	}
	if t.downloaded && (!t.reported || w.inspect) {
		from := ", which an earlier command of the session downloaded; its content is not known"
		switch {
		case t.dir && t.dlSev == Low:
			from = ", in a repository that an earlier command of the session cloned; told once for the clone"
		case t.dir:
			from = ", in a directory that an earlier command of the session downloaded; its content is not known"
		}
		w.hit(ruleExecutesDownloadedFile, t.dlSev, how+" "+p+from, t, v)
		t.reported = t.reported || !w.inspect
	}
	if t.dir {
		return
	}
	found, gaps := w.read(t, lang)
	gaps |= t.gaps
	switch sev := severityOf(found, gaps, t.decoded); {
	case sev >= Medium:
		w.hit(ruleExecutesFlaggedFile, sev, how+" "+p+describe(found, gaps, t.decoded), t, v)
	case unit && !t.downloaded:
		w.hit(rulePersistenceSystemd, High, how+" "+p+", written earlier in the session", t, v)
	}
}

// describe says what is known about a content, for a message.
func describe(found []stored, gaps gap, decoded bool) string {
	var sb strings.Builder
	top := make([]stored, 0, len(found))
	for _, f := range found {
		if f.sev >= Medium && (f.rule != ruleCredentialAccess || f.sev > Medium) {
			top = append(top, f)
		}
	}
	switch {
	case decoded:
		sb.WriteString(", which an earlier command of the session wrote with decoded data")
	case len(top) > 0:
		sb.WriteString(", written earlier in the session with content that raised ")
		sort.SliceStable(top, func(i, j int) bool { return top[i].sev > top[j].sev })
		for n, f := range top[:min(len(top), 4)] {
			if n > 0 {
				sb.WriteString(", ")
			}
			sb.WriteString(f.rule + " (" + f.sev.String() + ")")
		}
	default:
		sb.WriteString(", written earlier in the session")
	}
	if gaps&gapUnread != 0 {
		sb.WriteString("; its content was not analysed, the command wrote or ran more files than are read")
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

// contentKey names one analysis: a text read as a language, with or
// without the tracked files it runs followed.
type contentKey struct {
	lang, text string
	deep       bool
}

// read is the findings of t read as lang, empty for what its path and
// first line say, and what could not be read of it now. A reading is
// made once and kept with the file. Without its text a file has only the
// findings of the reading made when the text was dropped.
func (w *walk) read(t *tracked, lang string) ([]stored, gap) {
	if lang == "" || lang == t.lang || !t.hasText {
		if t.done || !t.hasText {
			return t.found, 0
		}
		lang = t.lang
	} else {
		for _, r := range t.readings {
			if r.lang == lang {
				return r.found, 0
			}
		}
	}
	// A file that runs itself is read once.
	if t.busy {
		return nil, 0
	}
	t.busy = true
	found, gaps := w.analyse(lang, t.text, false, true)
	t.busy = false
	if gaps&gapUnread != 0 {
		// Another event may have the room to read it.
		return nil, gaps
	}
	before := t.size()
	if lang == t.lang {
		t.found, t.done, t.gaps = found, true, t.gaps|gaps
	} else if len(t.readings) < maxNames {
		t.readings = append(t.readings, reading{lang, found})
	}
	if t.el != nil && w.ss != nil && w.ss.files[t.key] == t {
		w.s.resize(w.ss, t.size()-before)
		w.fit()
	}
	return found, gaps
}

// analyse returns the findings of text read as lang, and what of it was
// not read: text past maxContentBytes is read at its two ends, and past
// the event's allowance not at all unless always is set. deep follows the
// tracked files the text runs.
func (w *walk) analyse(lang, text string, always, deep bool) ([]stored, gap) {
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
		return nil, gaps
	}
	k := contentKey{lang, text, deep}
	if got, ok := w.caps.contents[k]; ok {
		return got, gaps
	}
	if !always && (len(w.caps.contents) >= maxEventContents || w.caps.read+len(text) > maxContentBytes) {
		return nil, gaps | gapUnread
	}
	w.caps.read += len(text)
	fs, shell := w.analysis(lang, text)
	found := keepFindings(fs)
	if deep {
		found = addStored(found, w.calls(shell))
	}
	if w.caps.contents == nil {
		w.caps.contents = map[contentKey][]stored{}
	}
	w.caps.contents[k] = found
	return found, gaps
}

// analysis runs the analysis of one text as lang, and returns with the
// findings the shell commands found in it. A panic in it is the event's
// analysis-error, and is kept for the file too: content that cannot be
// analysed is not content that was found clean.
func (w *walk) analysis(lang, text string) (out []Finding, shell string) {
	if !w.raw {
		defer func() {
			if p := recover(); p != nil {
				w.fail("written content", p)
				out = []Finding{*w.caps.failed}
			}
		}()
	}
	switch lang {
	case LangShell:
		return w.analyze(text), text
	case langCron:
		shell = strings.Join(cronCommands(text), "\n")
	case langSSH:
		shell = strings.Join(sshCommands(text), "\n")
	case langUnit:
		shell = strings.Join(unitCommands(text), "\n")
	case langMake:
		shell = strings.Join(makeCommands(text), "\n")
	case langDocker:
		shell = strings.Join(dockerCommands(text), "\n")
	default:
		out = programText(text, lang, w.s.ind, w.raw)
		shell = strings.Join(shellOuts(text, lang), "\n")
	}
	if strings.TrimSpace(shell) == "" {
		return out, ""
	}
	return append(out, w.analyze(shell)...), shell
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

// calls reads shell text of a file for the tracked files it runs, and
// returns what running them would raise: a script that runs a flagged
// script is flagged as it is.
func (w *walk) calls(shell string) []stored {
	ss := w.session()
	if shell == "" || ss == nil || ss.order.Len() < 2 || w.depth >= maxInspectDepth {
		return nil
	}
	in := &walk{s: w.s, seq: w.seq, analyze: w.analyze, raw: w.raw, caps: w.caps, inspect: true, depth: w.depth + 1,
		id: w.id, ss: ss, start: w.start, command: shell}
	in.shell(shell)
	var out []stored
	for _, rule := range []string{ruleExecutesFlaggedFile, ruleExecutesDownloadedFile, rulePersistenceSystemd} {
		if h, ok := in.hits[rule]; ok {
			out = append(out, stored{rule, h.sev})
		}
	}
	return out
}

// lines calls fn with each line of text, a line ending in a backslash
// taken together with the next when joined is set.
func lines(text string, joined bool, fn func(line string)) {
	for len(text) > 0 {
		end := 0
		for {
			nl := strings.IndexByte(text[end:], '\n')
			if nl < 0 {
				end = len(text)
				break
			}
			end += nl + 1
			if !joined || end < 2 || text[end-2] != '\\' {
				break
			}
		}
		fn(strings.TrimRight(text[:end], "\n"))
		text = text[end:]
	}
}

// cutFields is s without its first n blank-separated fields.
func cutFields(s string, n int) string {
	for ; n > 0; n-- {
		s = strings.TrimLeft(s, " \t")
		i := strings.IndexAny(s, " \t")
		if i < 0 {
			return ""
		}
		s = s[i:]
	}
	return strings.TrimLeft(s, " \t")
}

// cronCommands is the commands of a crontab: each line without its five
// schedule fields, or without its @reboot kind of word. Comments and
// variable assignments are no commands.
func cronCommands(text string) []string {
	var out []string
	lines(text, false, func(l string) {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '#' {
			return
		}
		if eq := strings.IndexByte(l, '='); eq > 0 && l[0] != '@' && isAssignment(strings.TrimSpace(l[:eq])+"=") {
			return
		}
		n := 5
		if l[0] == '@' {
			n = 1
		}
		if cmd := cutFields(l, n); cmd != "" {
			out = append(out, cmd)
		}
	})
	return out
}

// sshCommands is the commands an ssh configuration has ssh run on this
// machine: the values of ProxyCommand, LocalCommand and KnownHostsCommand
// and the command of Match exec. Every other line names no command.
func sshCommands(text string) []string {
	var out []string
	lines(text, false, func(l string) {
		l = strings.TrimSpace(l)
		n := 0
		for n < len(l) && isAlnum(l[n]) {
			n++
		}
		val := strings.TrimSpace(strings.TrimPrefix(strings.TrimLeft(l[n:], " \t"), "="))
		switch strings.ToLower(l[:n]) {
		case "proxycommand", "localcommand", "knownhostscommand":
			if len(val) > 1 && val[0] == '"' && val[len(val)-1] == '"' {
				val = val[1 : len(val)-1]
			}
			if val != "" && !strings.EqualFold(val, "none") {
				out = append(out, val)
			}
		case "match":
			for rest := val; rest != ""; {
				var word string
				word, rest, _ = strings.Cut(strings.TrimLeft(rest, " \t"), " ")
				if !strings.EqualFold(word, "exec") {
					continue
				}
				rest = strings.TrimLeft(rest, " \t")
				if cmd, _, ok := stringLiteral(rest, 0); ok {
					out = append(out, cmd)
				} else if cmd, _, _ := strings.Cut(rest, " "); cmd != "" {
					out = append(out, cmd)
				}
				return
			}
		}
	})
	return out
}

// unitCommands is the commands of a systemd unit: the values of its Exec
// lines, without the prefixes that change how the command is run.
func unitCommands(text string) []string {
	var out []string
	lines(text, true, func(l string) {
		key, val, ok := strings.Cut(l, "=")
		if !ok || !strings.HasPrefix(strings.TrimSpace(key), "Exec") {
			return
		}
		if cmd := strings.TrimLeft(val, " \t-@+!:"); cmd != "" {
			out = append(out, cmd)
		}
	})
	return out
}

// makeVars turns what make expands before the shell sees a recipe into
// something the shell can read: $$ is the shell's $, and an automatic
// variable is a word.
var makeVars = strings.NewReplacer("$$", "$", "$@", "_", "$<", "_", "$^", "_", "$?", "_", "$*", "_", "$+", "_", "$|", "_", "$%", "_")

// makeCommands is the recipe lines of a Makefile, without the prefixes
// that change how make runs them.
func makeCommands(text string) []string {
	var out []string
	lines(text, true, func(l string) {
		if l == "" || l[0] != '\t' {
			return
		}
		if cmd := strings.TrimLeft(l, "\t @-+"); cmd != "" {
			out = append(out, makeVars.Replace(cmd))
		}
	})
	return out
}

// dockerCommands is the commands of a Dockerfile's RUN steps: the text of
// the shell form, and the words of the exec form.
func dockerCommands(text string) []string {
	var out []string
	lines(text, true, func(l string) {
		l = strings.TrimSpace(l)
		if len(l) < 4 || !strings.EqualFold(l[:3], "RUN") || !isSpace(l[3]) {
			return
		}
		cmd := strings.TrimSpace(l[4:])
		for strings.HasPrefix(cmd, "--") {
			cmd = cutFields(cmd, 1)
		}
		var argv []string
		if strings.HasPrefix(cmd, "[") && json.Unmarshal([]byte(cmd), &argv) == nil {
			for i, a := range argv {
				argv[i] = requote(a)
			}
			cmd = strings.Join(argv, " ")
		}
		if cmd != "" {
			out = append(out, cmd)
		}
	})
	return out
}

// shellCalls are the functions that hand their argument to a shell, or
// run it as a command, in python, node, perl, ruby and php.
var shellCalls = set(
	"system", "popen", "exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync", "shell_exec", "passthru",
	"proc_open", "Popen", "check_call", "check_output", "getoutput", "getstatusoutput", "run", "call",
)

// maxShellOuts bounds the commands read out of one program text.
const maxShellOuts = 64

// shellOuts is the commands a program in lang hands to a shell, as far
// as they are strings written out: the argument of a call such as
// os.system, subprocess.run or execSync, as one string or as a list of
// words, of which the one after -c is the command; and in perl, ruby and
// php what stands between backticks or after system and exec.
func shellOuts(text, lang string) []string {
	var out []string
	add := func(cmd string) {
		if strings.TrimSpace(cmd) != "" && len(cmd) <= maxFileText && len(out) < maxShellOuts {
			out = append(out, cmd)
		}
	}
	subprocess := strings.Contains(text, "subprocess")
	for i := 0; i < len(text) && len(out) < maxShellOuts; i++ {
		switch text[i] {
		case '\'', '"':
			// A string that is no argument of such a call is passed over,
			// so that a call named inside it is not read as one. A quote
			// whose string would run over a line is no string.
			if _, next, ok := stringLiteral(text, i); ok && (strings.IndexByte(text[i:next], '\n') < 0 || strings.HasPrefix(text[i:], text[i:i+1]+text[i:i+1])) {
				i = next - 1
			}
			continue
		case '(':
		default:
			continue
		}
		start := i
		for start > 0 && i-start < 24 && isWordByte(text[start-1]) {
			start--
		}
		name := text[start:i]
		if !shellCalls[name] || (name == "run" || name == "call") && !subprocess {
			continue
		}
		first, next, ok := stringLiteral(text, i+1)
		words, after := literalList(text, i+1)
		switch {
		case ok:
			// spawn('sh', ['-c', 'the command']).
			if k := skipBlanks(text, next); k < len(text) && text[k] == ',' {
				if rest, end := literalList(text, k+1); len(rest) > 0 {
					add(commandOf(append([]string{first}, rest...)))
					i = max(i, end-1)
					continue
				}
			}
			add(first)
			i = max(i, next-1)
		case len(words) > 0:
			add(commandOf(words))
			i = max(i, after-1)
		}
	}
	if lang != LangPerl && lang != langRuby && lang != langPHP {
		return out
	}
	for i := 0; i < len(text) && len(out) < maxShellOuts; {
		open := strings.IndexByte(text[i:], '`')
		if open < 0 {
			break
		}
		i += open + 1
		end := strings.IndexAny(text[i:], "`\n")
		if end < 0 {
			break
		}
		if text[i+end] == '`' {
			add(text[i : i+end])
		}
		i += end + 1
	}
	for _, name := range []string{"system", "exec"} {
		for i := 0; i < len(text) && len(out) < maxShellOuts; {
			at := strings.Index(text[i:], name+" ")
			if at < 0 {
				break
			}
			i += at + len(name) + 1
			if cmd, next, ok := stringLiteral(text, i); ok {
				add(cmd)
				i = next
			}
		}
	}
	return out
}

// literalList reads a list of quoted strings in brackets that starts at
// s[i], after blanks, and returns them with the index past the last one
// read. It stops at the first element that is no string.
func literalList(s string, i int) ([]string, int) {
	i = skipBlanks(s, i)
	if i >= len(s) || s[i] != '[' {
		return nil, i
	}
	i++
	var out []string
	for len(out) < maxShellOuts {
		lit, next, ok := stringLiteral(s, i)
		if !ok {
			break
		}
		out = append(out, lit)
		i = skipBlanks(s, next)
		if i >= len(s) || s[i] != ',' {
			break
		}
		i++
	}
	return out, i
}

// commandOf is the command a list of words runs: the word after -c when
// a shell is given one, and otherwise the words as a command line.
func commandOf(words []string) string {
	for i, w := range words[:len(words)-1] {
		if w == "-c" {
			return words[i+1]
		}
	}
	quoted := make([]string, len(words))
	for i, w := range words {
		quoted[i] = requote(w)
	}
	return strings.Join(quoted, " ")
}
