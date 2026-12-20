package detect

import (
	"sort"
	"strings"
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
