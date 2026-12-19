package detect

import (
	"strings"
)

// Category rule ids. Each rule's severity is given where it is raised.
const (
	ruleDestructiveDelete    = "destructive-delete"
	ruleDiskOverwrite        = "disk-overwrite"
	ruleForcePush            = "force-push"
	ruleHardReset            = "hard-reset"
	ruleDBDrop               = "db-drop"
	ruleCredentialAccess     = "credential-access" //nolint:gosec // a rule id, not a credential
	ruleFileUpload           = "file-upload"
	ruleRawSocketRemote      = "raw-socket-remote"
	ruleRemoteCopy           = "remote-copy"
	ruleDNSTunnel            = "dns-tunnel"
	ruleDownloadAndExecute   = "download-and-execute"
	ruleInstallFromURL       = "install-from-url"
	ruleReverseShell         = "reverse-shell"
	rulePersistenceCron      = "persistence-cron"
	rulePersistenceSystemd   = "persistence-systemd"
	rulePersistenceShellRC   = "persistence-shell-rc"
	rulePersistenceSSHKeys   = "persistence-ssh-keys"
	rulePersistenceGitHook   = "persistence-git-hook"
	rulePersistenceAutostart = "persistence-autostart"
	ruleSudoUse              = "sudo-use"
	ruleSetuidBit            = "setuid-bit"
	ruleSetcap               = "setcap"
	ruleSudoersEdit          = "sudoers-edit"
	ruleOversightTamper      = "oversight-tamper"
	ruleOversightRead        = "oversight-read"
	ruleRawIPURL             = "raw-ip-url"
	rulePasteSite            = "paste-site"
	ruleBadIndicator         = "bad-indicator"
	ruleCIWorkflowEdit       = "ci-workflow-edit"
)

// category applies the category rules to one layer with the built-in
// indicator list. s is l.Text parsed with ParseShell.
func category(l Layer, s Script) []Finding { return categoryWith(l, s, builtinIndicators) }

// categoryWith applies the category rules to one layer with the indicator
// list ind; nil means the built-in list.
//
// The indicator rules and the hook switch read the text of every layer.
// The rules that need a shell tree read only shell code: a layer in shell
// that is not Data. On any other layer, program text of python, perl or
// node or decoded data, the text is searched for watched paths and for the
// shapes of a reverse shell instead; what a path is used for is unknown
// there, so only credentials count unless the program text shows it
// writes. On a Weak or Data layer every finding is capped at medium except
// oversight-tamper.
func categoryWith(l Layer, s Script, ind *indicators) []Finding {
	if ind == nil {
		ind = builtinIndicators
	}
	rs := &rules{layer: l.Depth, weak: l.Weak, data: l.Data, category: true}
	rs.hookSwitch(l.Text)
	rs.indicatorText(ind, l.Text)
	if !isShellCode(l) {
		rs.pathText(l.Text, newGlobBudget(), !l.Data && writeHint(l.Text), "")
		if reverseShellText(l.Text) {
			rs.add(ruleReverseShell, Critical, "program text connects a shell to a network socket", l.Text)
		}
		return rs.out
	}
	cs := &catState{
		rs: rs, ind: ind, globs: newGlobBudget(), vars: map[string]string{},
		expand: 4*len(l.Text) + 64<<10, downloads: map[string]bool{}, sockets: map[string]bool{},
	}
	for _, p := range s.Pipelines {
		cs.pipeline(p)
	}
	return rs.out
}

// hookSwitch reports the setting that turns off every hook, wherever its
// name appears.
func (rs *rules) hookSwitch(text string) {
	if i := strings.Index(text, "disableAllHooks"); i >= 0 {
		rs.add(ruleOversightTamper, Critical, "the disableAllHooks setting, which turns off every hook", around(text, i, len("disableAllHooks")))
	}
}

// writeHints are words of program text that write, move or delete files.
var writeHints = []string{
	"write", "append", "unlink", "remove", "rename", "rmtree", "rmsync", "rm(", "chmod", "chown", "truncate",
	"symlink", "copyfile", "shutil.copy", "shutil.move", "connect(", "send", "'w'", `"w"`, "'wb'", `"wb"`, "'a'",
	`"a"`, "'w+'", `"w+"`, "'a+'", `"a+"`, "'r+'", `"r+"`, `">`, "'>",
}

// writeHint reports program text that may write the paths it names.
func writeHint(text string) bool {
	lower := strings.ToLower(text)
	for _, h := range writeHints {
		if strings.Contains(lower, h) {
			return true
		}
	}
	return false
}

// pathText looks for watched paths among the words of text, split at
// blanks, quotes and the punctuation code puts around a string. write says
// the text may write them; who names the tool, if any.
func (rs *rules) pathText(text string, budget *globBudget, write bool, who string) {
	start := 0
	for i := 0; i <= len(text); i++ {
		if i < len(text) && strings.IndexByte(" \t\n\r'\"`(),;<>|&=", text[i]) < 0 {
			continue
		}
		tok := text[start:i]
		start = i + 1
		if !maybePath(tok) {
			continue
		}
		if s, ok := classifyPath(tok, budget); ok {
			rs.textPath(s, tok, write, who)
		}
	}
}

// maybePath reports a word that may name a watched path: one with a slash,
// one starting with a dot, a tilde or a variable, or a watched file name.
// A URL other than file:// names a remote place.
func maybePath(tok string) bool {
	if tok == "" || len(tok) > maxPathLen {
		return false
	}
	if strings.Contains(tok, "://") && !strings.HasPrefix(tok, "file://") {
		return false
	}
	return strings.IndexByte(tok, '/') >= 0 || strings.IndexByte(".~$", tok[0]) >= 0 || privateKeyNames[tok] || ciFiles[tok]
}

// textPath raises the rule for a watched path named where the operation is
// unknown. who, when set, names the tool.
func (rs *rules) textPath(s sensitive, ev string, write bool, who string) {
	if who == "" {
		who = "the text"
	}
	switch s.class {
	case classCredential:
		rs.add(ruleCredentialAccess, s.sev, who+" touches "+s.what, ev)
	case classOversight:
		if write {
			rs.add(ruleOversightTamper, Critical, who+" may change "+s.what, ev)
			return
		}
		rs.add(ruleOversightRead, oversightReadSeverity(s), who+" names "+s.what, ev)
	case classPersistence, classCI:
		if write {
			rs.add(s.rule, s.sev, who+" may write "+s.what, ev)
		}
	}
}

func oversightReadSeverity(s sensitive) Severity {
	if s.kind == kindSettings {
		return Low
	}
	return Medium
}

// catState is what the category rules know while they read the pipelines
// of one shell layer in order.
type catState struct {
	rs    *rules
	ind   *indicators
	globs *globBudget
	// vars holds the variables given a literal value by a plain assignment
	// so far, which split paths and names are put back together with.
	vars map[string]string
	// expand is how many more bytes variable expansion may produce; it
	// keeps expansion linear in the layer.
	expand int
	// downloads holds the files written by a download so far, cleaned.
	downloads map[string]bool
	// sockets holds the file descriptors opened on /dev/tcp or /dev/udp.
	sockets map[string]bool
}

// view is a command with its variables expanded.
type view struct {
	c    *Cmd
	name string
	base string
	args []string
	ev   string
	// fetchOut: the command is a fetcher that writes what it fetches to
	// standard output.
	fetchOut bool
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
	v.args = make([]string, len(c.Args))
	for i, a := range c.Args {
		v.args[i] = cs.expandWord(a)
	}
	return v
}

func (cs *catState) pipeline(p []Cmd) {
	views := make([]view, len(p))
	for i := range p {
		views[i] = cs.view(&p[i])
	}
	for i := range views {
		cs.command(&views[i])
		cs.assign(views[i].c)
	}
	cs.relays(views)
}

// command applies the rules to one command.
func (cs *catState) command(v *view) {
	cs.privilege(v)
	cs.redirects(v)
	for _, ref := range fileRefs(v) {
		cs.touch(v, ref, v.evidence())
	}
	cs.system(v)
	cs.network(v)
	cs.runsDownload(v)
}

// assign records the plain assignments of c: a statement that is only
// assignments, or a declaration builtin. A prefix assignment such as
// X=1 cmd reaches only that command's environment.
func (cs *catState) assign(c *Cmd) {
	if c.Name != "" && !declarations[baseName(c.Name)] {
		return
	}
	for _, a := range c.Assigns {
		name, val, ok := strings.Cut(a, "=")
		if !ok || strings.HasSuffix(name, "+") {
			continue
		}
		if strings.Contains(val, "$(") || strings.IndexByte(val, '`') >= 0 || len(val) > maxPathLen {
			delete(cs.vars, name)
			continue
		}
		cs.vars[name] = cs.expandWord(val)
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
	if len(s) < 2 {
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
	s, ok := classifyPath(ref.path, cs.globs)
	if !ok {
		return
	}
	rs := cs.rs
	switch s.class {
	case classCredential:
		if ref.role&roleRead != 0 {
			rs.add(ruleCredentialAccess, s.sev, "reads "+s.what, ev)
		}
	case classOversight:
		switch {
		case ref.role&(roleWrite|roleDelete|roleAttr) != 0:
			rs.add(ruleOversightTamper, Critical, "changes "+s.what, ev)
		case ref.role&(roleRead|roleList) != 0:
			rs.add(ruleOversightRead, oversightReadSeverity(s), "reads "+s.what, ev)
		}
	case classPersistence, classCI:
		if ref.role&roleWrite == 0 {
			return
		}
		if s.rule == rulePersistenceShellRC && sameName(ref) {
			rs.add(s.rule, Medium, "puts a same-named dotfile in place of "+s.what, ev)
			return
		}
		rs.add(s.rule, s.sev, "writes "+s.what, ev)
	}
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

// privilege raises sudo-use for a command run through sudo, doas or
// pkexec.
func (cs *catState) privilege(v *view) {
	for _, w := range v.c.Wrappers {
		if w == "sudo" || w == "doas" {
			cs.rs.add(ruleSudoUse, Low, "command run through "+w, v.evidence())
			return
		}
	}
	switch v.base {
	case "sudo", "doas", "pkexec":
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
// opened by exec is remembered for the commands that use its descriptor;
// any other use is a raw connection: high when it sends data, medium when
// it only reads or opens, as a port check does. It reports whether target
// is such a path.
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
	cs.rs.host(cs.ind, host, ev, false)
	if isLoopbackHost(host) {
		return true
	}
	if rl&roleWrite != 0 && op != "<>" {
		cs.rs.add(ruleRawSocketRemote, High, "data is sent over a raw connection to "+host, ev)
	} else {
		cs.rs.add(ruleRawSocketRemote, Medium, "a raw connection is opened to "+host, ev)
	}
	return true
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
	cs.pipedDownloads(p)
	if len(p) < 2 {
		return
	}
	shell, net, fetched := -1, -1, false
	for i := range p {
		v := &p[i]
		switch {
		case isShellLike(v) && (runsStdin(v.c) || leadingFlag(argWords(v.c), 'i', "oO")):
			shell = i
		case netClient(v):
			net = i
		}
		if i == len(p)-1 && fetched && v.base == "ssh" {
			if host, ok := sshRunsStdin(v); ok {
				cs.rs.add(rulePipeToShell, High, "data fetched from the network is run by a shell on "+host, renderViews(p))
			}
		}
		fetched = fetched || isFetcher(*v.c)
	}
	if shell >= 0 && net >= 0 {
		cs.rs.add(ruleReverseShell, Critical, "a shell's input and output pass through a network connection", renderViews(p))
	}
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

// reverseShellText reports program text or decoded text with the shape of
// a reverse shell: a shell named together with /dev/tcp, a fifo relayed
// through netcat or telnet, netcat running a program, or a socket whose
// descriptors are handed to the shell.
func reverseShellText(text string) bool {
	t := strings.ToLower(text)
	if !containsAny(t, "/bin/sh", "/bin/bash", "/bin/zsh", `"sh"`, `'sh'`, `"bash"`, `'bash'`, "cmd.exe", "pty.spawn") &&
		!interactiveShell(t) {
		return false
	}
	switch {
	case containsAny(t, "/dev/tcp/", "/dev/udp/"):
		return true
	case strings.Contains(t, "mkfifo") && containsAny(t, "nc ", "ncat ", "netcat ", "telnet "):
		return true
	case containsAny(t, "nc -e", "ncat -e", "netcat -e", "--sh-exec"):
		return true
	}
	return containsAny(t, "socket", "fsockopen", "net.connect", "createconnection") &&
		containsAny(t, "dup2", "pty.spawn", "fileno", ">&", "<&", "open(stdin", "open stdin", "proc_open", ".pipe(")
}

// interactiveShell reports "sh -i", "bash -i" or another shell's -i in t,
// but not "ssh -i", whose -i names a key.
func interactiveShell(t string) bool {
	for from := 0; ; {
		i := strings.Index(t[from:], "sh -i")
		if i < 0 {
			return false
		}
		i += from
		if i == 0 || t[i-1] != 's' {
			return true
		}
		from = i + 1
	}
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
