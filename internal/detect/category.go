package detect

import (
	"fmt"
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
	rulePersistenceLaunchd   = "persistence-launchd"
	rulePersistenceShellRC   = "persistence-shell-rc"
	rulePersistenceSSHKeys   = "persistence-ssh-keys"
	rulePersistenceGitHook   = "persistence-git-hook"
	rulePersistenceAutostart = "persistence-autostart"
	ruleSudoUse              = "sudo-use"
	ruleSetuidBit            = "setuid-bit"
	ruleSetcap               = "setcap"
	ruleSudoersEdit          = "sudoers-edit"
	ruleProtectionDisabled   = "protection-disabled"
	ruleOversightTamper      = "oversight-tamper"
	ruleOversightRead        = "oversight-read"
	ruleRawIPURL             = "raw-ip-url"
	rulePasteSite            = "paste-site"
	ruleBadIndicator         = "bad-indicator"
	ruleCIWorkflowEdit       = "ci-workflow-edit"
	// ruleAnalysisError reports that a rule stopped on an internal error.
	ruleAnalysisError = "analysis-error"
)

// categoryHook is nil except in tests, which set it to inject a panic
// while a command is read; it is given the command's base name, or a
// tool's string. familyHook is the same inside one rule family, and is
// given the family's name and the command's base name, empty for a family
// that reads a whole pipeline or layer.
var (
	categoryHook func(string)
	familyHook   func(family, base string)
)

// The rule families, each of which runs under a recover of its own.
const (
	familyIndicator = "indicator"
	familyText      = "text"
	familyPrivilege = "privilege"
	familyFile      = "file"
	familySystem    = "system"
	familyNetwork   = "network"
	familyDownload  = "download"
	familyPipeline  = "pipeline"
	familyHooks     = "hook setting"
)

// failFunc records that the rule family named panicked with p.
type failFunc func(family string, p any)

// runFamily runs the rules of one family, on the command named base if on
// one. With fail set, a panic among them is handed to it and the caller
// goes on to the next family; with fail nil the panic is let through, for
// the fuzz targets.
func runFamily(fail failFunc, family, base string, f func()) {
	if fail != nil {
		defer func() {
			if p := recover(); p != nil {
				fail(family, p)
			}
		}()
	}
	if familyHook != nil {
		familyHook(family, base)
	}
	f()
}

// category applies the category rules to one layer with the built-in
// indicator list. s is l.Text parsed with ParseShell.
func category(l Layer, s Script) []Finding { return categoryWith(l, s, builtinIndicators) }

// categoryWith applies the category rules to one layer with the indicator
// list ind; nil means the built-in list.
//
// The indicator rules read the text of every layer. The rules that need a
// shell tree read only shell code: a layer in shell that is not Data. On
// any other layer, program text of python, perl or node or decoded data,
// the text is searched for watched paths and for the shapes of a reverse
// shell instead; what a path is used for is unknown there, so only
// credentials count unless the program text shows it writes. On a Weak or
// Data layer every finding is capped at medium except oversight-tamper.
//
// The disableAllHooks setting is oversight-tamper only where it is put
// into effect: written to a harness settings file, or given to claude on
// its command line. Any other mention is oversight-read at low.
//
// The input is attacker-controlled and one faulty rule must not erase what
// the others found, so each rule family runs under a recover of its own.
// A panic costs the findings that family had still to make on the command
// it was reading, and what it would have recorded there for later rules
// and other families: a download or a decoded file that a later command
// runs (cs.downloads, cs.decoded), a socket descriptor a later command
// duplicates (cs.sockets), a directory made that tells a setgid chmod on
// a directory from one on a file (cs.mkdirs), a settings file written or
// settings given to claude, which the hook setting rule asks about
// (cs.settingsWrite, cs.claudeConfig), and the mark that the command
// reads a file, which later stages of its pipeline send on (view.reads).
// The other families and the commands after it are still read. One
// analysis-error finding at high names the first family that failed and
// carries the panic value. A panic outside the families, in the reading
// of the commands themselves, is recovered too; it ends the layer and
// keeps the findings made before it.
func categoryWith(l Layer, s Script, ind *indicators) []Finding { return categoryTimed(l, s, ind, nil) }

// categoryTimed is categoryWith under the clock of an event: once it has
// run out the pipelines not yet read are left out, and the clock says so.
func categoryTimed(l Layer, s Script, ind *indicators, clk *clock) (out []Finding) {
	rs := &rules{layer: l.Depth, weak: l.Weak, data: l.Data, category: true}
	var failed *Finding
	fail := func(family string, p any) {
		if failed == nil {
			f := analysisError("category "+family+" rules", p, l)
			failed = &f
		}
	}
	defer func() {
		if p := recover(); p != nil && failed == nil {
			f := analysisError("category rules", p, l)
			failed = &f
		}
		out = rs.out
		if failed != nil {
			out = append(out, *failed)
		}
	}()
	categoryInto(rs, l, s, ind, fail, clk)
	return rs.out
}

// categoryRaw is category without the recovers, for the fuzz targets.
func categoryRaw(l Layer, s Script) []Finding {
	rs := &rules{layer: l.Depth, weak: l.Weak, data: l.Data, category: true}
	categoryInto(rs, l, s, builtinIndicators, nil, nil)
	return rs.out
}

// analysisError is the finding that replaces the rest of an analysis that
// panicked.
func analysisError(what string, p any, l Layer) Finding {
	return Finding{
		Rule: ruleAnalysisError, Severity: High, Layer: l.Depth, Evidence: evidence(l.Text),
		Message: what + " stopped by an internal error: " + fmt.Sprint(p),
	}
}

// categoryInto applies the category rules into rs. fail, when set, is
// told of a rule family that panicked, see runFamily; nil lets the panic
// through. clk, when set, is the clock of the event.
func categoryInto(rs *rules, l Layer, s Script, ind *indicators, fail failFunc, clk *clock) {
	if ind == nil {
		ind = builtinIndicators
	}
	runFamily(fail, familyIndicator, "", func() { rs.indicatorText(ind, l.Text) })
	if !isShellCode(l) {
		write, settings := !l.Data && writeHint(l.Text), false
		runFamily(fail, familyText, "", func() { settings = rs.pathText(l.Text, newGlobBudget(), write, "", Critical) })
		runFamily(fail, familyHooks, "", func() { rs.hookSwitch(l.Text, write && settings) })
		runFamily(fail, familyText, "", func() {
			if reverseShellText(l.Text) {
				rs.add(ruleReverseShell, Critical, "program text connects a shell to a network socket", l.Text)
			}
			if l.Lang == LangAppleScript {
				rs.appleScript(l.Text)
			}
		})
		return
	}
	cs := newCatState(rs, ind, len(l.Text))
	cs.fail, cs.clk = fail, clk
	cs.place(s)
	cs.read(s)
	runFamily(fail, familyHooks, "", func() { rs.hookSwitch(l.Text, cs.settingsWrite || cs.claudeConfig) })
}

// read gives cs the pipelines of s in order, each placed in its scope.
func (cs *catState) read(s Script) {
	loops, joins, clears, funcs := s.loops, s.joins, s.clears, s.funcs
	placed := len(s.meta) == len(s.Pipelines)
	for i, p := range s.Pipelines {
		what := cutCategory
		if cs.sess != nil {
			what = cutSession
		}
		if cs.clk.expired(what) {
			return
		}
		for len(joins) > 0 && joins[0].at <= i {
			cs.join(joins[0])
			joins = joins[1:]
		}
		// A loop has ended in the shell it stands in, before whatever the
		// pipeline stands in begins: the subshells inside the loop are over.
		for len(clears) > 0 && clears[0].at <= i {
			if placed {
				cs.enter(clears[0].scope)
			}
			cs.endLoop(clears[0])
			clears = clears[1:]
		}
		var m pipeMeta
		if placed {
			m = s.meta[i]
			if cs.fn != nil && cs.fn.to <= i {
				cs.endFn()
			}
			if cs.fn == nil && len(funcs) > 0 && funcs[0].from <= i {
				cs.startFn(&funcs[0])
				funcs = funcs[1:]
			}
			cs.enter(m.scope)
		}
		for len(loops) > 0 && loops[0].at <= i {
			cs.loop(loops[0])
			loops = loops[1:]
		}
		cs.pipeline(p, m, placed)
	}
}

// hookSwitch reports the setting that turns off every hook: tamper when
// effective says it is put into effect, a low read otherwise.
func (rs *rules) hookSwitch(text string, effective bool) {
	i := strings.Index(text, "disableAllHooks")
	if i < 0 {
		return
	}
	ev := around(text, i, len("disableAllHooks"))
	if effective {
		rs.add(ruleOversightTamper, Critical, "the disableAllHooks setting, which turns off every hook, is put into effect", ev)
		return
	}
	rs.add(ruleOversightRead, Low, "mentions the disableAllHooks setting", ev)
}

// writeHints are calls and modes of program text that write, move or
// delete files.
var writeHints = []string{
	"write", "append", "unlink(", "os.remove", "fs.rm", "rename", "rmtree", "rmsync", "chmod", "chown", "truncate",
	"symlink", "copyfile", "shutil.copy", "shutil.move", ",'w'", ", 'w'", `,"w"`, `, "w"`, ",'wb'", ", 'wb'",
	`,"wb"`, `, "wb"`, ",'a'", ", 'a'", `,"a"`, `, "a"`, ",'ab'", ", 'ab'", `,"ab"`, `, "ab"`, ",'w+'", ", 'w+'",
	`,"w+"`, `, "w+"`, ",'r+'", ", 'r+'", `,"r+"`, `, "r+"`, `">`, "'>",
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
// the text may write them; who names the tool, if any; findings are at
// most ceiling. It reports whether a harness settings file was named.
func (rs *rules) pathText(text string, budget *globBudget, write bool, who string, ceiling Severity) bool {
	settings := false
	eachPathToken(text, func(tok string) {
		if s, ok := classifyPath(tok, budget); ok {
			rs.textPath(s, tok, write, who, ceiling)
		}
		settings = settings || settingsLike(tok)
	})
	return settings
}

// eachPathToken calls fn with every word of text that may name a watched
// path.
func eachPathToken(text string, fn func(string)) {
	start := 0
	for i := 0; i <= len(text); i++ {
		if i < len(text) && strings.IndexByte(" \t\n\r'\"`(),;<>|&=", text[i]) < 0 {
			continue
		}
		if i < len(text) && text[i] == ' ' && blankInPath(text[start:i], text[i+1:]) {
			continue
		}
		tok := text[start:i]
		if strings.Contains(tok, `\ `) {
			tok = strings.ReplaceAll(tok, `\ `, " ")
		}
		if maybePath(tok) {
			fn(tok)
		}
		start = i + 1
	}
}

// blankInPath reports a blank that is part of a path: the one in the
// names of the macOS directories that hold what the rules watch. before
// ends at the blank and after starts past it.
func blankInPath(before, after string) bool {
	before = strings.TrimSuffix(before, `\`)
	return strings.HasSuffix(before, "/Application") && strings.HasPrefix(after, "Support") ||
		strings.HasSuffix(before, "/Managed") && strings.HasPrefix(after, "Preferences") ||
		strings.HasSuffix(before, "/Group") && strings.HasPrefix(after, "Containers")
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
// unknown, at most at ceiling. who, when set, names the tool.
func (rs *rules) textPath(s sensitive, ev string, write bool, who string, ceiling Severity) {
	if who == "" {
		who = "the text"
	}
	switch s.class {
	case classCredential:
		rs.add(ruleCredentialAccess, min(s.sev, ceiling), who+" touches "+s.what, ev)
	case classOversight:
		if write {
			rs.add(ruleOversightTamper, Critical, who+" may change "+s.what, ev)
			return
		}
		rs.add(ruleOversightRead, min(oversightReadSeverity(s), ceiling), who+" names "+s.what, ev)
	case classPersistence, classCI:
		if write {
			rs.add(s.rule, min(s.sev, ceiling), who+" may write "+s.what, ev)
		}
	}
}

func oversightReadSeverity(s sensitive) Severity {
	if s.kind == kindSettings || s.kind == kindProgram {
		return Low
	}
	return Medium
}

// settingsLike reports a harness settings file: .claude/settings*.json,
// ~/.claude.json, the Codex, Gemini CLI and OpenCode files that hold hooks
// or plugins, or anything under /etc/claude-code, /etc/codex,
// /etc/gemini-cli or /etc/opencode, and where macOS has them.
func settingsLike(p string) bool {
	p = strings.TrimPrefix(strings.TrimSpace(p), "file://")
	if p == "" || len(p) > maxPathLen {
		return false
	}
	c := canonical(p)
	if c == "~/.claude.json" {
		return true
	}
	for _, dir := range []string{"/etc/claude-code", "/etc/codex", "/etc/gemini-cli", "/etc/opencode",
		"/Library/Application Support/ClaudeCode", "/Library/Application Support/GeminiCli", "/Library/Application Support/opencode", "/Library/Managed Preferences"} {
		if _, ok := under(c, dir); ok {
			return true
		}
	}
	s, ok := classifyPath(p, nil)
	return ok && s.kind == kindSettings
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
		containsAny(t, "dup2", "pty.spawn", "fileno", ">&", "<&", "open(stdin", "open stdin", "proc_open", ".pipe(", ".reopen(")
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

// recorderStopText reports text that stops or kills orangeboxd, as a
// command written out in a tool's arguments.
func recorderStopText(text string) bool {
	t := strings.ToLower(text)
	return strings.Contains(t, "orangeboxd") &&
		containsAny(t, "systemctl stop", "systemctl disable", "systemctl mask", "systemctl kill", "service orangeboxd", "pkill",
			"killall", "kill ")
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}
