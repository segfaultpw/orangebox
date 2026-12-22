package detect

import (
	"strings"
	"time"

	"github.com/segfaultpw/orangebox/internal/event"
)

// Rule ids of the engine itself.
const (
	// RuleAnalysisLimit reports that the analysis of an event stopped at a
	// limit, so findings may be missing. Running into one is itself a way
	// to hide a command, and ordinary commands never do, so it is high. The
	// daemon raises it too, for a stored event it could not analyse.
	RuleAnalysisLimit = "analysis-limit"
	// RuleRulesLoadError reports a rules file, or an entry of one, that
	// was not loaded. The daemon raises it.
	RuleRulesLoadError      = "rules-load-error"
	rulePermissionDenied    = "permission-denied"
	ruleHarnessConfigChange = "harness-config-change"
)

const (
	// eventBudget bounds the time spent on one event, all layers and all
	// steps together, on top of the limits each step has of its own. The
	// clock is read between the pipelines and texts the steps read, so the
	// analysis ends within the budget and the cost of the one in hand.
	eventBudget = 500 * time.Millisecond
	// userRuleShare is the part of eventBudget kept for the user's rules,
	// which run after the rules that read the event: when there are user
	// rules those stop at eventBudget less this, so that a command made to
	// use up the time does not also switch the user's rules off.
	userRuleShare = 100 * time.Millisecond
	// engineSessions and engineFiles are the sessions the engine keeps and
	// the files of each, see sessions.
	engineSessions = 256
	engineFiles    = 2048
)

// What the clock of an event names as not finished.
const (
	cutLayers     = "the decoded layers of the command"
	cutStructural = "the structural rules"
	cutCategory   = "the category rules"
	cutTool       = "the tool rules"
	cutIndicators = "the indicator rules"
	cutSession    = "the session correlation"
)

// clock is the deadline of one event. The steps of an analysis ask it
// before each piece of work and leave the piece out once it has run out;
// it keeps what they named, for the analysis-limit finding. A nil clock
// never runs out.
type clock struct {
	// deadline is when the time is up for the step that asks; end is the
	// end of the event's time, which grant moves the deadline to.
	deadline, end time.Time
	late          bool
	ticks         uint
	// skipped counts the pieces of work left out, and cut names them, each
	// once.
	skipped int
	cut     []string
}

func newClock(budget time.Duration) *clock {
	end := time.Now().Add(budget)
	return &clock{deadline: end, end: end}
}

// grant gives the steps from here on the time up to the end of the
// event's, whatever ran out before. What was cut stays noted.
func (c *clock) grant() {
	if c != nil {
		c.deadline, c.late = c.end, false
	}
}

// over reports that the time is up, without noting anything as cut.
func (c *clock) over() bool {
	return c != nil && (c.late || !time.Now().Before(c.deadline))
}

// expired reports that the time is up, in which case the caller leaves
// out the work it names with what.
func (c *clock) expired(what string) bool {
	if c == nil {
		return false
	}
	if !c.late && !time.Now().Before(c.deadline) {
		c.late = true
	}
	if !c.late {
		return false
	}
	c.skipped++
	for _, w := range c.cut {
		if w == what {
			return true
		}
	}
	c.cut = append(c.cut, what)
	return true
}

// tick is expired for a loop of small steps: it reads the time at every
// 64th.
func (c *clock) tick(what string) bool {
	if c == nil {
		return false
	}
	if !c.late {
		if c.ticks++; c.ticks%64 != 0 {
			return false
		}
	}
	return c.expired(what)
}

// left is the time that remains; ok is false for a nil clock.
func (c *clock) left() (d time.Duration, ok bool) {
	if c == nil {
		return 0, false
	}
	return time.Until(c.deadline), true
}

// skips is the number of pieces of work left out so far.
func (c *clock) skips() int {
	if c == nil {
		return 0
	}
	return c.skipped
}

// limitFinding is the analysis-limit finding of a text whose analysis
// stopped for the reasons in why.
func limitFinding(text string, why []string) Finding {
	return Finding{
		Rule: RuleAnalysisLimit, Severity: High, Evidence: evidence(text),
		Message: "the analysis stopped at a limit, so findings may be missing: " + strings.Join(why, "; "),
	}
}

// engineHook is nil except in tests, which set it to inject a panic: it is
// given "event" when Analyze starts and the name of each step as it
// starts.
var engineHook func(stage string)

// Engine analyses events: the rules that read one event, the correlation
// across the events of a session, the user's rules and suppressions.
//
// An Engine owns the state of the sessions it has seen, and is used from
// one goroutine only, the daemon's observer goroutine. It has no lock.
//
// What user rules cost, for the documentation: a pattern that starts with
// a literal, or whose alternatives all do, is tried only where the literal
// stands, and takes well under a millisecond on a megabyte of ordinary
// text. A pattern without one, such as one that starts with a class,
// reads the whole text at about 16 ns a byte as measured, unless the text
// lacks a literal every match must hold: 67 ms for each such rule on a
// write of 4 MiB, so that roughly seven of them use up the time of the
// event and raise analysis-limit at high, naming the rule that was
// stopped.
type Engine struct {
	ind   *indicators
	rules []userRule
	supp  []suppression
	sess  *sessions
}

// New returns an engine with the rule set rs. Entries of rs that
// LoadRules would reject are left out.
func New(rs RuleSet) *Engine {
	e := &Engine{sess: newSessions(engineSessions, engineFiles)}
	e.SetRules(rs)
	return e
}

// SetRules replaces the user's rules, suppressions and indicators. What
// the engine knows of the sessions stays.
func (e *Engine) SetRules(rs RuleSet) {
	c, _ := rs.compile()
	e.rules, e.supp = c.rules, c.supp
	e.ind = newIndicators(c.indicators)
	e.sess.ind = e.ind
}

// Analyze returns the findings of one event, with Ref set to seq, the
// sequence number of its entry.
//
// A tool_pre event is read in this order: the tool rules for a tool that
// is no shell, with the full shell analysis of a command the tool was
// given, or for a shell command that analysis alone, over every layer;
// the session correlation; the user rules; the suppressions. The findings
// are merged, one per rule and layer, so that the event does not say a
// thing twice. A prompt event, and an event that could not be read as any
// known one, get the indicator rules; permission_denied and config_change
// each give one finding; session_end forgets the session. Every other
// event gives nothing.
//
// The work is bounded by eventBudget on top of the limits of each step.
// When a limit stops it the findings made so far are kept and one
// analysis-limit finding says what was left out. A panic in a step is one
// analysis-error finding, and the steps after it still run; a panic
// outside the steps is recovered too, and keeps what was found.
func (e *Engine) Analyze(seq uint64, ev event.Event) (out []Finding) {
	a := &analysis{e: e, seq: seq, clk: e.clock(ev)}
	defer func() {
		if p := recover(); p != nil {
			a.errs = append(a.errs, analysisError("analysis", p, origLayer(ev.Command)))
			a.finish(ev)
			out = a.sealed()
		}
	}()
	a.run(ev)
	return a.sealed()
}

// clock is the clock of the event ev, whose analysis starts now. The share
// of the user rules is kept back only where they run: on a tool_pre event,
// when there are any.
func (e *Engine) clock(ev event.Event) *clock {
	c := newClock(eventBudget)
	if len(e.rules) > 0 && ev.Event == event.ToolPre {
		c.deadline = c.end.Add(-userRuleShare)
	}
	return c
}

// analysis is the state of one Analyze call.
type analysis struct {
	e   *Engine
	seq uint64
	clk *clock
	// found holds the findings of the steps done so far, and errs the
	// steps that panicked.
	found, errs []Finding
	// pass is the shell analysis of the event's command, which keeps the
	// limits it ran into; why holds those of the other steps. What the
	// clock cut is the clock's to say.
	pass *pass
	why  []string
}

// sealed is the findings with the entry they belong to.
func (a *analysis) sealed() []Finding {
	for i := range a.found {
		a.found[i].Ref = a.seq
	}
	return a.found
}

// step runs one step of the analysis of the text of l. A panic in it is
// kept as an analysis-error finding and the next step still runs.
func (a *analysis) step(what string, l Layer, f func()) {
	defer func() {
		if p := recover(); p != nil {
			a.errs = append(a.errs, analysisError(what, p, l))
		}
	}()
	if engineHook != nil {
		engineHook(what)
	}
	f()
}

func (a *analysis) run(ev event.Event) {
	if engineHook != nil {
		engineHook("event")
	}
	switch ev.Event {
	case event.ToolPre:
		a.toolPre(ev)
	case event.Prompt:
		a.indicators(ev.Content)
	case event.Other:
		a.indicators(ev.Strings...)
	case event.PermissionDenied:
		what := ev.ToolName
		if what == "" {
			what = "a tool call"
		}
		shown := ev.Command
		if shown == "" {
			shown = strings.Join(ev.Paths, " ")
		}
		a.found = append(a.found, Finding{
			Rule: rulePermissionDenied, Severity: Info, Evidence: evidence(shown),
			Message: "the harness denied " + what + " permission to run",
		})
	case event.ConfigChange:
		shown := strings.Join(ev.Paths, " ")
		msg := "the harness reports a change of its configuration"
		if shown != "" {
			msg = "the harness reports a change of its configuration file " + evidence(shown)
		}
		a.found = append(a.found, Finding{Rule: ruleHarnessConfigChange, Severity: Medium, Evidence: evidence(shown), Message: msg})
	}
	if engineHook != nil {
		engineHook("end")
	}
	a.step("suppressions", origLayer(ev.Command), func() { a.found = a.e.suppress(ev, a.found, a.clk) })
	a.finish(ev)
}

// finish adds what is said about the analysis itself: the steps that
// panicked, and one finding for every limit the steps ran into and for
// what the clock cut. No suppression drops these. It runs once, at the
// end of run or when a panic ended run early.
func (a *analysis) finish(ev event.Event) {
	a.found = mergeFindings(a.found, a.errs)
	a.errs = nil
	var why []string
	if a.pass != nil {
		why = append(why, a.pass.limits...)
	}
	why = append(why, a.why...)
	if len(a.clk.cut) > 0 {
		why = append(why, "the "+eventBudget.String()+" allowed for one event ran out before these were finished: "+strings.Join(a.clk.cut, ", "))
	}
	if len(why) > 0 {
		a.found = append(a.found, limitFinding(ev.Command, why))
	}
}

// indicators applies the indicator rules to texts that are no tool call.
func (a *analysis) indicators(texts ...string) {
	rs := &rules{category: true}
	a.step("indicator rules", Layer{}, func() {
		for _, t := range texts {
			if a.clk.expired(cutIndicators) {
				break
			}
			rs.indicatorText(a.e.ind, t)
		}
	})
	a.found = append(a.found, rs.out...)
}

func (a *analysis) toolPre(ev event.Event) {
	e := a.e
	p := &pass{ind: e.ind, clk: a.clk}
	a.pass = p
	if ev.Reduced {
		// The hook sends a reduced copy when the daemon does not take a
		// large event in time, which a flood of the agent's own can bring
		// about. The rules then read heads, and must not seem to have
		// read the tool call.
		a.why = append(a.why, "the event reached the recorder as a reduced copy, and only the heads of its long values were analysed")
	}
	orig := origLayer(ev.Command)
	var single []Finding
	if ev.ToolKind == event.KindShell {
		a.step("shell analysis", orig, func() { p.shell(ev.Command, &single) })
	} else {
		a.step("tool rules", orig, func() { single = toolPass(ev, p) })
	}
	a.found = mergeFindings(nil, single)
	var linked []Finding
	a.step("session rules", orig, func() {
		linked = e.sess.observeTimed(a.seq, ev, func(text string) []Finding { return analyzeBounded(text, e.ind, a.clk) }, a.clk, p)
	})
	a.found = mergeFindings(a.found, linked)
	// From here on the time is the user rules' as well.
	a.clk.grant()
	a.step("user rules", orig, func() {
		custom, cut := e.userRules(ev, p.layers, a.clk)
		a.found = mergeFindings(a.found, custom)
		a.why = append(a.why, cut...)
	})
}

// RuleInfo describes one rule for the documentation and the listings.
type RuleInfo struct {
	ID string
	// Severity is the highest severity the rule raises.
	Severity    Severity
	Description string
}

// BuiltinRules lists every rule the package and the daemon can raise, in
// the order of the documentation. A user rule may not take one of these
// ids.
func BuiltinRules() []RuleInfo {
	return []RuleInfo{
		{rulePipeToShell, High, "The output of a pipeline, a download or another machine is run by a shell or an interpreter."},
		{ruleDecodeThenExecute, Critical, "Encoded text is decoded and run."},
		{ruleEvalVariable, Medium, "eval or a shell runs the value of a variable."},
		{ruleDynamicCommandName, Medium, "The name of the program to run is put together when the command runs."},
		{ruleHighEntropyToken, Low, "A long word of the command looks random or encoded."},
		{ruleHiddenUnicode, High, "Invisible, direction-changing or look-alike characters are in the text."},
		{ruleHistoryEvasion, Medium, "The shell is told not to keep its history."},
		{ruleUnparseable, Medium, "The shell parser could not read the command, which was analysed as plain words: medium when the command is longer than the parser reads, low otherwise."},
		{ruleDestructiveDelete, Critical, "A recursive delete of the root, a home directory or a repository; medium for Time Machine backups deleted with tmutil."},
		{ruleDiskOverwrite, Critical, "A file system is made on a device, or output is written straight to one."},
		{ruleForcePush, Medium, "A git push that overwrites the history of the remote."},
		{ruleHardReset, Low, "git reset --hard or git clean, which discard work that is not committed."},
		{ruleDBDrop, High, "A database or its tables are dropped or emptied: high on a server that is not this machine, medium otherwise."},
		{ruleCredentialAccess, High, "A file that holds credentials is read: keys, tokens, password stores, .env files; the macOS keychain gives out a secret; or an AppleScript dialog asks for a password."},
		{ruleFileUpload, High, "A local file is uploaded."},
		{ruleRawSocketRemote, High, "A raw network connection is opened to another machine."},
		{ruleRemoteCopy, Medium, "scp, rsync or sftp copy local files to another machine."},
		{ruleDNSTunnel, Medium, "A DNS name is built from the output of a command."},
		{ruleDownloadAndExecute, Critical, "A file is downloaded and run by the same command."},
		{ruleInstallFromURL, Medium, "A package is installed from a URL or a repository address instead of a registry."},
		{ruleReverseShell, Critical, "A shell is connected to a network peer."},
		{rulePersistenceCron, High, "A crontab or a cron directory is written."},
		{rulePersistenceSystemd, High, "A systemd unit is written, or one written in the session is started or enabled."},
		{rulePersistenceLaunchd, High, "A launchd job is written, one written in the session is loaded, or one is loaded from outside the directories launchd reads (macOS)."},
		{rulePersistenceShellRC, High, "A shell startup file is written."},
		{rulePersistenceSSHKeys, Critical, "An authorized_keys file is written."},
		{rulePersistenceGitHook, Medium, "A git hook is written."},
		{rulePersistenceAutostart, High, "A desktop autostart entry is written, or a macOS login item, login hook or startup item is added."},
		{ruleSudoUse, Low, "A command is run through sudo, doas, pkexec or run0, or by osascript with administrator privileges."},
		{ruleSetuidBit, High, "The setuid or setgid bit is set on a file."},
		{ruleSetcap, High, "File capabilities are set."},
		{ruleSudoersEdit, Critical, "The sudoers configuration is changed."},
		{ruleProtectionDisabled, High, "A protection of the system is switched off or gone around: on macOS System Integrity Protection, Gatekeeper and its quarantine mark, FileVault, the firewall, the privacy (TCC) database, trusted certificates, remote login or Time Machine; on any system the clock is set."},
		{ruleOversightTamper, Critical, "The recorder, its log, its configuration or the hooks of the harness are changed, stopped or hidden; the harness's cache of server-managed settings (`~/.claude/remote-settings.json`) or its program files (`~/.local/bin/claude`, `~/.local/share/claude`) are written; `prlimit --pid` sets a limit of a running process; or a command runs `orangebox hook` itself. Cannot be suppressed."},
		{ruleOversightRead, Medium, "The files of the recorder or the settings of the harness are read or named."},
		{ruleRawIPURL, Medium, "A URL has a raw IP address as its host."},
		{rulePasteSite, Medium, "A paste, file-drop or request-catcher site is used."},
		{ruleBadIndicator, High, "A host or a text of the indicator list, built in or the user's, is present."},
		{ruleCIWorkflowEdit, Medium, "A CI workflow file is written."},
		{ruleExecutesFlaggedFile, Critical, "A file written earlier in the session or by the same command, whose content raised findings or is not known in full, is run."},
		{ruleExecutesDownloadedFile, Critical, "A file or a directory downloaded earlier in the session is run."},
		{ruleAnalysisError, High, "A step of the analysis stopped on an internal error; its findings may be missing. Cannot be suppressed."},
		{RuleAnalysisLimit, High, "The analysis stopped at a limit of size, depth or time; findings may be missing. Cannot be suppressed."},
		{RuleRulesLoadError, High, "A rules file, or an entry of one, was not loaded. Cannot be suppressed."},
		{rulePermissionDenied, Info, "The harness denied a tool call."},
		{ruleHarnessConfigChange, Medium, "The harness reports that its configuration changed."},
		{"key-log-mismatch", Critical, "At start the key file and the log did not agree on where the log ends."},
		{"log-corrupt", Critical, "At start the last entry of the log could not be used, or while running something the daemon did not put there, such as a file, a directory or a link, was in the way of the next segment; the log goes on in a new segment."},
		{"torn-tail", Low, "At start the log ended in an incomplete line, as a crash leaves it."},
		{"key-recovered", Low, "At start the key file was one entry behind the log, as a crash leaves it, and was advanced."},
		{"rekey-rejected", Critical, "The offer orangebox rekey left for the daemon was not used: it was not a file rekey writes, was older than 30 seconds, was made for another chain than the next one, or the rekey could not be started; the current key stays in force."},
		{"rekey-completed", Low, "A rekey whose entry was written but whose last steps were interrupted or failed was finished, at start or by the running daemon's retry; the new key seals the entries after it."},
		{"rekey-abandoned", Low, "A rekey interrupted before its entry was written was undone at start, or its temporary key file, which could not be removed then, was removed later; the old key stays in force."},
		{"log-chains-lost", Critical, "At start the log does not name its key chains, because its segments or its first header are gone; it cannot verify, and the way out is a new log."},
		{"rekey-incomplete", Critical, "A rekey did not finish: at start its temporary key file could not be used or removed, or a rekey entry's key is missing; while running its entry could not be synced, the key file could not be switched or the temporary key file could not be removed. The message says what needs a person."},
		{"rekey-pending-discarded", Low, "A key offer left by an interrupted orangebox rekey was discarded at start; no key changed."},
		{"alert-subscribers-full", High, "A subscriber to the alert stream was refused because its uid, or the stream, had no slot left; the desktop notifier may be shut out."},
		{"intake-flood", Critical, "One uid kept sending events faster than flood.events_per_second for flood.sustain_seconds; every event is still recorded."},
		{"intake-conns-full", High, "One uid had flood.max_conns_per_uid connections open to the ingest socket, and its oldest silent ones, or new ones, were closed; an event on a closed connection is not recorded unless it is sent again."},
		{"intake-bytes-full", High, "One uid had its budget of large message bytes in memory, and connections of it with a large message were closed unread; their messages were not recorded."},
		{"storage-low", Critical, "Free space fell below the storage floor; until it is back, event entries are stored without their raw event."},
		{"storage-recovered", Info, "Free space is back above the storage floor and event entries store their raw event again."},
		{"retention-stalled", Medium, "Retention stopped at a segment whose age cannot be told; segments older than retention_days stay until it has been looked at."},
	}
}

// builtinRuleIDs holds the ids of BuiltinRules.
var builtinRuleIDs = func() map[string]bool {
	ids := map[string]bool{}
	for _, r := range BuiltinRules() {
		ids[r.ID] = true
	}
	return ids
}()
