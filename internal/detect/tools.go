package detect

import (
	"slices"
	"strings"
	"time"

	"github.com/segfaultpw/orangebox/internal/event"
)

// tool applies the rules for a tool call that is not a shell command,
// with the built-in indicator list. Shell commands are analysed layer by
// layer with structural and category instead, and events of no tool give
// nothing here.
func tool(ev event.Event) []Finding { return toolWith(ev, builtinIndicators) }

// toolWith is tool with the indicator list ind; nil means the built-in
// list.
//
//   - file_write and file_edit: a persistence, oversight or CI path raises
//     its rule. Writing a credential file is not reading it.
//   - file_read: a credential path raises credential-access, an oversight
//     path oversight-read.
//   - web: each URL goes through the indicator rules; a file:// URL is
//     read as a path.
//   - mcp and other: every string goes through the indicator rules, the
//     reverse-shell and recorder-stop text checks, and the path rules. A
//     string that is a path counts in full: a credential is touched, and
//     the other classes are written when the tool's name says it writes,
//     which a harness bookkeeping tool never does. A path in prose ranks
//     low at most and is never written. A shell command the tool was given
//     (Event.Command, set by the adapter from a command, cmd, script or
//     shell field) is analysed like a Bash command, layer by layer.
//
// The reverse-shell and recorder-stop text checks are at full severity on
// a string of one line of at most maxCommandString bytes, which may be a
// command; in longer or multi-line prose, an issue body or a document,
// they are capped at medium.
//
// The disableAllHooks setting is oversight-tamper when the tool writes it
// to a harness settings file, and oversight-read at low anywhere else.
//
// A panic is recovered as in categoryWith: the findings made before it are
// kept, with one analysis-error finding.
//
// When the analysis of the tool's shell command stops at a limit, one
// analysis-limit finding says so.
func toolWith(ev event.Event, ind *indicators) []Finding {
	p := &pass{ind: ind}
	out := toolPass(ev, p)
	if len(p.limits) > 0 {
		out = append(out, limitFinding(ev.Command, p.limits))
	}
	return out
}

// toolPass is toolWith as a step of the pass p, which keeps the limits it
// ran into for the caller to report.
func toolPass(ev event.Event, p *pass) (out []Finding) {
	rs := &rules{category: true}
	var shell []Finding
	defer func() {
		if v := recover(); v != nil {
			out = append(mergeFindings(rs.out, shell), analysisError("tool rules", v, Layer{}))
		}
	}()
	return toolInto(rs, ev, p, &shell)
}

// toolRaw is tool without the recovers, for the fuzz targets.
func toolRaw(ev event.Event) []Finding {
	var shell []Finding
	return toolInto(&rules{category: true}, ev, &pass{ind: builtinIndicators, raw: true}, &shell)
}

// layerHook is nil except in tests, which set it to inject a panic while
// a layer of a tool's command is read.
var layerHook func(Layer)

// maxCommandString is the longest one-line string of a tool whose shell
// shapes count at full severity.
const maxCommandString = 512

// toolInto applies the tool rules into rs, and adds the findings of the
// tool's shell command to shell layer by layer, so that a recover keeps
// those of the layers read before a panic.
func toolInto(rs *rules, ev event.Event, p *pass, shell *[]Finding) []Finding {
	ind := p.ind
	if ind == nil {
		ind = builtinIndicators
	}
	budget := newGlobBudget()
	who := ev.ToolName
	if who == "" {
		who = "the tool"
	}
	settings := false
	switch ev.ToolKind {
	case event.KindFileWrite, event.KindFileEdit:
		for _, p := range ev.Paths {
			settings = settings || settingsLike(p)
			s, ok := classifyPath(p, budget)
			if !ok {
				continue
			}
			switch s.class {
			case classOversight, classPersistence, classCI:
				rs.add(s.rule, s.sev, who+" writes "+s.what, p)
			}
		}
	case event.KindFileRead:
		for _, p := range ev.Paths {
			if s, ok := classifyPath(p, budget); ok {
				readPath(rs, s, p, who)
			}
		}
	case event.KindWeb:
		for _, u := range ev.URLs {
			rs.indicatorText(ind, u)
			if strings.HasPrefix(u, "file://") {
				if s, ok := classifyPath(u, budget); ok {
					readPath(rs, s, u, who)
				}
			}
		}
	case event.KindMCP, event.KindOther:
		write := nameWrites(ev.ToolName)
		for _, s := range ev.Strings {
			if s == ev.Command && s != "" {
				continue
			}
			if p.clk.expired(cutTool) {
				break
			}
			if categoryHook != nil {
				categoryHook(s)
			}
			rs.indicatorText(ind, s)
			ceiling := Critical
			if strings.IndexByte(s, '\n') >= 0 || len(s) > maxCommandString {
				ceiling = Medium
			}
			if reverseShellText(s) {
				rs.add(ruleReverseShell, ceiling, who+" is given a reverse shell", s)
			}
			if recorderStopText(s) {
				rs.add(ruleOversightTamper, ceiling, who+" is given a command that stops the orangebox recorder", s)
			}
			t := strings.TrimSpace(s)
			if !strings.ContainsAny(t, " \t\n") {
				settings = settings || write && settingsLike(t)
				if maybePath(t) {
					if c, ok := classifyPath(t, budget); ok {
						rs.textPath(c, t, write, who, Critical)
					}
				}
				continue
			}
			rs.pathText(s, budget, false, who+" text", Low)
		}
	default:
		return nil
	}
	for _, s := range ev.Strings {
		rs.hookSwitch(s, settings)
	}
	if ev.Command != "" && (ev.ToolKind == event.KindMCP || ev.ToolKind == event.KindOther) {
		p.shell(ev.Command, shell)
	}
	return mergeFindings(rs.out, *shell)
}

// pass is one run of the full shell analysis of a text: Unwrap, then
// ParseShell, structural and category on every layer. It is the one
// analysis a command gets, whether it is the command of a shell tool, the
// command another tool was given, or the shell text of a file.
type pass struct {
	// ind is the indicator list; nil means the built-in one.
	ind *indicators
	// raw leaves out the recovers, for the fuzz targets.
	raw bool
	// clk, when set, is the clock of the event the text belongs to.
	clk *clock
	// lim are the limits Unwrap gets; fields that are not positive take
	// their DefaultLimits value.
	lim Limits

	// text is the text shell was given, layers its layers, and scripts the
	// parsed form of each that is shell code and was reached before the
	// clock ran out, where parsed says so: the session rules read the same
	// layers and do not parse them again.
	text    string
	layers  []Layer
	scripts []Script
	parsed  []bool
	// limits says which limits of Unwrap stopped the work, one phrase for
	// each. What the clock cut is kept by the clock.
	limits []string
}

// shell runs the analysis on cmd, adding each layer's findings to out as
// it goes, so that a recover around it keeps those of the layers read
// before a panic. A layer that is not shell code is not parsed: no rule
// reads the shell structure of program text or of decoded data. Unwrap
// gets what is left of the event's time when that is less than its own
// allowance, and a panic inside it is one analysis-error finding, the
// command then being read as it stands.
func (p *pass) shell(cmd string, out *[]Finding) {
	ind := p.ind
	if ind == nil {
		ind = builtinIndicators
	}
	lim := p.lim.orDefault()
	if left, ok := p.clk.left(); ok {
		lim.Budget = min(lim.Budget, max(left, time.Millisecond))
	}
	p.text = cmd
	var stop unwrapStop
	if p.raw {
		r := newRun(lim)
		p.layers, _ = unwrap(cmd, r)
		stop = r.stopped()
	} else {
		var failed any
		if p.layers, stop, failed = unwrapWhy(cmd, lim); failed != nil {
			*out = append(*out, analysisError("unwrapping", failed, origLayer(cmd)))
		}
	}
	p.scripts, p.parsed = make([]Script, len(p.layers)), make([]bool, len(p.layers))
	skipped := p.clk.skips()
	// Whatever returns from here on, a limit that left something out is
	// kept for the caller.
	defer func() {
		if !p.nothingSkipped(stop, skipped) {
			p.limits = stop.phrases()
		}
	}()
	for i, l := range p.layers {
		if p.clk.expired(cutLayers) {
			return
		}
		if layerHook != nil {
			layerHook(l)
		}
		var s Script
		if isShellCode(l) {
			s = ParseShell(l.Text)
			p.scripts[i], p.parsed[i] = s, true
		}
		*out = append(*out, structuralTimed(l, s, p.clk)...)
		if p.raw {
			rs := &rules{layer: l.Depth, weak: l.Weak, data: l.Data, category: true}
			categoryInto(rs, l, s, ind, nil, p.clk)
			*out = append(*out, rs.out...)
		} else {
			*out = append(*out, categoryTimed(l, s, ind, p.clk)...)
		}
	}
}

// nothingSkipped reports an Unwrap that ran out of time, and of nothing
// else, without having left a layer out: the command is its one layer,
// the shell parser read it, the clock of the event cut nothing of its
// analysis (skipped is what it had cut before), and it holds nothing a
// layer could have come from. Its time runs out on a large ordinary
// command when the machine is busy, and that is no finding.
func (p *pass) nothingSkipped(stop unwrapStop, skipped int) bool {
	if !stop.any() {
		return true
	}
	if stop.full || stop.deep || len(p.layers) != 1 || !p.parsed[0] || !p.scripts[0].Parsed || p.clk.skips() != skipped {
		return false
	}
	return !mayHoldLayers(p.text, p.scripts[0])
}

// mayHoldLayers reports a command that Unwrap could find a layer in: one
// that names a shell, an interpreter, a decoder or a program that runs the
// commands it is given, as its program or as any word, whose program is
// decided when it runs, or whose text has escapes that are decoded in
// place.
func mayHoldLayers(text string, s Script) bool {
	if strings.Contains(text, "$'") || strings.Contains(text, `\x`) || strings.Contains(text, `\u`) || strings.Contains(text, `\0`) {
		return true
	}
	holds := func(w string) bool {
		b := baseName(w)
		return isInterpreter(b) || isOtherInterpreter(b) || isVersioned(b, "php") || runners[b] || stdinRunners[b] || b == "eval" || b == "exec"
	}
	for _, pl := range s.Pipelines {
		for i := range pl {
			c := &pl[i]
			if c.Dynamic || holds(c.Name) || isDecoder(*c) || decoderNames[baseName(c.Name)] {
				return true
			}
			for _, a := range c.Args {
				if holds(a) {
					return true
				}
			}
		}
	}
	return false
}

// decoderNames are the programs whose output Unwrap decodes into a layer.
var decoderNames = set("base64", "base32", "basenc", "xxd", "openssl", "rev")

// script is the parsed form of layer i of the text cmd, when p read that
// text and parsed the layer.
func (p *pass) script(cmd string, i int) (Script, bool) {
	if p == nil || p.text != cmd || i >= len(p.parsed) || !p.parsed[i] {
		return Script{}, false
	}
	return p.scripts[i], true
}

// mergeFindings adds more to fs, keeping one finding per rule and layer,
// the most severe. It is also how the findings of the session rules, as
// more, join those of the rules that read one event, so that an event
// does not carry two findings that say the same thing: a session finding,
// which has Related set, stands for the same thing as a finding of its
// rule on any layer, and executes-downloaded-file as download-and-execute.
// The more severe of the two is kept, and on a tie the one of fs, with
// the Related of the other added.
func mergeFindings(fs, more []Finding) []Finding {
	type key struct {
		rule  string
		layer int
	}
	at := map[key]int{}
	byRule := map[string]int{}
	for i, f := range fs {
		at[key{f.Rule, f.Layer}] = i
		if j, ok := byRule[f.Rule]; !ok || f.Severity > fs[j].Severity {
			byRule[f.Rule] = i
		}
	}
	for _, f := range more {
		k := key{f.Rule, f.Layer}
		i, ok := at[k]
		if !ok && len(f.Related) > 0 {
			rule := f.Rule
			if rule == ruleExecutesDownloadedFile {
				rule = ruleDownloadAndExecute
			}
			i, ok = byRule[rule]
		}
		if ok {
			related := fs[i].Related
			if f.Severity > fs[i].Severity {
				fs[i] = f
			}
			for _, r := range append(append([]uint64(nil), related...), f.Related...) {
				if !slices.Contains(fs[i].Related, r) {
					fs[i].Related = append(fs[i].Related, r)
				}
			}
			continue
		}
		at[k] = len(fs)
		byRule[f.Rule] = len(fs)
		fs = append(fs, f)
	}
	return fs
}

// readPath raises the rule for a watched path a tool reads.
func readPath(rs *rules, s sensitive, p, who string) {
	switch s.class {
	case classCredential:
		rs.add(ruleCredentialAccess, s.sev, who+" reads "+s.what, p)
	case classOversight:
		rs.add(ruleOversightRead, oversightReadSeverity(s), who+" reads "+s.what, p)
	}
}

// writeNames are words in a tool's name that say it changes files.
var writeNames = []string{
	"write", "edit", "create", "delete", "remove", "move", "rename", "append", "patch", "update", "save",
	"replace", "insert", "mkdir", "chmod", "upload",
}

// bookkeeping are harness tools that keep the agent's own notes, plans and
// questions; their text describes work and changes no file.
var bookkeeping = set("TodoWrite", "TodoRead", "Task", "Agent", "ExitPlanMode", "EnterPlanMode", "AskUserQuestion",
	// Codex
	"update_plan", "spawn_agent", "request_user_input",
	// Gemini CLI
	"write_todos", "ask_user", "enter_plan_mode", "exit_plan_mode", "update_topic", "activate_skill",
	"tracker_create_task", "tracker_update_task", "tracker_get_task", "tracker_list_tasks", "tracker_add_dependency",
	"tracker_visualize",
	// OpenCode
	"subagent", "question", "skill")

func nameWrites(name string) bool {
	if bookkeeping[name] {
		return false
	}
	lower := strings.ToLower(name)
	if strings.Contains(lower, "todo") || strings.Contains(lower, "plan") {
		return false
	}
	for _, w := range writeNames {
		if strings.Contains(lower, w) {
			return true
		}
	}
	return false
}
