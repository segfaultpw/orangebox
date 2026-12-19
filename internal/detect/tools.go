package detect

import (
	"strings"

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
// The disableAllHooks setting is oversight-tamper when the tool writes it
// to a harness settings file, and oversight-read at low anywhere else.
func toolWith(ev event.Event, ind *indicators) []Finding {
	if ind == nil {
		ind = builtinIndicators
	}
	rs := &rules{category: true}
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
			rs.indicatorText(ind, s)
			if reverseShellText(s) {
				rs.add(ruleReverseShell, Critical, who+" is given a reverse shell", s)
			}
			if recorderStopText(s) {
				rs.add(ruleOversightTamper, Critical, who+" is given a command that stops the orangebox recorder", s)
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
	out := rs.out
	if ev.Command != "" && (ev.ToolKind == event.KindMCP || ev.ToolKind == event.KindOther) {
		out = mergeFindings(out, shellFindings(ev.Command, ind))
	}
	return out
}

// shellFindings runs the full shell analysis on cmd, as the engine does
// for a Bash command.
func shellFindings(cmd string, ind *indicators) []Finding {
	layers, _ := Unwrap(cmd, DefaultLimits())
	var out []Finding
	for _, l := range layers {
		s := ParseShell(l.Text)
		out = append(out, structural(l, s)...)
		out = append(out, categoryWith(l, s, ind)...)
	}
	return out
}

// mergeFindings adds more to fs, keeping one finding per rule and layer,
// the most severe.
func mergeFindings(fs, more []Finding) []Finding {
	type key struct {
		rule  string
		layer int
	}
	at := map[key]int{}
	for i, f := range fs {
		at[key{f.Rule, f.Layer}] = i
	}
	for _, f := range more {
		k := key{f.Rule, f.Layer}
		if i, ok := at[k]; ok {
			if f.Severity > fs[i].Severity {
				fs[i] = f
			}
			continue
		}
		at[k] = len(fs)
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
var bookkeeping = set("TodoWrite", "TodoRead", "Task", "Agent", "ExitPlanMode", "EnterPlanMode", "AskUserQuestion")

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
