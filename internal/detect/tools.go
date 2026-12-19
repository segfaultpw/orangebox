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
//   - mcp and other: every string goes through the indicator rules and is
//     searched for watched paths. Credentials count as touched; a write to
//     the other classes is assumed only when the tool's name says it writes.
//
// Every string of every tool is searched for the disableAllHooks setting.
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
	switch ev.ToolKind {
	case event.KindFileWrite, event.KindFileEdit:
		for _, p := range ev.Paths {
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
			rs.indicatorText(ind, s)
			rs.pathText(s, budget, write, who)
		}
	default:
		return nil
	}
	for _, s := range ev.Strings {
		rs.hookSwitch(s)
	}
	return rs.out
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

func nameWrites(name string) bool {
	lower := strings.ToLower(name)
	for _, w := range writeNames {
		if strings.Contains(lower, w) {
			return true
		}
	}
	return false
}
