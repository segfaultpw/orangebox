package adapter

import (
	"strings"

	"github.com/segfaultpw/orangebox/internal/event"
)

// Patch is what a patch in the format Codex and OpenCode share says it
// does.
type Patch struct {
	// Paths are every file the patch names: added, updated, deleted, and
	// the new name of a moved one.
	Paths  []string
	Writes []event.FileWrite
	// OnlyAdds says every file the patch gives text for is a new file.
	OnlyAdds bool
}

// Content is the text the patch writes, the files one after another.
func (p Patch) Content() string {
	texts := make([]string, 0, len(p.Writes))
	for _, w := range p.Writes {
		texts = append(texts, w.Content)
	}
	return strings.Join(texts, "\n")
}

// The lines that open a section of a patch, see
// codex-rs/apply-patch/apply_patch_tool_instructions.md of Codex and
// packages/core/src/tool/patch.txt of OpenCode.
const (
	addFile    = "*** Add File: "
	updateFile = "*** Update File: "
	deleteFile = "*** Delete File: "
	moveTo     = "*** Move to: "
)

// ParsePatch reads a patch for the files it writes and the text it puts
// in each: the whole of an added file, and the added lines of an updated
// one. The text of a file that is moved belongs to its new name. Text that
// is no patch gives nothing, and what precedes the first file section is
// skipped, so a patch wrapped in a shell heredoc is read as well.
func ParsePatch(text string) Patch {
	p := Patch{OnlyAdds: true}
	var cur *event.FileWrite
	var body strings.Builder
	flush := func() {
		if cur != nil {
			cur.Content = body.String()
			p.Writes = append(p.Writes, *cur)
		}
		cur = nil
		body.Reset()
	}
	for line := range strings.SplitSeq(text, "\n") {
		line = strings.TrimSuffix(line, "\r")
		switch {
		case strings.HasPrefix(line, addFile):
			flush()
			name := strings.TrimSpace(line[len(addFile):])
			p.Paths = AppendNonEmpty(p.Paths, name)
			cur = &event.FileWrite{Path: name}
		case strings.HasPrefix(line, updateFile):
			flush()
			name := strings.TrimSpace(line[len(updateFile):])
			p.Paths = AppendNonEmpty(p.Paths, name)
			cur = &event.FileWrite{Path: name, Edit: true}
			p.OnlyAdds = false
		case strings.HasPrefix(line, deleteFile):
			flush()
			p.Paths = AppendNonEmpty(p.Paths, strings.TrimSpace(line[len(deleteFile):]))
			p.OnlyAdds = false
		case strings.HasPrefix(line, moveTo):
			name := strings.TrimSpace(line[len(moveTo):])
			p.Paths = AppendNonEmpty(p.Paths, name)
			if cur != nil && name != "" {
				cur.Path = name
			}
		case strings.HasPrefix(line, "*** "):
			// Begin Patch, End Patch and End of File open no file.
			if strings.HasPrefix(line, "*** End Patch") {
				flush()
			}
		case cur != nil && strings.HasPrefix(line, "+"):
			if body.Len() > 0 {
				body.WriteByte('\n')
			}
			body.WriteString(line[1:])
		}
	}
	flush()
	if len(p.Writes) == 0 {
		p.OnlyAdds = false
	}
	return p
}
