package cli

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/term"

	"github.com/segfaultpw/orangebox/internal/detect"
	"github.com/segfaultpw/orangebox/internal/entry"
	"github.com/segfaultpw/orangebox/internal/event"
)

const (
	seqWidth     = 6
	sessionWidth = 4
	labelWidth   = 7
	cwdWidth     = 12
	sevWidth     = 8
	findingLead  = "          └─ "
	ellipsis     = "..."
	dayLayout    = "2006-01-02"
)

var severityColors = map[detect.Severity]string{
	detect.Info:     "\x1b[2m",
	detect.Low:      "\x1b[36m",
	detect.Medium:   "\x1b[33m",
	detect.High:     "\x1b[31m",
	detect.Critical: "\x1b[1;31m",
}

const colorReset = "\x1b[0m"

// formatter writes rows in the layout of orangebox log: one line per entry
// and one indented line per finding. The entry's number comes right after
// the time, where a line cut to the terminal's width still has it: it is
// what orangebox show takes to print the entry whole. Everything taken from the log passes
// through clean, because an agent controls most of it and could otherwise
// move the cursor or rewrite the terminal.
type formatter struct {
	w     io.Writer
	width int // 0: lines are not cut
	color bool
	home  string
	loc   *time.Location
	now   time.Time

	started bool
	day     string
}

// newFormatter sets up a formatter that writes to w on behalf of stdout,
// which decides colour and width.
func newFormatter(w, stdout io.Writer) *formatter {
	isTerm, width := terminalOut(stdout)
	home, err := os.UserHomeDir()
	if err != nil {
		home = ""
	}
	return &formatter{
		w: w, width: width, color: useColor(isTerm, os.LookupEnv),
		home: strings.TrimRight(home, "/"), loc: time.Local, now: time.Now(),
	}
}

// terminalOut reports whether w is a terminal and, if so, its width.
func terminalOut(w io.Writer) (bool, int) {
	f, ok := w.(*os.File)
	if !ok {
		return false, 0
	}
	fd := int(f.Fd()) //nolint:gosec // descriptors fit in an int
	if !term.IsTerminal(fd) {
		return false, 0
	}
	width, _, err := term.GetSize(fd)
	if err != nil || width < 0 {
		width = 0
	}
	return true, width
}

func useColor(isTerminal bool, lookup func(string) (string, bool)) bool {
	if !isTerminal {
		return false
	}
	_, set := lookup("NO_COLOR")
	return !set
}

func (f *formatter) row(r Row) error {
	b := r.Event.Body
	clock := "--:--:--"
	if ts, err := time.Parse(time.RFC3339Nano, b.TS); err == nil {
		lt := ts.In(f.loc)
		day := lt.Format(dayLayout)
		if (!f.started && day != f.now.In(f.loc).Format(dayLayout)) || (f.started && day != f.day) {
			if _, err := fmt.Fprintf(f.w, "-- %s --\n", day); err != nil {
				return err
			}
		}
		f.day = day
		clock = lt.Format("15:04:05")
	}
	f.started = true
	label, session, cwd, detail := f.describe(r)
	line := clock + "  " + pad(strconv.FormatUint(b.Seq, 10), seqWidth) + "  " + pad(session, sessionWidth) + "  " + pad(label, labelWidth) + "  " + pad(cwd, cwdWidth) + "  " + detail
	if _, err := io.WriteString(f.w, cut(strings.TrimRight(line, " "), f.width)+"\n"); err != nil {
		return err
	}
	for _, fd := range r.Findings {
		if err := f.finding(fd, 0); err != nil {
			return err
		}
	}
	return nil
}

// finding writes one finding line. A non-zero ref names the entry the
// finding refers to, for findings printed apart from it.
func (f *formatter) finding(fd detect.Finding, ref uint64) error {
	sev := strings.ToUpper(fd.Severity.String())
	text := fd.Rule
	if fd.Message != "" {
		text += ": " + fd.Message
	}
	if fd.Layer > 0 {
		text += fmt.Sprintf(" (layer %d)", fd.Layer)
	}
	if ref != 0 {
		text += fmt.Sprintf(" [for seq %d]", ref)
	}
	line := cut(findingLead+pad(sev, sevWidth)+" "+clean(text), f.width)
	if code, ok := severityColors[fd.Severity]; f.color && ok && strings.HasPrefix(line, findingLead+sev) {
		line = findingLead + code + sev + colorReset + line[len(findingLead+sev):]
	}
	_, err := io.WriteString(f.w, line+"\n")
	return err
}

// describe returns the label, short session id, working directory and
// detail of a row, all cleaned.
func (f *formatter) describe(r Row) (label, session, cwd, detail string) {
	b := r.Event.Body
	switch b.Kind {
	case entry.KindEvent:
	case entry.KindFinding:
		if len(r.Findings) == 1 && r.Findings[0].Ref != 0 {
			detail = fmt.Sprintf("refers to seq %d, which is not in the log before it", r.Findings[0].Ref)
		}
		return "finding", "-", "", detail
	default:
		return clean(string(b.Kind)), "-", "", clean(compactJSON(b.Data))
	}
	ev, ok := normOf(b)
	if !ok {
		return "event", "-", "", "normalized event cannot be read"
	}
	raw := rawFields(b.Raw)
	session = "-"
	if ev.SessionID != "" {
		session = clean(firstRunes(ev.SessionID, sessionWidth))
	}
	cwd = clean(f.tilde(ev.CWD))
	tool := clean(ev.ToolName)
	target := clean(f.target(ev, raw))
	switch ev.Event {
	case event.ToolPre:
		label = tool
		if label == "" {
			label = "tool"
		}
		detail = target
	case event.ToolPost:
		label, detail = "done", join(tool, target)
	case event.ToolError:
		label, detail = "failed", join(tool, target)
		if msg := firstLine(rawString(raw, "error")); msg != "" {
			detail += ": " + clean(msg)
		}
	case event.PermissionRequest:
		label, detail = "ask", join(tool, target)+" (permission requested)"
	case event.PermissionDenied:
		why := "permission denied"
		if ev.PermissionMode != "" {
			why += ": " + clean(ev.PermissionMode) + " mode"
		}
		label, detail = "denied", join(tool, target)+" ("+why+")"
	case event.Prompt:
		label, detail = "prompt", `"`+clean(rawString(raw, "prompt"))+`"`
	case event.SessionStart:
		label, detail = "start", "session started"+paren(rawString(raw, "source"))
	case event.SessionEnd:
		label, detail = "end", "session ended"+paren(rawString(raw, "reason"))
	case event.SubagentStart:
		label, detail = "subagent", "started"+paren(rawString(raw, "agent_type"))
	case event.SubagentStop:
		label, detail = "subagent", "stopped"+paren(rawString(raw, "agent_type"))
	case event.ConfigChange:
		label, detail = "config", join(clean(rawString(raw, "source")), target)
	case event.Stop:
		label, detail = "stop", "turn ended"
	case event.Compact:
		label, detail = "compact", "context compacted"+paren(rawString(raw, "trigger"))
	default:
		label, detail = "other", join(clean(ev.Harness), clean(rawString(raw, "hook_event_name")))
		if b64 := rawString(raw, "unparsed_b64"); b64 != "" {
			if msg, err := base64.StdEncoding.DecodeString(b64); err == nil {
				detail = join(clean(ev.Harness), fmt.Sprintf("message that is not an event envelope (%d bytes)", len(msg)))
			}
		}
	}
	return label, session, cwd, detail
}

// target is what a tool acts on: the command, the paths, the URLs, or else
// its input as JSON.
func (f *formatter) target(ev event.Event, raw map[string]json.RawMessage) string {
	switch {
	case ev.Command != "":
		return ev.Command
	case len(ev.Paths) > 0:
		paths := make([]string, len(ev.Paths))
		for i, p := range ev.Paths {
			paths[i] = f.relative(p, ev.CWD)
		}
		return strings.Join(paths, " ")
	case len(ev.URLs) > 0:
		return strings.Join(ev.URLs, " ")
	}
	if in := compactJSON(raw["tool_input"]); in != "{}" {
		return in
	}
	return ""
}

func (f *formatter) relative(p, cwd string) string {
	cwd = strings.TrimRight(cwd, "/")
	if cwd != "" && strings.HasPrefix(p, cwd+"/") {
		return p[len(cwd)+1:]
	}
	return f.tilde(p)
}

func (f *formatter) tilde(p string) string {
	if f.home != "" && (p == f.home || strings.HasPrefix(p, f.home+"/")) {
		return "~" + p[len(f.home):]
	}
	return p
}

func rawFields(raw json.RawMessage) map[string]json.RawMessage {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	return m
}

func rawString(m map[string]json.RawMessage, key string) string {
	var s string
	if json.Unmarshal(m[key], &s) != nil {
		return ""
	}
	return s
}

func compactJSON(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var buf bytes.Buffer
	if json.Compact(&buf, raw) != nil {
		return string(raw)
	}
	return buf.String()
}

func paren(s string) string {
	if s == "" {
		return ""
	}
	return " (" + clean(s) + ")"
}

func join(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	return a + " " + b
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return line
}

func firstRunes(s string, n int) string {
	for i := range s {
		if n == 0 {
			return s[:i]
		}
		n--
	}
	return s
}

func pad(s string, width int) string {
	if n := displayWidth(s); n < width {
		return s + strings.Repeat(" ", width-n)
	}
	return s
}

// cut shortens s to width terminal columns, ending it with an ellipsis. A
// width of 0 or less leaves s whole.
func cut(s string, width int) string {
	if width <= 0 || displayWidth(s) <= width {
		return s
	}
	room := width - len(ellipsis)
	tail := ellipsis
	if room < 0 {
		room, tail = width, ""
	}
	used := 0
	for i, r := range s {
		w := runeWidth(r)
		if used+w > room {
			return s[:i] + tail
		}
		used += w
	}
	return s + tail
}

// displayWidth is the number of terminal columns s takes once cleaned.
func displayWidth(s string) int {
	n := 0
	for _, r := range s {
		n += runeWidth(r)
	}
	return n
}

// wideRanges are the East Asian Wide and Fullwidth blocks, and the emoji
// blocks terminals draw two columns wide. The table is coarse on purpose:
// it covers the scripts and symbols that occur in paths and prompts, and an
// error in a rare block costs a misaligned column, not a wrapped line.
var wideRanges = [][2]rune{
	{0x1100, 0x115F}, {0x231A, 0x231B}, {0x2329, 0x232A}, {0x23E9, 0x23EC},
	{0x23F0, 0x23F0}, {0x23F3, 0x23F3}, {0x25FD, 0x25FE}, {0x2614, 0x2615},
	{0x2648, 0x2653}, {0x267F, 0x267F}, {0x2693, 0x2693}, {0x26A1, 0x26A1},
	{0x26AA, 0x26AB}, {0x26BD, 0x26BE}, {0x26C4, 0x26C5}, {0x26CE, 0x26CE},
	{0x26D4, 0x26D4}, {0x26EA, 0x26EA}, {0x26F2, 0x26F3}, {0x26F5, 0x26F5},
	{0x26FA, 0x26FA}, {0x26FD, 0x26FD}, {0x2705, 0x2705}, {0x270A, 0x270B},
	{0x2728, 0x2728}, {0x274C, 0x274C}, {0x274E, 0x274E}, {0x2753, 0x2755},
	{0x2757, 0x2757}, {0x2795, 0x2797}, {0x27B0, 0x27B0}, {0x27BF, 0x27BF},
	{0x2B1B, 0x2B1C}, {0x2B50, 0x2B50}, {0x2B55, 0x2B55}, {0x2E80, 0x303E},
	{0x3041, 0x33FF}, {0x3400, 0x4DBF}, {0x4E00, 0x9FFF}, {0xA000, 0xA4CF},
	{0xA960, 0xA97F}, {0xAC00, 0xD7A3}, {0xF900, 0xFAFF}, {0xFE10, 0xFE19},
	{0xFE30, 0xFE6F}, {0xFF00, 0xFF60}, {0xFFE0, 0xFFE6}, {0x16FE0, 0x16FE4},
	{0x17000, 0x18CFF}, {0x1B000, 0x1B2FF}, {0x1F004, 0x1F004}, {0x1F0CF, 0x1F0CF},
	{0x1F18E, 0x1F18E}, {0x1F191, 0x1F19A}, {0x1F200, 0x1F251}, {0x1F300, 0x1F64F},
	{0x1F680, 0x1F6FF}, {0x1F7E0, 0x1F7EB}, {0x1F90C, 0x1F9FF}, {0x1FA70, 0x1FAFF},
	{0x20000, 0x2FFFD}, {0x30000, 0x3FFFD},
}

// runeWidth is the number of columns r takes: 0 for combining marks, 2 for
// wide characters, 1 otherwise. Control and format characters never reach
// it, because clean escapes them first.
func runeWidth(r rune) int {
	switch {
	case r < 0x300:
		return 1
	case unicode.In(r, unicode.Mn, unicode.Me):
		return 0
	}
	for _, rg := range wideRanges {
		if r < rg[0] {
			return 1
		}
		if r <= rg[1] {
			return 2
		}
	}
	return 1
}

// clean makes s safe to print on one terminal line: line breaks, control
// characters, invisible formatting characters (bidirectional overrides,
// zero-width spaces) and invalid UTF-8 are shown as escapes.
func clean(s string) string {
	plain := true
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] >= 0x7f {
			plain = false
			break
		}
	}
	if plain {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, w := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && w == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.In(r, unicode.Zl, unicode.Zp):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
		i += w
	}
	return b.String()
}

// jsonRow is one line of --json output: the entry as stored and the
// findings that refer to it.
type jsonRow struct {
	Hash     string           `json:"hash"`
	MAC      string           `json:"mac"`
	Body     json.RawMessage  `json:"body"`
	Findings []detect.Finding `json:"findings"`
}

// writeJSONRow writes r as one line of JSON in the shape of jsonRow. The
// body is written as stored. Everything else is encoded here, so it is
// always escaped down to printable characters; so is the body on a
// terminal, where characters that valid JSON may hold unescaped (DEL, C1
// controls, bidirectional and other format characters, line separators)
// would change how the line is shown. A \u escape decodes to the same
// string, so the JSON means the same either way.
func writeJSONRow(w io.Writer, r Row, terminal bool) error {
	fds := r.Findings
	if fds == nil {
		fds = []detect.Finding{}
	}
	body := r.Event.Line.Body
	if len(body) == 0 {
		return fmt.Errorf("entry %d has no body", r.Event.Body.Seq)
	}
	if terminal {
		body = escapeForTerminal(body)
	}
	var buf bytes.Buffer
	buf.WriteString(`{"hash":`)
	if err := writeEscapedJSON(&buf, r.Event.Line.Hash); err != nil {
		return err
	}
	buf.WriteString(`,"mac":`)
	if err := writeEscapedJSON(&buf, r.Event.Line.MAC); err != nil {
		return err
	}
	buf.WriteString(`,"body":`)
	buf.Write(body)
	buf.WriteString(`,"findings":`)
	if err := writeEscapedJSON(&buf, fds); err != nil {
		return err
	}
	buf.WriteString("}\n")
	_, err := w.Write(buf.Bytes())
	return err
}

func writeEscapedJSON(buf *bytes.Buffer, v any) error {
	var tmp bytes.Buffer
	enc := json.NewEncoder(&tmp)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return err
	}
	buf.Write(escapeForTerminal(bytes.TrimSuffix(tmp.Bytes(), []byte("\n"))))
	return nil
}

// escapeForTerminal rewrites a line of JSON so that only printable
// characters remain. Outside strings JSON holds no such characters, so every
// one met is inside a string, where \uXXXX means the same.
func escapeForTerminal(b []byte) []byte {
	var out []byte
	for i := 0; i < len(b); {
		r, w := utf8.DecodeRune(b[i:])
		switch {
		case r == utf8.RuneError && w == 1:
			out = append(out, `\ufffd`...)
		case r == '\n' || (r >= 0x20 && r < 0x7f):
			out = append(out, b[i:i+w]...)
		case r == 0x7f || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.In(r, unicode.Zl, unicode.Zp):
			if r > 0xffff {
				hi, lo := utf16.EncodeRune(r)
				out = fmt.Appendf(out, `\u%04x\u%04x`, hi, lo)
			} else {
				out = fmt.Appendf(out, `\u%04x`, r)
			}
		default:
			out = append(out, b[i:i+w]...)
		}
		i += w
	}
	return out
}

// thousands formats n with commas between groups of three digits.
func thousands(n uint64) string {
	s := strconv.FormatUint(n, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
