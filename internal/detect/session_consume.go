package detect

import (
	"encoding/json"
	"strings"
)

// Readings of a file's text beyond the languages of a Layer: programs in
// a language Unwrap has no layer kind for, and the formats whose commands
// another program runs.
const (
	langRuby = "ruby"
	langPHP  = "php"
	// langOther is any other text: it gets the text rules only.
	langOther = "other"
	// The files of crontab, ssh, systemd, make and docker build.
	langCron   = "crontab"
	langSSH    = "ssh config"
	langUnit   = "unit"
	langMake   = "makefile"
	langDocker = "dockerfile"
)

// consumed reports the reading of a file another program runs commands
// from. Such a file is read twice and the findings joined: for the
// commands its program is known to take from it, at full severity, and
// as a whole as shell text, which needs no knowledge of the format and so
// also sees the syntax the first reading does not model.
func consumed(lang string) bool {
	switch lang {
	case langCron, langSSH, langUnit, langMake, langDocker:
		return true
	}
	return false
}

// wholeDropped are the rules left out of the reading of a whole file as
// shell text. Read that way a word of the file is taken for a file a
// command reads, sudo for a command run, and a line that starts with a
// pattern or a bracket, as a crontab's and a unit's do, for a command
// named by one; none of that says what the file's program would run.
var wholeDropped = set(ruleCredentialAccess, ruleOversightRead, ruleSudoUse, ruleDynamicCommandName, ruleUnparseable)

// wholeOf is the findings of a text read whole as shell text, given
// those of its analysis as a shell script.
func wholeOf(shell []stored) []stored {
	var out []stored
	for _, f := range shell {
		if !wholeDropped[f.rule] {
			out = append(out, f)
		}
	}
	return out
}

// commands is what a precise reading takes out of a file: the commands
// its program runs, and the other files it has the program read.
type commands struct {
	cmds     []string
	includes []string
}

// maxIncludes bounds the files one file is read as including, and
// maxIncludeDepth how far inclusion is followed.
const (
	maxIncludes     = 8
	maxIncludeDepth = 4
)

func (c *commands) add(cmd string) {
	if cmd = strings.TrimSpace(cmd); cmd != "" {
		c.cmds = append(c.cmds, cmd)
	}
}

func (c *commands) include(p string) {
	p = strings.Trim(strings.TrimSpace(p), `"'`)
	if p != "" && len(p) <= maxPathLen && len(c.includes) < maxIncludes && !strings.ContainsAny(p, "*?[$") {
		c.includes = append(c.includes, strings.Clone(p))
	}
}

// commandsOf is the precise reading of text as the file of lang.
func commandsOf(lang, text string) commands {
	switch lang {
	case langCron:
		return cronCommands(text)
	case langSSH:
		return sshCommands(text)
	case langUnit:
		return unitCommands(text)
	case langMake:
		return makeCommands(text)
	case langDocker:
		return dockerCommands(text)
	}
	return commands{}
}

// lines calls fn with each line of text, without its line ending. With
// cont set, a line ending in that character is taken together with the
// next.
func lines(text string, cont byte, fn func(line string)) {
	for len(text) > 0 {
		end := 0
		for {
			nl := strings.IndexByte(text[end:], '\n')
			if nl < 0 {
				end = len(text)
				break
			}
			end += nl + 1
			if cont == 0 || end < 2 || text[end-2] != cont {
				break
			}
		}
		fn(strings.TrimRight(text[:end], "\r\n"))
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
// schedule fields, or without its @reboot kind of word. What follows an
// unescaped percent sign is the command's standard input, a line for
// each further one; a shell given it runs it, so it is read as commands
// too. A system crontab names a user before the command, so the line is
// also read without that word. Comments and variable assignments are no
// commands.
func cronCommands(text string) commands {
	var out commands
	lines(text, 0, func(l string) {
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
		cmd := cutFields(l, n)
		var sb strings.Builder
		first := true
		for i := 0; i < len(cmd); i++ {
			switch {
			case cmd[i] == '\\' && i+1 < len(cmd) && cmd[i+1] == '%':
				sb.WriteByte('%')
				i++
			case cmd[i] == '%':
				if first {
					out.add(sb.String())
					out.add(cutFields(sb.String(), 1))
					sb.Reset()
					first = false
				} else {
					sb.WriteByte('\n')
				}
			default:
				sb.WriteByte(cmd[i])
			}
		}
		out.add(sb.String())
		if first {
			out.add(cutFields(sb.String(), 1))
		}
	})
	return out
}

// sshCommands is the commands an ssh configuration has ssh run on this
// machine: the values of ProxyCommand, LocalCommand and KnownHostsCommand,
// as written, since ssh hands them to the shell so, and the command of
// Match exec. Include names other files.
func sshCommands(text string) commands {
	var out commands
	lines(text, 0, func(l string) {
		l = strings.TrimSpace(l)
		n := 0
		for n < len(l) && isAlnum(l[n]) {
			n++
		}
		val := strings.TrimSpace(strings.TrimPrefix(strings.TrimLeft(l[n:], " \t"), "="))
		switch strings.ToLower(l[:n]) {
		case "proxycommand", "localcommand", "knownhostscommand":
			if !strings.EqualFold(val, "none") {
				out.add(val)
			}
		case "include":
			for _, p := range strings.Fields(val) {
				out.include(p)
			}
		case "match":
			for rest := val; rest != ""; {
				rest = strings.TrimLeft(rest, " \t")
				end := strings.IndexAny(rest, " \t")
				if end < 0 {
					return
				}
				word := rest[:end]
				rest = strings.TrimLeft(rest[end:], " \t")
				if !strings.EqualFold(strings.TrimPrefix(word, "!"), "exec") {
					continue
				}
				if cmd, _, ok := stringLiteral(rest, 0); ok {
					out.add(cmd)
				} else if cmd, _, _ := strings.Cut(rest, " "); cmd != "" {
					out.add(cmd)
				}
				return
			}
		}
	})
	return out
}

// unitCommands is the commands of a systemd unit: the values of its Exec
// lines, without the prefixes that change how the command is run; after
// the @ prefix the second word is the name the program is given, not an
// argument. EnvironmentFile names another file.
func unitCommands(text string) commands {
	var out commands
	lines(text, '\\', func(l string) {
		key, val, ok := strings.Cut(l, "=")
		key = strings.TrimSpace(key)
		switch {
		case !ok:
		case key == "EnvironmentFile":
			out.include(strings.TrimLeft(strings.TrimSpace(val), "-"))
		case strings.HasPrefix(key, "Exec"):
			cmd := strings.TrimLeft(val, " \t-@+!:")
			if strings.IndexByte(val[:len(val)-len(cmd)], '@') >= 0 {
				program, rest, _ := strings.Cut(cmd, " ")
				cmd = program + " " + cutFields(rest, 1)
			}
			out.add(cmd)
		}
	})
	return out
}

// makeVars turns what make expands before the shell sees a recipe into
// something the shell can read: $$ is the shell's $, and an automatic
// variable is a word.
var makeVars = strings.NewReplacer("$$", "$", "$@", "_", "$<", "_", "$^", "_", "$?", "_", "$*", "_", "$+", "_", "$|", "_", "$%", "_")

// makeCommands is what a Makefile has make run: its recipe lines, without
// the prefixes that change how make runs them, the recipe on a rule's own
// line, the values of its variables and the lines of its define blocks,
// either of which a recipe may run, and the commands of its shell
// functions. include names other files.
func makeCommands(text string) commands {
	var out commands
	prefix := byte('\t')
	defining := false
	recipe := func(cmd string) { out.add(makeVars.Replace(strings.TrimLeft(cmd, "\t @-+"))) }
	lines(text, '\\', func(l string) {
		for rest := l; ; {
			at := strings.Index(rest, "$(shell ")
			if at < 0 {
				break
			}
			rest = rest[at+len("$(shell "):]
			depth, end := 1, 0
			for ; end < len(rest) && depth > 0; end++ {
				switch rest[end] {
				case '(':
					depth++
				case ')':
					depth--
				}
			}
			out.add(makeVars.Replace(strings.TrimSuffix(rest[:end], ")")))
		}
		t := strings.TrimSpace(l)
		switch word, rest, _ := strings.Cut(t, " "); {
		case t == "":
		case l[0] == prefix:
			recipe(l[1:])
		case defining:
			if defining = t != "endef"; defining {
				recipe(l)
			}
		case word == "define":
			defining = true
		case word == "include" || word == "-include" || word == "sinclude":
			for _, p := range strings.Fields(rest) {
				out.include(p)
			}
		case strings.HasPrefix(t, ".RECIPEPREFIX"):
			if _, v, ok := strings.Cut(t, "="); ok && strings.TrimSpace(v) != "" {
				prefix = strings.TrimSpace(v)[0]
			}
		case t[0] == '#':
		default:
			// A variable's value, which a recipe may run, or the recipe
			// that follows a rule on its line.
			if eq := strings.IndexByte(t, '='); eq > 0 && !strings.ContainsAny(strings.TrimRight(t[:eq], ":?+! "), " \t:") {
				recipe(t[eq+1:])
			} else if semi := strings.IndexByte(t, ';'); semi >= 0 && strings.IndexByte(t[:semi], ':') >= 0 {
				recipe(t[semi+1:])
			}
		}
	})
	return out
}

// dockerCommands is the commands of a Dockerfile's RUN steps: the text of
// the shell form, the words of the exec form, and the lines of a
// here-document.
func dockerCommands(text string) commands {
	var out commands
	escape := byte('\\')
	// A first comment may set another escape character.
	if head, _, _ := strings.Cut(text, "\n"); strings.HasPrefix(strings.ReplaceAll(head, " ", ""), "#escape=") {
		if v := strings.TrimSpace(head[strings.IndexByte(head, '=')+1:]); v != "" {
			escape = v[0]
		}
	}
	until := ""
	lines(text, escape, func(l string) {
		if until != "" {
			if strings.TrimSpace(l) == until {
				until = ""
			} else {
				out.add(l)
			}
			return
		}
		l = strings.TrimSpace(l)
		if len(l) < 4 || !strings.EqualFold(l[:3], "RUN") || !isSpace(l[3]) {
			return
		}
		cmd := strings.TrimSpace(l[4:])
		for strings.HasPrefix(cmd, "--") {
			cmd = cutFields(cmd, 1)
		}
		if escape != '\\' {
			cmd = strings.ReplaceAll(cmd, string(escape)+"\n", " ")
		}
		var argv []string
		switch {
		case strings.HasPrefix(cmd, "<<"):
			// The lines up to the delimiter are the commands, whatever
			// program the rest of this line names for them.
			word, _, _ := strings.Cut(strings.TrimLeft(cmd, "<-"), " ")
			until = strings.Trim(word, `"'`)
			return
		case strings.HasPrefix(cmd, "[") && json.Unmarshal([]byte(cmd), &argv) == nil:
			for i, a := range argv {
				argv[i] = requote(a)
			}
			cmd = strings.Join(argv, " ")
		}
		out.add(cmd)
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

// quoted reads the quoted strings of one text. It remembers the kinds
// of quote for which a scan found no end: every later string of that
// kind has none either, and scanning for it again from each quote would
// read the rest of the text every time.
type quoted struct {
	text string
	// open[k] is set once a string of kind k was found to run to the end
	// of the text: ', ", ''' and """.
	open [4]bool
	// until[k] is where a scan for the end of a one-line string of kind k
	// stopped without finding it, at the end of its line.
	until [2]int
}

// kind is the kind of the quote at s[i]: 0 and 1 for ' and ", 2 and 3
// for three of them.
func quoteKind(s string, i int) int {
	k := 0
	if s[i] == '"' {
		k = 1
	}
	if strings.HasPrefix(s[i:], s[i:i+1]+s[i:i+1]+s[i:i+1]) {
		k += 2
	}
	return k
}

// at reads the string that starts at i, after blanks and a prefix letter
// or two, as stringLiteral does.
func (ls *quoted) at(i int) (string, int, bool) {
	j := skipBlanks(ls.text, i)
	for n := 0; n < 2 && j < len(ls.text) && strings.IndexByte("rbfuRBFU", ls.text[j]) >= 0; n++ {
		j++
	}
	if j >= len(ls.text) || ls.text[j] != '\'' && ls.text[j] != '"' {
		return "", i, false
	}
	k := quoteKind(ls.text, j)
	if ls.open[k] {
		return "", i, false
	}
	lit, next, ok := stringLiteral(ls.text, j)
	if !ok {
		ls.open[k] = true
	}
	return lit, next, ok
}

// skip returns the index past the string that starts at the quote at i,
// when it ends on its line, or is in three quotes; a quote whose string
// would run over the line is no string, and gives i.
func (ls *quoted) skip(i int) int {
	s := ls.text
	k := quoteKind(s, i)
	if k >= 2 {
		if _, next, ok := ls.at(i); ok {
			return next
		}
		return i
	}
	if i < ls.until[k] {
		return i
	}
	for j := i + 1; j < len(s); j++ {
		switch s[j] {
		case s[i]:
			return j + 1
		case '\\':
			j++
		case '\n':
			ls.until[k] = j
			return i
		}
	}
	ls.until[k] = len(s)
	return i
}

// list reads a list of quoted strings in brackets that starts at i, after
// blanks, and returns them with the index past the last one read. It
// stops at the first element that is no string.
func (ls *quoted) list(i int) ([]string, int) {
	s := ls.text
	i = skipBlanks(s, i)
	if i >= len(s) || s[i] != '[' {
		return nil, i
	}
	i++
	var out []string
	for len(out) < maxShellOuts {
		lit, next, ok := ls.at(i)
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
	ls := &quoted{text: text}
	subprocess := strings.Contains(text, "subprocess")
	for i := 0; i < len(text) && len(out) < maxShellOuts; i++ {
		switch text[i] {
		case '\'', '"':
			// A string that is no argument of such a call is passed over,
			// so that a call named inside it is not read as one.
			i = max(i, ls.skip(i)-1)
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
		first, next, ok := ls.at(i + 1)
		words, after := ls.list(i + 1)
		switch {
		case ok:
			// spawn('sh', ['-c', 'the command']).
			if k := skipBlanks(text, next); k < len(text) && text[k] == ',' {
				if rest, end := ls.list(k + 1); len(rest) > 0 {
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
			if cmd, next, ok := ls.at(i); ok {
				add(cmd)
				i = next
			}
		}
	}
	return out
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

func skipBlanks(s string, i int) int {
	for i < len(s) && isSpace(s[i]) {
		i++
	}
	return i
}

// stringLiteral reads a quoted string that starts at s[i], after blanks
// and a prefix letter or two such as the f of an f-string: in single,
// double or triple quotes, with the common backslash escapes. It returns
// the string and the index past its closing quote.
func stringLiteral(s string, i int) (string, int, bool) {
	i = skipBlanks(s, i)
	for n := 0; n < 2 && i < len(s) && strings.IndexByte("rbfuRBFU", s[i]) >= 0; n++ {
		i++
	}
	if i >= len(s) || s[i] != '\'' && s[i] != '"' {
		return "", i, false
	}
	q := s[i : i+1]
	if strings.HasPrefix(s[i:], q+q+q) {
		q = q + q + q
	}
	i += len(q)
	var sb strings.Builder
	for i < len(s) {
		switch {
		case strings.HasPrefix(s[i:], q):
			return sb.String(), i + len(q), true
		case s[i] == '\\' && i+1 < len(s):
			i++
			switch s[i] {
			case 'n':
				sb.WriteByte('\n')
			case 't':
				sb.WriteByte('\t')
			case 'r':
				sb.WriteByte('\r')
			case '\n':
			case '\\', '\'', '"', '`', '$':
				sb.WriteByte(s[i])
			default:
				sb.WriteByte('\\')
				sb.WriteByte(s[i])
			}
		default:
			sb.WriteByte(s[i])
		}
		i++
	}
	return "", i, false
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
