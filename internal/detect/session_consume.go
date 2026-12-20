package detect

import (
	"encoding/json"
	"path"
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

// without is found less the findings of the rules in drop.
func without(found []stored, drop map[string]bool) []stored {
	var out []stored
	for _, f := range found {
		if !drop[f.rule] {
			out = append(out, f)
		}
	}
	return out
}

// softDropped are the rules left out of the reading of a Makefile's
// variable values and define blocks: they are no commands until a recipe
// uses them, and a value is often a pattern or a sentence. namedDropped
// is the rule left out of the recipes whose names make decides.
var (
	softDropped  = set(ruleDynamicCommandName, ruleUnparseable)
	namedDropped = set(ruleDynamicCommandName)
)

// commands is what a precise reading takes out of a file: the commands
// its program runs, each a scope of its own; the texts that are no command
// until something runs them, a Makefile's variable values and define
// blocks; and the other files it has the program read.
type commands struct {
	cmds, soft []string
	// named are the recipes of a Makefile that refer to what make expands
	// and in which the shell makes up no name, see namedByMake.
	named []string
	// dirs, when set, holds for each of cmds the directory it runs in, as
	// a key: the WORKDIR of a Dockerfile at that step. dir is the directory
	// all of them run in when the file names one, a unit's
	// WorkingDirectory.
	dirs []string
	dir  string
	// copies are the files a Dockerfile's COPY and ADD steps put into the
	// image.
	copies   []copied
	includes []string
	// bytes is the size of what was taken and limit its bound; capped
	// says a command was left out, and crowded an included file.
	bytes, limit    int
	capped, crowded bool
}

// copied is a file of the build directory, src, and the path dst a
// Dockerfile gives it in the image.
type copied struct{ dst, src string }

const (
	// maxCommands bounds the commands taken out of one file, and their
	// size together is bounded by the size of the file: nested shell
	// functions would otherwise give the rest of a line once for each.
	maxCommands = 4096
	// maxIncludes bounds the files one file is read as including,
	// maxIncludeDepth how far inclusion is followed, and maxClosure the
	// files read for one file with all it includes.
	maxIncludes     = 64
	maxIncludeDepth = 4
	maxClosure      = 256
	// maxGlobMatches bounds the tracked files one include pattern names.
	maxGlobMatches = 64
	// maxGroups bounds the directories whose commands are analysed
	// together, one text for each.
	maxGroups = 8
)

func (c *commands) put(list *[]string, cmd string) bool {
	cmd = strings.TrimSpace(cmd)
	switch {
	case cmd == "":
	case len(c.cmds)+len(c.soft)+len(c.named) >= maxCommands || c.bytes+len(cmd) > c.limit:
		c.capped = true
	default:
		c.bytes += len(cmd)
		*list = append(*list, cmd)
		return true
	}
	return false
}

func (c *commands) add(cmd string)     { c.put(&c.cmds, cmd) }
func (c *commands) addSoft(cmd string) { c.put(&c.soft, cmd) }

// addIn adds a command that runs in the directory dir.
func (c *commands) addIn(dir, cmd string) {
	if c.put(&c.cmds, cmd) {
		c.dirs = append(c.dirs, dir)
	}
}

func (c *commands) include(p string) {
	p = strings.Trim(strings.TrimSpace(p), `"'`)
	switch {
	case p == "" || len(p) > maxPathLen || strings.IndexByte(p, '$') >= 0:
	case len(c.includes) >= maxIncludes:
		c.crowded = true
	default:
		c.includes = append(c.includes, strings.Clone(p))
	}
}

// commandsOf is the precise reading of text as the file of lang.
func commandsOf(lang, text string) commands {
	c := commands{limit: 2*len(text) + 1024}
	switch lang {
	case langCron:
		cronCommands(&c, text)
	case langSSH:
		sshCommands(&c, text)
	case langUnit:
		unitCommands(&c, text)
	case langMake:
		makeCommands(&c, text)
	case langDocker:
		dockerCommands(&c, text)
	}
	return c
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

// logical calls fn with each logical line of text: a line ending in cont
// is taken together with the next, a line break between them. A line that
// begins, after blanks, with one of comments is no line at all: it neither
// continues nor ends the line around it. CRLF line endings are read as LF.
// raw, when set, is asked before a line that continues none, and has the
// line given as it is.
func logical(text string, cont byte, comments string, raw func() bool, fn func(line string)) {
	var sb strings.Builder
	open := false
	for len(text) > 0 {
		line, rest, _ := strings.Cut(text, "\n")
		text = rest
		line = strings.TrimSuffix(line, "\r")
		if !open && raw != nil && raw() {
			fn(line)
			continue
		}
		if t := strings.TrimLeft(line, " \t"); t != "" && strings.IndexByte(comments, t[0]) >= 0 {
			continue
		}
		more := line != "" && line[len(line)-1] == cont
		if !open && !more {
			fn(line)
			continue
		}
		if open {
			sb.WriteByte('\n')
		}
		sb.WriteString(line)
		if open = more; !open {
			fn(sb.String())
			sb.Reset()
		}
	}
	if open {
		fn(sb.String())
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

// reservedWords start or continue a compound command: a line that begins
// with one is not a command complete in itself.
var reservedWords = set("if", "then", "else", "elif", "fi", "do", "done", "case", "esac", "while", "until", "for", "select", "function", "in", "time", "coproc", "{", "}", "!", "[[", "]]")

// selfContained reports a command that is complete in itself: no quote,
// substitution, here-document or compound command left open.
func selfContained(cmd string) bool {
	whole, _ := scoped(cmd)
	return whole
}

// scoped reads one command a program takes from its file and runs in a
// shell of its own. whole reports that it is complete in itself, so that
// it reads the same with other such commands on the lines around it.
// stateless reports that it also leaves nothing behind that the analysis
// would carry to the command on the next line, where the program's next
// shell knows nothing of it: it changes no directory, sets no variable and
// loops over none. Such commands are analysed together as they are; one
// that is complete and leaves something behind is put among them as a
// subshell, and one that is not complete is analysed alone, see
// shellEach.
func scoped(cmd string) (whole, stateless bool) {
	whole, stateless, _ = scope(cmd)
	return whole, stateless
}

// maxScopeNames bounds the variables of one command that are taken away
// again after it.
const maxScopeNames = 16

// scope is scoped, with the variables the command sets or loops over:
// the analysis keeps those past a subshell, so the reading of the
// commands after it has to take them away, see shellEach.
func scope(cmd string) (whole, stateless bool, names []string) {
	if strings.HasSuffix(cmd, "\\") || strings.Contains(cmd, "<<") {
		return false, false, nil
	}
	first, _, _ := strings.Cut(strings.TrimLeft(cmd, " \t"), " ")
	if !strings.ContainsAny(cmd, "'\"`$(){}\\|&;\n#") && !reservedWords[first] {
		// One simple command of plain words: it leaves something behind
		// only as cd, pushd or popd, as an assignment, or behind a word
		// such as env or export, which the parser reads.
		_, wraps := precommands[baseName(first)]
		if !strings.Contains(cmd, "cd") && !strings.Contains(cmd, "pushd") && !strings.Contains(cmd, "popd") &&
			(strings.IndexByte(cmd, '=') < 0 || strings.IndexByte(first, '=') < 0 && !wraps && !declarations[first]) {
			return true, true, nil
		}
	}
	if len(cmd) > maxFileText {
		return false, false, nil
	}
	s, ok := parseRecovered(cmd)
	if !ok {
		return false, false, nil
	}
	stateless = true
	name := func(n string) {
		if stateless = false; len(names) < maxScopeNames && isAssignment(n+"=") {
			names = append(names, n)
		}
	}
	for _, l := range s.loops {
		name(l.name)
	}
	for _, p := range s.Pipelines {
		for i := range p {
			switch b := baseName(p[i].Name); {
			case b == "cd" || b == "pushd" || b == "popd":
				stateless = false
			case b == "" || declarations[b]:
				for _, a := range p[i].Assigns {
					n, _, _ := strings.Cut(a, "=")
					name(strings.TrimSuffix(n, "+"))
				}
			}
		}
	}
	return true, stateless, names
}

// afterUser is cmd without its first word when that word may be the user
// a system crontab names before the command, and empty when it is no
// name a user has: a path, say.
func afterUser(cmd string) string {
	name := strings.TrimLeft(cmd, " \t")
	if end := strings.IndexAny(name, " \t"); end >= 0 {
		name = name[:end]
	}
	for i := 0; i < len(name); i++ {
		if c := name[i]; !isAlnum(c) && c != '_' && c != '-' && c != '.' {
			return ""
		}
	}
	return cutFields(cmd, 1)
}

// maxCronVars bounds the variables of a crontab that are remembered.
const maxCronVars = 16

// cronCommands is the commands of a crontab: each line without its five
// schedule fields, or without its @reboot kind of word. What follows an
// unescaped percent sign is the command's standard input, a line for
// each further one; a shell given it runs it, so it is read as one
// script too. A system crontab names a user before the command, so the line is
// also read without its first word where that may be a user's name. Comments and variable assignments are no
// commands, but the file a SHELL or BASH_ENV variable names is run, and a
// command that uses a variable set on a line before it is read with that
// assignment in front, as cron sets it in the command's environment.
func cronCommands(out *commands, text string) {
	var names, values []string
	add := func(cmd string) {
		if strings.IndexByte(cmd, '$') < 0 || len(names) == 0 {
			out.add(cmd)
			return
		}
		var sb strings.Builder
		for i, name := range names {
			if strings.Contains(cmd, "$"+name) || strings.Contains(cmd, "${"+name+"}") {
				sb.WriteString(name + "=" + requote(values[i]) + "; ")
			}
		}
		sb.WriteString(cmd)
		out.add(sb.String())
	}
	lines(text, 0, func(l string) {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '#' {
			return
		}
		if eq := strings.IndexByte(l, '='); eq > 0 && l[0] != '@' && isAssignment(strings.TrimSpace(l[:eq])+"=") {
			name, value := strings.TrimSpace(l[:eq]), strings.Trim(strings.TrimSpace(l[eq+1:]), `"'`)
			if name == "SHELL" || name == "BASH_ENV" || name == "ENV" {
				out.add(value)
			}
			// The latest value of a name is the one a later command gets.
			for i, n := range names {
				if n == name {
					names, values = append(names[:i:i], names[i+1:]...), append(values[:i:i], values[i+1:]...)
					break
				}
			}
			if len(names) < maxCronVars && len(value) <= maxPathLen {
				names, values = append(names, name), append(values, value)
			}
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
			case cmd[i] == '%' && first:
				add(sb.String())
				add(afterUser(sb.String()))
				sb.Reset()
				first = false
			case cmd[i] == '%':
				sb.WriteByte('\n')
			default:
				sb.WriteByte(cmd[i])
			}
		}
		add(sb.String())
		if first {
			add(afterUser(sb.String()))
		}
	})
}

// sshCommands is the commands an ssh configuration has ssh run on this
// machine: the values of ProxyCommand, LocalCommand and KnownHostsCommand,
// as written, since ssh hands them to the shell so, and the command of
// Match exec. Include names other files.
func sshCommands(out *commands, text string) {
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
}

// unitCommands is the commands of a systemd unit: the values of its Exec
// lines, without the prefixes that change how the command is run; after
// the @ prefix the second word is the name the program is given, not an
// argument. A line that starts with # or ; is a comment, wherever it
// stands. WorkingDirectory is where the commands run, and EnvironmentFile
// names another file.
func unitCommands(out *commands, text string) {
	logical(text, '\\', "#;", nil, func(l string) {
		key, val, ok := strings.Cut(l, "=")
		key = strings.TrimSpace(key)
		switch {
		case !ok:
		case key == "EnvironmentFile":
			out.include(strings.TrimLeft(strings.TrimSpace(val), "-"))
		case key == "WorkingDirectory":
			out.dir = strings.TrimLeft(strings.TrimSpace(val), "-")
		case strings.HasPrefix(key, "Exec"):
			cmd := strings.TrimLeft(val, " \t-@+!:")
			if strings.IndexByte(val[:len(val)-len(cmd)], '@') >= 0 {
				program, rest, _ := strings.Cut(cmd, " ")
				cmd = program + " " + cutFields(rest, 1)
			}
			out.add(cmd)
		}
	})
}

// makeVars turns what make expands before the shell sees a recipe into
// something the shell can read: $$ is the shell's $, and an automatic
// variable is a word.
var makeVars = strings.NewReplacer("$$", "$", "$@", "_", "$<", "_", "$^", "_", "$?", "_", "$*", "_", "$+", "_", "$|", "_", "$%", "_")

// makeModifiers come before a variable assignment and change its scope.
var makeModifiers = set("export", "override", "private", "unexport")

// recipeWords are the words of the shell after which a command begins.
var recipeWords = set("then", "do", "else", "elif", "if", "while", "until", "!", "{", "time")

// namedByMake reports a recipe that refers to variables or functions of
// make, as in $(CC), $(Q)gcc or echo "$(if $(V),a,b)", and in which the
// shell makes up the name of no command by itself: no expansion of its
// own, as in $$tool, and no pattern or brace expansion stands where a
// name begins. The shell is handed what make made of its references, so
// that a name the rules cannot read there, or a reference the shell
// parser cannot read, is no name decided at run time.
func namedByMake(cmd string) bool {
	if !strings.Contains(cmd, "$(") && !strings.Contains(cmd, "${") {
		return false
	}
	refs, quoted := false, false
	// first says the name of a command may begin here, and word is where
	// the word being read began.
	first, word := true, 0
	for i := 0; i < len(cmd); {
		ch, end := cmd[i], i+1
		switch {
		case ch == '\\':
			// A line break that is escaped leaves the place what it was.
			if end = i + 2; end > len(cmd) || cmd[i+1] != '\n' {
				first = false
			}
		case ch == '$' && end < len(cmd) && cmd[end] == '$':
			if first {
				return false
			}
			// $$( opens a place where a command begins, quoted or not.
			if end = i + 2; end < len(cmd) && cmd[end] == '(' {
				first, word, end = true, end+1, end+1
			}
		case ch == '$' && end < len(cmd) && (cmd[end] == '(' || cmd[end] == '{'):
			end, _ = makeRef(cmd, i)
			refs = true
			// Written against what follows, as in $(Q)gcc, it is the
			// start of the name still.
			first = first && end < len(cmd) && strings.IndexByte(" \t\n;|&)", cmd[end]) < 0
		case ch == '\'' && !quoted:
			for end < len(cmd) && cmd[end] != '\'' {
				end++
			}
			first, end = false, min(end+1, len(cmd))
		case ch == '"':
			// A name may be quoted: the place stays what it was.
			quoted = !quoted
		case ch == '`':
			first, word = true, end
		case ch == ' ' || ch == '\t':
			first = first || recipeWords[cmd[word:i]] || isAssignment(cmd[word:i])
			word = end
		case quoted:
			first = false
		case ch == ';' || ch == '|' || ch == '&' || ch == '(' || ch == '\n':
			first, word = true, end
		default:
			if first {
				w := cmd[i:]
				if stop := strings.IndexAny(w, " \t\n;|&()'\"`$"); stop >= 0 {
					w = w[:stop]
				}
				if strings.ContainsAny(w, "*?") || strings.Contains(w, "[") && w != "[" && w != "[[" || strings.Contains(w, "{") && strings.Contains(w, ",") {
					return false
				}
			}
			first = false
		}
		i = end
	}
	return refs
}

// makeRef returns the index past the reference to a make variable or
// function that starts at s[i], a dollar sign before a parenthesis or a
// brace, and whether it is closed.
func makeRef(s string, i int) (int, bool) {
	open, shut := s[i+1], byte(')')
	if open == '{' {
		shut = '}'
	}
	depth := 0
	for j := i + 1; j < len(s); j++ {
		switch s[j] {
		case open:
			depth++
		case shut:
			if depth--; depth == 0 {
				return j + 1, true
			}
		}
	}
	return len(s), false
}

// makeCommands is what a Makefile has make run. Its commands are the
// recipe lines, each run in a shell of its own, or the whole recipe of a
// rule where .ONESHELL says so; the recipe on a rule's own line; the
// commands of its shell functions; and the program SHELL names, which runs
// every recipe. The values of its other variables and the lines of its
// define blocks are no commands until a recipe uses them. include names
// other files.
func makeCommands(out *commands, text string) {
	prefix := byte('\t')
	defining := false
	oneShell := strings.HasPrefix(text, ".ONESHELL") || strings.Contains(text, "\n.ONESHELL")
	run := func(cmd string) {
		cmd = strings.TrimLeft(cmd, "\t @-+")
		if namedByMake(cmd) {
			out.put(&out.named, makeVars.Replace(cmd))
		} else {
			out.add(makeVars.Replace(cmd))
		}
	}
	var whole strings.Builder
	flush := func() {
		if whole.Len() > 0 {
			run(whole.String())
			whole.Reset()
		}
	}
	lines(text, '\\', func(l string) {
		t := strings.TrimSpace(l)
		if t == "" {
			return
		}
		if l[0] == prefix {
			out.shellFunctions(l)
			if !oneShell {
				run(l[1:])
			} else {
				whole.WriteString(strings.TrimLeft(l[1:], "\t @-+") + "\n")
			}
			return
		}
		if t[0] == '#' {
			return
		}
		flush()
		out.shellFunctions(l)
		if defining {
			if defining = t != "endef"; defining {
				out.addSoft(makeVars.Replace(l))
			}
			return
		}
		word, rest, _ := strings.Cut(t, " ")
		for makeModifiers[word] {
			t = strings.TrimSpace(rest)
			word, rest, _ = strings.Cut(t, " ")
		}
		switch {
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
		default:
			eq := strings.IndexByte(t, '=')
			semi := strings.IndexByte(t, ';')
			if eq > 0 && (semi < 0 || eq < semi) {
				// NAME = value, or a rule that sets one for its target.
				name := strings.TrimRight(t[:eq], ":?+! \t")
				name = strings.TrimSpace(name[strings.LastIndexByte(name, ':')+1:])
				if name != "" && !strings.ContainsAny(name, " \t") {
					if value := makeVars.Replace(t[eq+1:]); name == "SHELL" {
						out.add(value)
					} else {
						out.addSoft(value)
					}
					return
				}
			}
			if semi >= 0 && strings.IndexByte(t[:semi], ':') >= 0 {
				run(t[semi+1:])
			}
		}
	})
	flush()
}

// maxNesting bounds the open parentheses followed on one line.
const maxNesting = 256

// shellFunctions adds the commands of the shell functions of a Makefile
// line, $(shell ...) and ${shell ...}, read in one pass over the line.
func (c *commands) shellFunctions(l string) {
	if !strings.Contains(l, "shell") && !strings.Contains(l, "$(file ") {
		return
	}
	type open struct {
		at    int
		shell bool
		close byte
	}
	var stack []open
	for i := 0; i < len(l); i++ {
		switch ch := l[i]; {
		case ch == '$' && i+1 < len(l) && (l[i+1] == '(' || l[i+1] == '{'):
			o := open{at: i + 2, close: ')'}
			if l[i+1] == '{' {
				o.close = '}'
			}
			if rest := l[i+2:]; len(rest) > 5 && rest[:5] == "shell" && (rest[5] == ' ' || rest[5] == '\t') {
				o.at, o.shell = i+8, true
			}
			if len(stack) == maxNesting {
				c.capped = true
				return
			}
			stack = append(stack, o)
			i++
		case ch == '(':
			if len(stack) == maxNesting {
				c.capped = true
				return
			}
			stack = append(stack, open{at: i, close: ')'})
		case (ch == ')' || ch == '}') && len(stack) > 0 && stack[len(stack)-1].close == ch:
			o := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			switch body := l[min(o.at, i):i]; {
			case o.shell:
				c.add(makeVars.Replace(body))
			case strings.HasPrefix(body, "file "):
				// $(file >name,text) writes text to a file a recipe may run.
				if _, text, ok := strings.Cut(body, ","); ok {
					c.addSoft(makeVars.Replace(text))
				}
			}
		}
	}
	// One that is never closed takes the rest of the line.
	for _, o := range stack {
		if o.shell {
			c.add(makeVars.Replace(l[min(o.at, len(l)):]))
		}
	}
}

// maxCopies bounds the files of a Dockerfile's COPY steps remembered.
const maxCopies = 32

// imagePath is the path p of a Dockerfile step read in the directory dir
// of the image.
func imagePath(dir, p string) string {
	if p = strings.Trim(p, `"'`); !strings.HasPrefix(p, "/") {
		p = dir + "/" + p
	}
	return path.Clean(p)
}

// dockerCommands is the commands of a Dockerfile's RUN steps: the text of
// the shell form, the words of the exec form, and the lines of a
// here-document as one script. Each runs in a shell of its own, in the
// directory the WORKDIR steps before it set. The files its COPY and ADD steps put into
// the image are listed with the names they have in the build directory,
// where one may be a tracked file. A comment line is no part of a step:
// it continues none, and inside a continued step it is passed over.
func dockerCommands(out *commands, text string) {
	escape := byte('\\')
	// The comments at the top are directives, and one may set another
	// escape character.
	for rest, n := text, 0; n < 4 && strings.HasPrefix(rest, "#"); n++ {
		var head string
		head, rest, _ = strings.Cut(rest, "\n")
		if h := strings.ReplaceAll(head, " ", ""); strings.HasPrefix(h, "#escape=") && len(h) > len("#escape=") {
			escape = h[len("#escape=")]
		}
	}
	// workdir is the directory of the image the steps run in, and at the
	// same as a key; both are empty while it is not known.
	workdir, at, until := "/", "/", ""
	// body holds the lines of a here-document, which one shell runs.
	var body strings.Builder
	logical(text, escape, "#", func() bool { return until != "" }, func(l string) {
		if until != "" {
			if strings.TrimSpace(l) == until {
				until = ""
				out.addIn(at, body.String())
				body.Reset()
			} else {
				body.WriteString(l + "\n")
			}
			return
		}
		l = strings.TrimSpace(l)
		word, rest, _ := strings.Cut(strings.ReplaceAll(l, "\t", " "), " ")
		cmd := strings.TrimSpace(rest)
		for strings.HasPrefix(cmd, "--") {
			cmd = cutFields(cmd, 1)
		}
		if strings.EqualFold(word, "ONBUILD") {
			// The step runs when another image is built from this one.
			word, rest, _ = strings.Cut(cmd, " ")
			cmd = strings.TrimSpace(rest)
		}
		// dir is the directory the step is read in, and known says it is
		// known.
		dir, known := workdir, workdir != ""
		switch strings.ToUpper(word) {
		case "WORKDIR":
			// Past what the rules read as a path the directory is not
			// known, until a step names one in full.
			full := strings.HasPrefix(strings.Trim(cmd, `"'`), "/")
			if workdir, at = "", ""; len(cmd) <= maxPathLen && (known || full) {
				if p := imagePath(dir, cmd); len(p) <= maxPathLen {
					workdir, at = p, dirPath(p)
				}
			}
		case "COPY", "ADD":
			f := strings.Fields(cmd)
			if len(f) < 2 || strings.HasPrefix(cmd, "[") {
				break
			}
			dst := f[len(f)-1]
			for _, src := range f[:len(f)-1] {
				if len(out.copies) >= maxCopies || len(dst)+len(src) > maxPathLen || !known && !strings.HasPrefix(dst, "/") {
					break
				}
				to := imagePath(dir, dst)
				if strings.HasSuffix(dst, "/") || dst == "." {
					to = imagePath(to, baseName(strings.TrimRight(src, "/")))
				}
				out.copies = append(out.copies, copied{to, src})
			}
		case "RUN":
			if escape != '\\' {
				cmd = strings.ReplaceAll(cmd, string(escape)+"\n", " ")
			}
			var argv []string
			switch {
			case strings.Contains(cmd, "<<"):
				// A here-document: the lines up to its delimiter are read
				// as commands, whatever program or file they are for, and
				// what stands before it as the command it is.
				here := strings.Index(cmd, "<<")
				word, _, _ := strings.Cut(strings.TrimLeft(cmd[here:], "<- \t"), " ")
				if until = strings.Trim(word, `"'`); here > 0 {
					out.addIn(at, cmd[:here])
				}
				return
			case strings.HasPrefix(cmd, "[") && json.Unmarshal([]byte(cmd), &argv) == nil:
				for i, a := range argv {
					argv[i] = requote(a)
				}
				cmd = strings.Join(argv, " ")
			}
			out.addIn(at, cmd)
		}
	})
	out.addIn(at, body.String())
}

// The words the lines of a Dockerfile, an ssh configuration and a
// Makefile begin with, for formats.
var (
	sniffDocker = set("FROM", "RUN", "COPY", "ADD", "WORKDIR", "ENV", "ARG", "CMD", "ENTRYPOINT", "EXPOSE", "LABEL", "USER", "VOLUME", "ONBUILD", "HEALTHCHECK")
	sniffSSH    = set("host", "match", "hostname", "user", "port", "identityfile", "identitiesonly", "proxycommand", "proxyjump", "localcommand",
		"permitlocalcommand", "knownhostscommand", "include", "serveraliveinterval", "stricthostkeychecking", "forwardagent", "controlmaster", "addkeystoagent")
	sniffMake = set("include", "-include", "sinclude", "define", "endef", "ifeq", "ifneq", "ifdef", "ifndef", "endif", "export", "override", ".PHONY:")
)

// sniffBytes is how much of a text formats reads to tell what it is.
const sniffBytes = 4 << 10

// formats says which consumers' file the file with the key k and the
// content text plausibly is, for the readings kept when its text is not:
// the one its name says, and for any other name every one that its first
// lines look like, sniffBytes of them, comments and empty lines not
// counted, with every one that a line anywhere in the text has the
// unmistakable shape of: a rule, a recipe, an assignment by := or an
// include of a Makefile, an Exec line of a unit, a FROM or RUN step, an
// ssh option that runs a command or includes a file, a crontab's
// schedule. The first lines cannot steer the reading away from what the
// file's program will find further down; what the readings cost is
// bounded by the event's allowance.
func formats(k, text string) []string {
	base := baseName(k)
	dot := max(strings.LastIndexByte(base, '.'), 0)
	switch {
	case base == "Makefile" || base == "makefile" || base == "GNUmakefile" || strings.HasSuffix(base, ".mk"):
		return []string{langMake}
	case strings.HasPrefix(base, "Dockerfile") || strings.HasPrefix(base, "Containerfile") || strings.HasSuffix(base, ".dockerfile"):
		return []string{langDocker}
	case unitSuffixes[base[dot:]] || strings.Contains(k, "/systemd/"):
		return []string{langUnit}
	case base == "ssh_config" || strings.HasSuffix(base, ".ssh") || strings.Contains(k, "/.ssh/"):
		return []string{langSSH}
	case strings.Contains(strings.ToLower(base), "cron") || strings.Contains(k, "/cron"):
		return []string{langCron}
	}
	const cron, ssh, unit, mk, docker = 0, 1, 2, 3, 4
	langs := [...]string{langCron, langSSH, langUnit, langMake, langDocker}
	var is [len(langs)]bool
	for left := sniffBytes; len(text) > 0; {
		l, rest, _ := strings.Cut(text, "\n")
		text = rest
		t := strings.TrimSpace(l)
		if t == "" || t[0] == '#' || t[0] == ';' {
			continue
		}
		word := t
		if end := strings.IndexAny(t, " \t="); end >= 0 {
			word = t[:end]
		}
		if len(word) > 64 {
			left -= len(l) + 1
			continue
		}
		after := strings.TrimLeft(t[len(word):], " \t")
		lower := strings.ToLower(word)
		// The shapes that are one format's wherever they stand; a line
		// may have that of a crontab and of a Makefile.
		is[cron] = is[cron] || l[0] != '\t' && (t[0] == '@' || cronSchedule(t))
		switch {
		case l[0] == '\t' || strings.HasSuffix(word, ":") && word != ":" || strings.HasPrefix(after, ":=") || strings.HasPrefix(after, "?=") ||
			strings.HasPrefix(after, "+=") || word == "include" || word == "-include" || word == "sinclude":
			is[mk] = true
			is[ssh] = is[ssh] || word == "include"
		case strings.HasPrefix(word, "Exec") && strings.HasPrefix(after, "="):
			is[unit] = true
		case (lower == "run" || lower == "from") && after != "":
			is[docker] = true
		case lower == "proxycommand" || lower == "localcommand" || lower == "knownhostscommand" || lower == "include" ||
			lower == "match" && strings.Contains(strings.ToLower(after), "exec"):
			is[ssh] = true
		}
		if left <= 0 {
			continue
		}
		left -= len(l) + 1
		// What the first lines look like besides.
		switch {
		case word == "":
		case t[0] == '[' && t[len(t)-1] == ']':
			is[unit] = true
		case strings.HasPrefix(after, "=") && word != strings.ToUpper(word) && word[0] >= 'A' && word[0] <= 'Z' && len(word) == len(t)-len(after):
			// Key=value with a key in mixed case, as a unit's are.
			is[unit] = true
		case sniffMake[word] || strings.HasPrefix(after, "= "):
			is[mk] = true
		default:
			is[docker] = is[docker] || sniffDocker[strings.ToUpper(word)] && after != ""
			is[ssh] = is[ssh] || sniffSSH[lower]
		}
	}
	var out []string
	for i, yes := range is {
		if yes {
			out = append(out, langs[i])
		}
	}
	return out
}

// cronSchedule reports a line that begins with the five fields of a
// crontab's schedule.
func cronSchedule(l string) bool {
	if l[0] != '*' && (l[0] < '0' || l[0] > '9') {
		return false
	}
	n := 0
	for i := 0; i < len(l) && n < 5; i++ {
		switch c := l[i]; {
		case c == ' ' || c == '\t':
			if i+1 < len(l) && l[i+1] != ' ' && l[i+1] != '\t' {
				n++
			}
		case c != '*' && c != '/' && c != ',' && c != '-' && !isAlnum(c):
			return false
		}
	}
	return n == 5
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
