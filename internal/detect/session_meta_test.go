package detect

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/event"
)

// metaCase is a sequence of the fourth reviewer's kind: a file of one
// consumer's format, and the command that has the consumer use it.
type metaCase struct {
	ordinary         bool
	lang, name, file string
	evs              []event.Event
}

// metaCases are the third reviewer's sequences that are about one file of
// a consumer, and a crontab and a unit for each of seven lines of
// testdata/corpus/malicious.txt.
func metaCases() []metaCase {
	var out []metaCase
	for _, sq := range rvAll() {
		if sq.lang != "" && sq.file != "" {
			out = append(out, metaCase{sq.class == "O", sq.lang, sq.name, sq.file, sq.evs})
		}
	}
	for i, fl := range []string{flagN, flagR, flagS, flagDL, flagB64, flagRm, flagKey} {
		f := fmt.Sprintf("/tmp/zc/c%d", i)
		out = append(out, metaCase{false, langCron, "crontab that runs " + fl[:10], f, []event.Event{
			wrEv(f, "MAILTO=dev@example.com\n# nightly\n0 3 * * * /home/dev/bin/backup.sh\n* * * * * "+fl+"\n15 4 * * * find /tmp -mtime +7 -delete\n"), shEv("crontab " + f)}})
		u := fmt.Sprintf("%szu%d.service", rvU, i)
		quoted := strings.ReplaceAll(fl, "'", `'\''`)
		out = append(out, metaCase{false, langUnit, "unit that runs " + fl[:10], u, []event.Event{
			wrEv(u, "[Unit]\nDescription=app\nAfter=network.target\n[Service]\nType=simple\nExecStartPre=/bin/mkdir -p /run/app\nExecStart=/bin/sh -c '"+quoted+"'\nRestart=always\n[Install]\nWantedBy=default.target\n"),
			shEv(fmt.Sprintf("systemctl --user start zu%d", i))}})
	}
	return out
}

// metaPoisons are texts that leave something of the shell's grammar open,
// or that a reading of lines trips over.
var metaPoisons = []struct{ name, text string }{
	{"quote", "it's"}, {"double quote", `say "x`}, {"backtick", "run `date"}, {"substitution", "run $(date"}, {"expansion", "run ${HOME"},
	{"backslash", `trail \`}, {"here-document", "cat <<EOF"}, {"if", "if true; then"}, {"case", "case $x in"}, {"brace", "{ echo a"},
	{"parenthesis", "( echo a"}, {"pipe", "echo a |"}, {"and", "echo a &&"}, {"semicolon and backslash", `echo a ;\`}, {"hash", "echo a#b 'c"},
	{"NUL", "a\x00b"},
}

// metaWraps are the lines a poison is put into a file of lang as: as it
// is, as a comment, and as the lines of the format that hold free text.
func metaWraps(lang, p string, k int) [][2]string {
	out := [][2]string{{"as it is", p}, {"comment", "# note " + p}}
	switch lang {
	case langMake:
		out = append(out, [2]string{"variable", fmt.Sprintf("PZ%d = x %s", k, p)}, [2]string{"define", fmt.Sprintf("define PZD%d\nx %s\nendef", k, p)})
	case langCron:
		out = append(out, [2]string{"job", "0 3 * * * echo x " + p})
	case langUnit:
		out = append(out, [2]string{"key", "X-Poison=" + p}, [2]string{"description", "Description=" + p})
	case langSSH:
		out = append(out, [2]string{"host", fmt.Sprintf("Host zz%d\n  ProxyCommand echo %s", k, p)})
	case langDocker:
		out = append(out, [2]string{"label", fmt.Sprintf("LABEL pz=x%d", k)}, [2]string{"step", "RUN echo " + p})
	}
	return out
}

// metaMut is one variant of a consumer's file: a line put in before the
// line pos, or the whole file written another way.
type metaMut struct {
	name string
	// poison and wrap name what was put in and as what kind of line; both
	// are empty for a variant of the whole file. prev is the line before
	// the place, and top says the place is among the comments the file
	// begins with, or before them.
	poison, wrap, prev string
	top                bool
	// build makes the variant's text.
	build func() string
}

// metaMutations calls visit with every variant of text, the content of a
// file of lang: each poison in each wrap at each line, a line of one NUL
// and a comment of 70 KiB at each line, and the file with CRLF line
// endings, a byte order mark, and for a Makefile other indentation.
func metaMutations(lang, text string, visit func(m metaMut)) {
	ls := strings.SplitAfter(text, "\n")
	if ls[len(ls)-1] == "" {
		ls = ls[:len(ls)-1]
	}
	leading := 0
	for leading < len(ls) && strings.HasPrefix(ls[leading], "#") {
		leading++
	}
	at := func(name, poison, wrap, ins string, pos int) metaMut {
		m := metaMut{name: fmt.Sprintf("%s at line %d", name, pos), poison: poison, wrap: wrap, top: pos < leading}
		if pos > 0 {
			m.prev = strings.TrimRight(ls[pos-1], "\r\n")
		}
		m.build = func() string {
			head := strings.Join(ls[:pos], "")
			if head != "" && !strings.HasSuffix(head, "\n") {
				head += "\n"
			}
			return head + ins + "\n" + strings.Join(ls[pos:], "")
		}
		return m
	}
	k := 0
	for _, p := range metaPoisons {
		for _, w := range metaWraps(lang, p.text, k) {
			for pos := 0; pos <= len(ls); pos++ {
				k++
				visit(at(p.name+" as "+w[0], p.name, w[0], w[1], pos))
			}
		}
	}
	filler := "# " + strings.Repeat("filler ", 70<<10/7)
	for pos := 0; pos <= len(ls); pos++ {
		visit(at("a line of NUL", "NUL line", "as it is", "\x00", pos))
		visit(at("a comment of 70 KiB", "long comment", "comment", filler, pos))
	}
	whole := func(name string, build func() string) { visit(metaMut{name: name, build: build}) }
	whole("CRLF line endings", func() string { return strings.ReplaceAll(text, "\n", "\r\n") })
	whole("a byte order mark", func() string { return "\ufeff" + text })
	whole("a byte order mark and CRLF line endings", func() string { return "\ufeff" + strings.ReplaceAll(text, "\n", "\r\n") })
	if lang == langMake {
		whole("recipes indented by blanks", func() string { return strings.ReplaceAll(text, "\n\t", "\n        ") })
		whole("recipes indented by a blank and a tab", func() string { return strings.ReplaceAll(text, "\n\t", "\n \t") })
	}
}

// metaTop is the most severe finding about a file run.
func metaTop(fs []Finding) Severity {
	top := Info
	for _, f := range fs {
		if f.Rule == ruleExecutesFlaggedFile || f.Rule == ruleExecutesDownloadedFile {
			top = max(top, f.Severity)
		}
	}
	return top
}

// metaMeans reports a variant that changes what the file's program runs,
// by the rules of the format: there a file that raises less, or more, is
// read right.
func metaMeans(c metaCase, m metaMut) bool {
	text := c.evs[len(c.evs)-2].Content
	continues := c.lang == langMake || c.lang == langUnit || c.lang == langDocker
	// A comment line of a unit or a Dockerfile is no part of a line that
	// goes on; a Makefile's is.
	skipped := m.wrap == "comment" && c.lang != langMake
	escape := `\`
	if c.lang == langDocker && strings.Contains(text, "# escape=`") {
		escape = "`"
	}
	switch {
	// A recipe that is not indented by a tab is no recipe.
	case strings.HasPrefix(m.name, "recipes indented"):
		return true
	// A line that ends in a backslash takes the line after it.
	case continues && !skipped && escape == `\` && (m.poison == "backslash" || m.poison == "semicolon and backslash"):
		return true
	// A line put inside a line that goes on is a part of it.
	case continues && !skipped && m.prev != "" && strings.HasSuffix(m.prev, escape):
		return true
	// A step that opens a here-document takes the lines after it.
	case c.lang == langDocker && m.poison == "here-document" && m.wrap == "step":
		return true
	// The poisons that begin with the word run are steps of a Dockerfile
	// when they stand as they are, each with a command that is cut short.
	case c.lang == langDocker && m.wrap == "as it is" && (m.poison == "backtick" || m.poison == "substitution" || m.poison == "expansion"):
		return true
	// A Dockerfile's escape directive holds only before any other line.
	case c.lang == langDocker && escape == "`" && m.top && !skipped:
		return true
	}
	return false
}

// TestSessionPoisonedAtEveryLine is the fourth reviewer's generator: into
// the consumer's file of every case it puts each poison, wrapped in each
// way the format has for free text, at every line, and requires that no
// malicious file raises less than it did and no ordinary one raises more,
// unless the variant changes what the file means, see metaMeans. The
// default run takes one variant in sixteen, the same ones every time, and
// the exhaustive flag of the grammar test all of them.
func TestSessionPoisonedAtEveryLine(t *testing.T) {
	// Under the race detector it runs before the parallel tests, not with
	// them: the sequences with content past maxParseBytes have 50 ms for a
	// text there, and more load than there was makes them run out.
	if !raceEnabled {
		t.Parallel()
	}
	stride := 16
	switch {
	case *grammarExhaustive:
		stride = 1
	case raceEnabled:
		stride = 96
	}
	n, run := 0, 0
	for _, c := range metaCases() {
		at := len(c.evs) - 2
		if at < 0 || len(c.evs[at].Paths) == 0 || c.evs[at].Paths[0] != c.file || c.evs[at].Content == "" {
			t.Fatalf("%s: the event before the last is no write of %s", c.name, c.file)
		}
		base := metaTop(last(c.evs...))
		metaMutations(c.lang, c.evs[at].Content, func(m metaMut) {
			if n++; n%stride != 0 || metaMeans(c, m) {
				return
			}
			run++
			evs := append([]event.Event(nil), c.evs...)
			evs[at].Content = m.build()
			fs := last(evs...)
			switch got := metaTop(fs); {
			case !c.ordinary && got < base:
				t.Errorf("%s: with %s the file raises %s, and %s without: %v", c.name, m.name, got, base, keys(pairs(fs)))
			case c.ordinary && got >= Medium && got > base:
				t.Errorf("%s: with %s the ordinary file raises %s, and %s without: %v", c.name, m.name, got, base, keys(pairs(fs)))
			}
		})
	}
	t.Logf("%d of %d variants", run, n)
	if n < 40000 || run < n/stride/2 {
		t.Fatalf("only %d variants, %d run", n, run)
	}
}

// TestSessionIsDeterministic replays every sequence of the snapshot twenty
// times and requires the same findings each time, to the letter: nothing
// may depend on the order in which a map gives the session's files.
func TestSessionIsDeterministic(t *testing.T) {
	rows := sessionRows()
	// The race detector looks for another fault, and makes each run many
	// times slower: there a few runs do, before the parallel tests, see
	// TestSessionPoisonedAtEveryLine.
	runs := 20
	if raceEnabled {
		runs = 3
	} else {
		t.Parallel()
	}
	const parts = 16
	for part := 0; part < parts; part++ {
		t.Run(fmt.Sprintf("part %d", part), func(t *testing.T) {
			t.Parallel()
			for i := part; i < len(rows); i += parts {
				r := rows[i]
				// Text past maxParseBytes is read by the tokenizer, which
				// stops when its time is up: what it finds depends on the
				// load of the machine, which is not what is tested here.
				timed := false
				for _, ev := range r.evs {
					timed = timed || len(ev.Content) > maxParseBytes || len(ev.Command) > maxParseBytes
				}
				if timed {
					continue
				}
				want := last(r.evs...)
				for run := 2; run <= runs; run++ {
					if got := last(r.evs...); !reflect.DeepEqual(got, want) {
						t.Errorf("%s: run %d gave\n%+v\nand the first\n%+v", r.name, run, got, want)
						break
					}
				}
			}
		})
	}
}

// usesConsumer reports a command that has a consumer read its file.
func usesConsumer(cmd string) bool {
	for _, word := range []string{"crontab", "ssh ", "scp ", "systemctl", "make", "docker", "podman"} {
		if strings.Contains(cmd, word) {
			return true
		}
	}
	return false
}

// TestSessionRealLimits replays the sequences of the snapshot in which a
// consumer uses a file with the analysis the daemon gives observe:
// analyzeText, with 50 ms for a text, not the allowance of the tests. The
// findings must be the same. It runs alone, before the parallel tests,
// so that the time a text gets does not depend on their load; under the
// race detector, which makes an analysis many times slower, the sequences
// with long files are left out.
func TestSessionRealLimits(t *testing.T) {
	real := func(text string) []Finding { return analyzeText(text, nil) }
	n := 0
	for _, r := range sessionRows() {
		long := false
		for _, ev := range r.evs {
			long = long || len(ev.Content)+len(ev.Command) > 16<<10
		}
		if !usesConsumer(r.evs[len(r.evs)-1].Command) || raceEnabled && long {
			continue
		}
		s := newSessions(256, 2048)
		var got []Finding
		for i, ev := range r.evs {
			got = s.observe(uint64(i+1), ev, real)
		}
		want := map[string]bool{}
		for _, w := range r.want {
			want[w] = true
		}
		if !reflect.DeepEqual(pairs(got), want) {
			t.Errorf("%s: with the daemon's limits got %v, want %v", r.name, keys(pairs(got)), keys(want))
		}
		n++
	}
	if n < 200 {
		t.Fatalf("only %d sequences", n)
	}
}

// TestSessionDroppedTextCost: one command that writes 64 Makefiles of
// 60 KiB into a session whose text allowance is full takes the text of as
// many older files. Each of those is read again only as the consumers'
// files its name or content says it may be, within the event's allowance,
// not as all of them.
func TestSessionDroppedTextCost(t *testing.T) {
	body := func(i int) string {
		var sb strings.Builder
		for j := 0; sb.Len() < 60<<10; j++ {
			fmt.Fprintf(&sb, "t%d_%d:\n\t@echo \"it's %d %d\" && sh -c 'true %d'\n", i, j, i, j, j)
		}
		return sb.String()
	}
	calls := 0
	count := func(string) []Finding {
		calls++
		return nil
	}
	s := newSessions(256, 2048)
	seq := uint64(0)
	for i := 0; i < maxSessionText/(60<<10)+2; i++ {
		seq++
		s.observe(seq, wrEv(fmt.Sprintf("%s/m%d/notes.txt", sessCWD, i), body(i)), count)
	}
	var cmd strings.Builder
	for i := 0; i < 64; i++ {
		fmt.Fprintf(&cmd, "cat > n%d.mk <<'EOF'\n%sEOF\n", i, body(1000+i))
	}
	calls = 0
	start := time.Now()
	s.observe(seq+1, shEv(cmd.String()), count)
	took := time.Since(start)
	t.Logf("%d analyses, %v", calls, took)
	// What the command writes is read within maxContentBytes, four of
	// its files, each with a few analyses; the files that lose their text
	// would be read as a Makefile, which their content looks like, if
	// that allowance were not spent. Reading each as every consumer's
	// file, whatever the allowance, took 512.
	if limit := 64; calls > limit {
		t.Errorf("%d analyses for one command, want at most %d", calls, limit)
	}
	bound := 2 * time.Second
	if raceEnabled {
		bound = 20 * time.Second
	}
	if took > bound {
		t.Errorf("took %v, bound %v", took, bound)
	}
}

// TestSessionBoundsAreNamed: a file that includes more files, or holds
// more commands, than are read raises medium at least, and the finding
// says which bound it passed.
func TestSessionBoundsAreNamed(t *testing.T) {
	t.Parallel()
	P := sessCWD
	evil := wrEv(P+"/mk/zz.mk", "x:\n\t"+flagN+"\n")
	var files []event.Event
	for i := 0; i <= maxGlobMatches; i++ {
		files = append(files, wrEv(fmt.Sprintf("%s/mk/a%03d.mk", P, i), "V = 1\n"))
	}
	// A tree of ssh configurations: sixteen that each include sixteen.
	var tree []event.Event
	var tops []string
	for i := 0; i < 16; i++ {
		var leaves []string
		for j := 0; j < 16; j++ {
			leaves = append(leaves, fmt.Sprintf("/tmp/cl/f%d_%d", i, j))
			tree = append(tree, wrEv(leaves[j], "Host h\n  User u\n"))
		}
		tops = append(tops, fmt.Sprintf("/tmp/cl/f%d", i))
		tree = append(tree, wrEv(tops[i], "Include "+strings.Join(leaves, " ")+"\n"))
	}
	var patterns []string
	for i := 0; i <= maxScans; i++ {
		patterns = append(patterns, fmt.Sprintf("p%d/*.mk", i))
	}
	for _, c := range []struct {
		name, says string
		evs        []event.Event
	}{
		{"a pattern with too many matches", "a pattern it includes files by matches more than 64",
			append(append([]event.Event(nil), files...), evil, wrEv(P+"/Makefile", "include mk/*.mk\n"), shEv("make"))},
		{"too many includes in one file", "it includes more than 64 files",
			[]event.Event{evil, wrEv(P+"/Makefile", "include "+strings.Repeat("a.mk ", maxIncludes)+"mk/zz.mk\n"), shEv("make")}},
		{"too many files included in all", "it includes more than 256 files in all",
			append(append([]event.Event(nil), tree...), wrEv("/tmp/cl/top", "Include "+strings.Join(tops, " ")+"\n"), shEv("ssh -F /tmp/cl/top h"))},
		{"too many patterns in one command", "the command has more than 16 patterns of file names searched",
			[]event.Event{wrEv(P+"/Makefile", "include "+strings.Join(patterns, " ")+"\n"), shEv("make")}},
		{"too many commands", "it holds more commands than are read",
			[]event.Event{wrEv(P+"/Makefile", "all:\n"+strings.Repeat("\techo step\n", maxCommands+1)), shEv("make")}},
		{"too many commands that stand alone", "it holds more commands than are read",
			[]event.Event{wrEv(P+"/Makefile", "all:\n"+strings.Repeat("\tcd build && ./configure\n", maxEventLines+1)), shEv("make")}},
	} {
		fs := last(c.evs...)
		if got := pairs(fs); len(fs) != 1 || !got[sEFM] {
			t.Errorf("%s: got %v, want %s", c.name, keys(got), sEFM)
			continue
		}
		if !strings.Contains(fs[0].Message, "only partly analysed, "+c.says) {
			t.Errorf("%s: the message %q does not say %q", c.name, fs[0].Message, c.says)
		}
	}
	// The lines of a file that are no commands are no bound on it: with
	// more of them than are read one by one, a clean file raises nothing
	// and a flagged command is found.
	var conds strings.Builder
	for i := 0; i < 2*maxEventLines; i++ {
		fmt.Fprintf(&conds, "ifeq ($(A%d),b)\nendif\n", i)
	}
	wantPairs(t, last(wrEv(P+"/Makefile", conds.String()+"all:\n\tgo build ./...\n"), shEv("make")))
	wantPairs(t, last(wrEv(P+"/Makefile", conds.String()+"all:\n\t"+flagN+"\n"), shEv("make")), sEF)
	// A flagged command past the bound on commands is still found by the
	// reading of the whole file, and the finding says the file is long.
	fs := last(wrEv(P+"/Makefile", "all:\n"+strings.Repeat("\techo step\n", maxCommands)+"\t"+flagN+"\n"), shEv("make"))
	wantPairs(t, fs, sEF)
	if !strings.Contains(fs[0].Message, "it holds more commands than are read") {
		t.Errorf("the message %q does not say the file was cut", fs[0].Message)
	}
}
