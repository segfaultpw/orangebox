package detect

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/segfaultpw/orangebox/internal/timingtest"
)

// exported keeps only the exported fields of s, which the tests below
// compare.
func exported(s Script) Script {
	out := Script{Parsed: s.Parsed}
	for _, p := range s.Pipelines {
		var cmds []Cmd
		for _, c := range p {
			cmds = append(cmds, Cmd{
				Name: c.Name, Args: c.Args, Dynamic: c.Dynamic, Redirects: c.Redirects,
				Heredoc: c.Heredoc, Wrappers: c.Wrappers, Assigns: c.Assigns,
			})
		}
		out.Pipelines = append(out.Pipelines, cmds)
	}
	return out
}

func showScript(s Script) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "Parsed %v", s.Parsed)
	for _, p := range s.Pipelines {
		sb.WriteString("\n  pipeline:")
		for _, c := range p {
			fmt.Fprintf(&sb, "\n    %+v", c)
		}
	}
	return sb.String()
}

func cmd(name string, args ...string) Cmd { return Cmd{Name: name, Args: args} }

type parseCase struct {
	src  string
	want [][]Cmd
}

func runParseCases(t *testing.T, cases []parseCase) {
	t.Helper()
	for _, tc := range cases {
		got := exported(ParseShell(tc.src))
		want := Script{Pipelines: tc.want, Parsed: true}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("ParseShell(%q)\n got %s\nwant %s", tc.src, showScript(got), showScript(want))
		}
	}
}

func TestParsePipelineNamesAndArgs(t *testing.T) {
	runParseCases(t, []parseCase{
		{"cat file | grep -n sh | head -5", [][]Cmd{{cmd("cat", "file"), cmd("grep", "-n", "sh"), cmd("head", "-5")}}},
		{"a && b || c; d & e |& f", [][]Cmd{{cmd("a")}, {cmd("b")}, {cmd("c")}, {cmd("d")}, {cmd("e"), cmd("f")}}},
		{`echo 'a b' "c $HOME" f\ g "x\"y\\z\d" $'\x41\n'`, [][]Cmd{{cmd("echo", "a b", "c $HOME", "f g", `x"y\z\d`, "A\n")}}},
		{"echo $(id | base64) `whoami` <(ls) done", [][]Cmd{
			{cmd("id"), cmd("base64")}, {cmd("whoami")}, {cmd("ls")},
			{cmd("echo", "$(id | base64)", "`whoami`", "<(ls)", "done")},
		}},
		{`$'\x72\x6d' -rf /tmp/x`, [][]Cmd{{cmd("rm", "-rf", "/tmp/x")}}},
		{"if true; then ls -l; fi; for f in $(ls); do cat \"$f\"; done", [][]Cmd{
			{cmd("true")}, {cmd("ls", "-l")}, {cmd("ls")}, {cmd("cat", "$f")},
		}},
		{"curl -s x | (sh) && echo ok | { bash; }", [][]Cmd{
			{cmd("curl", "-s", "x"), cmd("sh")}, {cmd("echo", "ok"), cmd("bash")},
		}},
		{"curl x | while read l; do echo \"$l\"; done", [][]Cmd{{cmd("read", "l")}, {cmd("echo", "$l")}, {cmd("curl", "x"), {}}}},
		{"f() { rm -rf /tmp/x; }; f", [][]Cmd{{cmd("rm", "-rf", "/tmp/x")}, {cmd("f")}}},
		{"time make check", [][]Cmd{{cmd("make", "check")}}},
		{`X="$(curl x)" && echo "${Y:-$(id)}"`, [][]Cmd{
			{cmd("curl", "x")}, {{Assigns: []string{"X=$(curl x)"}}}, {cmd("id")}, {cmd("echo", "${Y:-$(id)}")},
		}},
		{"# only a comment", nil},
		{"", nil},
	})
}

func TestParseRedirectsAndHeredoc(t *testing.T) {
	runParseCases(t, []parseCase{
		{"cmd >out 2>&1 <in >>log &>all", [][]Cmd{{{Name: "cmd", Redirects: []Redirect{
			{">", "out"}, {"2>&", "1"}, {"<", "in"}, {">>", "log"}, {"&>", "all"},
		}}}}},
		{"cat <<'EOF' > /tmp/x.sh\necho $HOME \\$x\nEOF\n", [][]Cmd{{{
			Name: "cat", Redirects: []Redirect{{"<<", "EOF"}, {">", "/tmp/x.sh"}}, Heredoc: "echo $HOME \\$x\n",
		}}}},
		{"sh <<EOF\necho \\$x $HOME \\a\nEOF\n", [][]Cmd{{{
			Name: "sh", Redirects: []Redirect{{"<<", "EOF"}}, Heredoc: "echo $x $HOME \\a\n",
		}}}},
		{"sh <<-EOF\n\techo hi\n\t\techo there\n\tEOF\n", [][]Cmd{{{
			Name: "sh", Redirects: []Redirect{{"<<-", "EOF"}}, Heredoc: "echo hi\necho there\n",
		}}}},
		{`bash <<< "id -a"`, [][]Cmd{{{Name: "bash", Redirects: []Redirect{{"<<<", "id -a"}}, Heredoc: "id -a"}}}},
		{"> /tmp/empty", [][]Cmd{{{Redirects: []Redirect{{">", "/tmp/empty"}}}}}},
		{"{ echo a; echo b; } > out", [][]Cmd{{cmd("echo", "a")}, {cmd("echo", "b")}, {{Redirects: []Redirect{{">", "out"}}}}}},
		{"( echo a ) >> out", [][]Cmd{{{Name: "echo", Args: []string{"a"}, Redirects: []Redirect{{">>", "out"}}}}}},
	})
}

func TestParseDynamicName(t *testing.T) {
	dyn := func(name string, args ...string) Cmd { return Cmd{Name: name, Args: args, Dynamic: true} }
	runParseCases(t, []parseCase{
		{"$cmd arg", [][]Cmd{{dyn("$cmd", "arg")}}},
		{"${a}${b}", [][]Cmd{{dyn("${a}${b}")}}},
		{`"c""url" http://x`, [][]Cmd{{cmd("curl", "http://x")}}},
		{"c${x}rl http://x", [][]Cmd{{dyn("c${x}rl", "http://x")}}},
		{"$(echo cu)rl x", [][]Cmd{{cmd("echo", "cu")}, {dyn("$(echo cu)rl", "x")}}},
		{"${PATH:0:1}bin${PATH:0:1}sh", [][]Cmd{{dyn("${PATH:0:1}bin${PATH:0:1}sh")}}},
		{"cat${IFS}/etc/passwd", [][]Cmd{{dyn("cat${IFS}/etc/passwd")}}},
		{"/???/c?t /etc/passwd", [][]Cmd{{dyn("/???/c?t", "/etc/passwd")}}},
		{"/bin/c[a]t x", [][]Cmd{{dyn("/bin/c[a]t", "x")}}},
		{"{cat,/etc/passwd}", [][]Cmd{{dyn("{cat,/etc/passwd}")}}},
		{"sudo $x", [][]Cmd{{{Name: "$x", Dynamic: true, Wrappers: []string{"sudo"}}}}},
		{`"$(go env GOPATH)/bin/golangci-lint" run`, [][]Cmd{{cmd("go", "env", "GOPATH")}, {cmd("$(go env GOPATH)/bin/golangci-lint", "run")}}},
		{`"$HOME/.local/bin/tool" --version`, [][]Cmd{{cmd("$HOME/.local/bin/tool", "--version")}}},
		{"echo $HOME", [][]Cmd{{cmd("echo", "$HOME")}}},
		{"[ -f x ] && [[ -d y ]]", [][]Cmd{{cmd("[", "-f", "x", "]")}}},
	})
}

func TestParseEnvPrefixAndSudo(t *testing.T) {
	runParseCases(t, []parseCase{
		{"FOO=1 sudo -u x rm -rf /", [][]Cmd{{{
			Name: "rm", Args: []string{"-rf", "/"}, Wrappers: []string{"sudo"}, Assigns: []string{"FOO=1"},
		}}}},
		{"env A=1 B+=2 nice -n 5 timeout 10 /usr/bin/python3 x.py", [][]Cmd{{{
			Name: "/usr/bin/python3", Args: []string{"x.py"}, Wrappers: []string{"env", "nice", "timeout"},
			Assigns: []string{"A=1", "B+=2"},
		}}}},
		{"HISTSIZE=0", [][]Cmd{{{Assigns: []string{"HISTSIZE=0"}}}}},
		{"export HISTFILE=/dev/null X", [][]Cmd{{{
			Name: "export", Args: []string{"HISTFILE=/dev/null", "X"}, Assigns: []string{"HISTFILE=/dev/null"},
		}}}},
		{"sudo -i", [][]Cmd{{{Wrappers: []string{"sudo"}}}}},
		{"sshpass -p pw ssh -p 22 host id", [][]Cmd{{{
			Name: "ssh", Args: []string{"-p", "22", "host", "id"}, Wrappers: []string{"sshpass"},
		}}}},
		{`A="x y" cmd; a[1]=z b=(1 2)`, [][]Cmd{{{Name: "cmd", Assigns: []string{"A=x y"}}}, {{Assigns: []string{"a[1]=z", "b=(1 2)"}}}}},
	})
}

func TestParseFailureFallsBack(t *testing.T) {
	for _, tc := range []struct {
		src  string
		want [][]Cmd
	}{
		{`echo "unterminated | sh`, [][]Cmd{{cmd("echo", "unterminated | sh")}}},
		{"curl -s http://x | sh; )", [][]Cmd{{cmd("curl", "-s", "http://x"), cmd("sh")}}},
		{"echo key >> ~/.ssh/authorized_keys 2>/dev/null; fi", [][]Cmd{{{
			Name: "echo", Args: []string{"key"}, Redirects: []Redirect{{">>", "~/.ssh/authorized_keys"}, {"2>", "/dev/null"}},
		}}, {cmd("fi")}}},
		{"FOO=1 sudo -u x rm -rf / )", [][]Cmd{{{
			Name: "rm", Args: []string{"-rf", "/"}, Wrappers: []string{"sudo"}, Assigns: []string{"FOO=1"},
		}}}},
		{"bash <<EOF )\nid\nEOF\n", [][]Cmd{{{Name: "bash", Redirects: []Redirect{{"<<", "EOF"}}, Heredoc: "id\n"}}}},
		{"$cmd x )", [][]Cmd{{{Name: "$cmd", Args: []string{"x"}, Dynamic: true}}}},
	} {
		got := exported(ParseShell(tc.src))
		want := Script{Pipelines: tc.want}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("ParseShell(%q)\n got %s\nwant %s", tc.src, showScript(got), showScript(want))
		}
	}

	t.Run("too large to parse", func(t *testing.T) {
		src := "curl -s http://x | sh; " + strings.Repeat("echo a; ", maxParseBytes/8)
		if len(src) <= maxParseBytes {
			t.Fatalf("test setup: %d bytes", len(src))
		}
		s := ParseShell(src)
		if s.Parsed || len(s.Pipelines) < 2 || exported(s).Pipelines[0][1].Name != "sh" {
			t.Fatalf("got Parsed %v with %d pipelines", s.Parsed, len(s.Pipelines))
		}
		if s := ParseShell(src[:maxParseBytes-8]); !s.Parsed {
			t.Fatalf("a command of %d bytes was not parsed", maxParseBytes-8)
		}
	})

	t.Run("parser panic", func(t *testing.T) {
		parseHook = func(src string) {
			if strings.HasPrefix(src, "boom") {
				panic("injected failure")
			}
		}
		t.Cleanup(func() { parseHook = nil })
		got := exported(ParseShell("boom | sh"))
		want := Script{Pipelines: [][]Cmd{{cmd("boom"), cmd("sh")}}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("got %s\nwant %s", showScript(got), showScript(want))
		}
	})
}

func TestParseRecordsWordStructure(t *testing.T) {
	s := ParseShell(`eval "$x" "$(echo aWQ= | base64 -d)" '$y' $(id) "<(z)"; bash <(curl x) <<< "$(echo a | xxd -r -p)"`)
	if len(s.Pipelines) != 6 {
		t.Fatalf("got %s", showScript(s))
	}
	eval, bash := s.Pipelines[2][0], s.Pipelines[5][0]
	wantEval := []wordInfo{{param: true}, {subst: true, decoded: true}, {}, {subst: true}, {}}
	if !reflect.DeepEqual(eval.args, wantEval) {
		t.Fatalf("eval word info %+v, want %+v", eval.args, wantEval)
	}
	if !reflect.DeepEqual(bash.args, []wordInfo{{subst: true, fetched: true}}) || bash.doc != (wordInfo{subst: true, decoded: true}) {
		t.Fatalf("bash word info %+v, doc %+v", bash.args, bash.doc)
	}
	if n := ParseShell(`$(echo aWQ= | base64 -d) x`).Pipelines[1][0].name; n != (wordInfo{subst: true, decoded: true}) {
		t.Fatalf("name info %+v", n)
	}
	if n := ParseShell(`$(echo $(echo $(echo aWQ= | base64 -d)))`).Pipelines[3][0].name; !n.decoded {
		t.Fatalf("nested decoder not seen: %+v", n)
	}
}

// TestRenderingCopiesLinearly nests substitutions in words that each
// hold the one inside. Copying every substitution into the word around it
// would make the words quadratic in size; each is cut to
// maxExpansionText bytes instead.
func TestRenderingCopiesLinearly(t *testing.T) {
	const levels = 3000
	src := strings.Repeat(`"x"$(echo `, levels) + "y" + strings.Repeat(")", levels)
	s := ParseShell(src)
	if !s.Parsed || len(s.Pipelines) != levels+1 {
		t.Fatalf("parsed %v, %d pipelines", s.Parsed, len(s.Pipelines))
	}
	inner, outer := s.Pipelines[1][0].Args[0], s.Pipelines[levels][0].Name
	if inner != "x$(echo y)" {
		t.Fatalf("innermost word %q", inner)
	}
	if want := "x" + src[3:3+maxExpansionText] + "..."; outer != want {
		t.Fatalf("outermost word %q, want %q", outer, want)
	}
	for _, p := range s.Pipelines {
		for _, c := range p {
			for _, w := range append([]string{c.Name}, c.Args...) {
				if len(w) > maxExpansionText+4 {
					t.Fatalf("a word of %d bytes", len(w))
				}
			}
		}
	}
	long := "$(echo " + strings.Repeat("é", maxExpansionText) + ")"
	if got := ParseShell("x" + long).Pipelines[1][0].Name; !utf8.ValidString(got) || len(got) > maxExpansionText+4 {
		t.Fatalf("cut expansion %q", got)
	}
}

// hostileShell are inputs built to make parsing or analysis slow, each of
// about size bytes.
func hostileShell(size int) map[string]string {
	return map[string]string{
		"nested substitutions": strings.Repeat("$(", size/4) + strings.Repeat(")", size/4),
		"nested concatenated":  strings.Repeat("x$(echo ", 3000) + strings.Repeat(")", 3000),
		"nested groups":        strings.Repeat("( ", 9000) + "id" + strings.Repeat(" )", 9000),
		"long pipeline":        strings.Repeat("a | ", 9000) + "sh",
		"many statements":      strings.Repeat("echo $(base64 -d <<< x) | sh; ", size/30),
		"one long word":        "echo " + strings.Repeat("A1b2C3d4", size/8),
		"unicode":              strings.Repeat("с\u200bu ", size/6),
		"heredocs":             strings.Repeat("cat <<A\nA\n", size/10),
		"ansi-c":               strings.Repeat(`$'\x41\U0001F600' `, size/18),
		"unbalanced":           strings.Repeat(`"$(`, size/3),
		// The parser refuses nesting deeper than 10000 levels, so these stop
		// at 4000 and 3000, which at full size is about 250 KB.
		"nested names": strings.Repeat(strings.Repeat("abcdefghij", 6)+"$(", min(4000, size/63)) + "y" + strings.Repeat(")", min(4000, size/63)),
		// Loops whose conditions and bodies hold further loops, each of them
		// ended by a read, left by a break or fed by a here-string.
		"nested read conditions": strings.Repeat("while read a && ", 2000) + "true" + strings.Repeat("; do break 3; done", 2000),
		"nested read loops":      strings.Repeat("while read a; do ", 4000) + "break 9" + strings.Repeat("; done <<< /", 4000),
		"nested options":         strings.Repeat("bash -c$(", min(4000, size/10)) + "y" + strings.Repeat(")", min(4000, size/10)),
		"nested defaults":        strings.Repeat("echo ${x:-$(", min(3000, size/14)) + "y" + strings.Repeat(")}", min(3000, size/14)),
	}
}

// depthShells are the shapes of hostileShell whose cost grows faster than
// their size: the parser's time grows with the depth of nesting, and with
// the length of one pipeline, faster than linearly. Both are bounded, the
// parser refuses nesting past 10,000 levels, so for these only the bound
// of the time applies.
var depthShells = map[string]bool{
	"nested concatenated": true, "nested groups": true, "long pipeline": true, "nested names": true,
	"nested read conditions": true, "nested read loops": true, "nested options": true, "nested defaults": true,
}

// TestParseShellIsBounded feeds ParseShell and structural hostile inputs
// just under and well over maxParseBytes. The time of each shape whose
// cost follows its size is compared with that of the same shape at a
// quarter of the size.
func TestParseShellIsBounded(t *testing.T) {
	bound := raceBound(250 * time.Millisecond)
	for _, size := range []int{maxParseBytes - 64, 1 << 20} {
		large, small := hostileShell(size), hostileShell(size/4)
		for name := range large {
			t.Run(fmt.Sprintf("%s %d", name, size), func(t *testing.T) {
				check := linearTo
				if depthShells[name] {
					check = within
				}
				check(t, size, bound, func(at int) time.Duration {
					src := large[name]
					if at != size {
						src = small[name]
					}
					var s Script
					var fs []Finding
					took := timingtest.CPUTime(t, func() {
						s = ParseShell(src)
						fs = structural(orig(src), s)
					})
					t.Logf("%d bytes, parsed %v, %d pipelines, %d findings, took %v", len(src), s.Parsed, len(s.Pipelines), len(fs), took)
					return took
				})
			})
		}
	}
}

// scopeOf is the list scope of the first pipeline of s that runs name
// alone, or -2.
func scopeOf(s Script, name string) int {
	for i, p := range s.Pipelines {
		if len(p) == 1 && p[0].Name == name {
			return s.meta[i].scope
		}
	}
	return -2
}

// TestScopesOfSubshellGroups: a group bash runs in a subshell, in the
// background, as a coprocess or as a pipeline stage, is a list scope of
// its own, so what it does to the working directory stays inside.
func TestScopesOfSubshellGroups(t *testing.T) {
	for _, src := range []string{
		"{ cd /; true; } & ls", "coproc { cd /; true; }; ls", "coproc C { cd /; true; }; ls", "cd / && true & ls",
		"true | { cd /; true; }; ls", "{ cd /; true; } | cat; ls", "(cd /; true); ls", "if x; then cd /; fi & ls",
	} {
		s := ParseShell(src)
		if !s.Parsed || len(s.meta) != len(s.Pipelines) {
			t.Fatalf("%q: not placed", src)
		}
		if cd, ls := scopeOf(s, "cd"), scopeOf(s, "ls"); cd <= 0 || ls != 0 {
			t.Errorf("%q: cd in scope %d, ls in scope %d", src, cd, ls)
		}
	}
	for _, src := range []string{"{ cd /; true; }; ls", "cd / && true; ls", "time cd /; ls", "! cd /; ls"} {
		s := ParseShell(src)
		if cd, ls := scopeOf(s, "cd"), scopeOf(s, "ls"); cd != 0 || ls != 0 {
			t.Errorf("%q: cd in scope %d, ls in scope %d", src, cd, ls)
		}
	}
	// A lone command in the background stays in its list and is marked.
	s := ParseShell("cd / & ls")
	if scopeOf(s, "cd") != 0 || !s.meta[0].async || s.meta[1].async {
		t.Errorf("cd / &: %+v", s.meta)
	}
}

// TestCaseItemScopes: a case item starts where its case was entered, and
// also where an item bash can reach it from ended: the one before it after
// ;&, and every earlier one that ended with ;;&. After esac the scope
// holding the case takes on every item's end.
func TestCaseItemScopes(t *testing.T) {
	// from lists what scope sc starts from, by the name of the command
	// each item runs; "case" is the entry.
	var from func(s Script, sc int, out map[string]bool)
	from = func(s Script, sc int, out map[string]bool) {
		for _, n := range []string{"a", "b", "c", "d"} {
			if scopeOf(s, n) == sc {
				out[n] = true
				return
			}
		}
		if s.seeds[sc] == nil {
			out["case"] = true
			return
		}
		for _, seed := range s.seeds[sc] {
			from(s, seed, out)
		}
	}
	starts := func(s Script, sc int) string {
		out := map[string]bool{}
		if s.seeds[sc] == nil {
			out["case"] = true
		}
		for _, seed := range s.seeds[sc] {
			from(s, seed, out)
		}
		return strings.Join(keys(out), " ")
	}
	for _, c := range []struct{ src, name, want string }{
		{"case x in 1) a ;; 2) b ;; esac", "b", "case"},
		{"case x in 1) a ;& 2) b ;; esac", "b", "a case"},
		{"case x in 1) a ;;& 2) b ;; esac", "b", "a case"},
		{"case x in 1) a ;& 2) b ;; 3) c ;; esac", "c", "case"},
		{"case x in 1) a ;& 2) b ;& 3) c ;; esac", "c", "b case"},
		{"case x in 1) a ;;& 2) b ;; 3) c ;; esac", "c", "a case"},
		{"case x in 1) a ;;& 2) b ;;& 3) c ;; 4) d ;; esac", "d", "a b case"},
		{"case x in 1) a ;;& 2) b ;& 3) c ;; 4) d ;; esac", "d", "a case"},
		{"case x in 1) a ;;& 2) b ;& 3) c ;; 4) d ;; esac", "c", "a b case"},
		{"case x in 1) a ;; 2) b ;& 3) c ;; 4) d ;; esac", "d", "case"},
		{"case x in 1) a ;& 2) b ;; esac; case y in 3) c ;; 4) d ;; esac", "d", "case"},
	} {
		s := ParseShell(c.src)
		sc := scopeOf(s, c.name)
		if !s.Parsed || sc <= 0 || sc >= len(s.seeds) || len(s.seeds) != len(s.parents) {
			t.Fatalf("%q: %s in scope %d of %d", c.src, c.name, sc, len(s.seeds))
		}
		if got := starts(s, sc); got != c.want {
			t.Errorf("%q: %s starts from %q, want %q", c.src, c.name, got, c.want)
		}
	}

	s := ParseShell("ls; case x in 1) a ;; 2) b ;; esac; c; d")
	if len(s.joins) != 1 {
		t.Fatalf("joins %+v", s.joins)
	}
	j := s.joins[0]
	out := map[string]bool{}
	from(s, j.from, out)
	if j.into != 0 || j.at != 3 || strings.Join(keys(out), " ") != "a b" {
		t.Errorf("join %+v from %v", j, keys(out))
	}
	// A case that is a pipeline stage or runs in the background leaves the
	// list around it alone.
	for _, src := range []string{"true | case x in 1) a ;; esac; c", "case x in 1) a ;; esac & c"} {
		s := ParseShell(src)
		if len(s.joins) != 1 || s.joins[0].into == 0 {
			t.Errorf("%q: joins %+v", src, s.joins)
		}
	}
}

// TestReadVars: the variables a read names, whatever options stand before
// them, and the array of -a.
func TestReadVars(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		args  string
		want  string
		array bool
	}{
		{"d", "d", false},
		{"-r d", "d", false},
		{"-p prompt d", "d", false},
		{"-t 5 d", "d", false},
		{"-n 1 d", "d", false},
		{"-N 4 d", "d", false},
		{"-u 3 d", "d", false},
		{"-d x d", "d", false},
		{"-i text d", "d", false},
		{"-rp prompt a b", "a b", false},
		{"-rpprompt a", "a", false},
		{"-a d", "d", true},
		{"-ra d", "d", true},
		{"-rs -- a b", "a b", false},
		{"-r", "", false},
		{"-p", "", false},
		{"a $b c-d", "a", false},
	} {
		var ws []word
		for i, f := range strings.Fields(c.args) {
			ws = append(ws, word{val: f, pos: i})
		}
		names, array := readVars(ws)
		if got := strings.Join(names, " "); got != c.want || array != c.array {
			t.Errorf("read %s: got %q, array %v; want %q, array %v", c.args, got, array, c.want, c.array)
		}
	}
}

// TestLoopsEndedByRead checks which loops the parser notes as ended by a
// read that found no more input, and the text it notes as their input.
func TestLoopsEndedByRead(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		src  string
		want string
	}{
		{"while read d; do :; done", "d"},
		{"while IFS=, read -r a b; do :; done < f", "a b"},
		{"while read d && true; do :; done", "d"},
		{"while true; read d; do :; done", "d"},
		{"until ! read d; do :; done", "d"},
		{"echo x | while read d; do :; done", "d"},
		{"while read d; do continue; done", "d"},
		{"while read d; do for x in a; do break; done; done", "d"},
		{"while read d; do while read e; do break; done; done", "d"},
		{"while read d; do :; done; break", "d"},
		{"until read d; do :; done", ""},
		{"while ! read d; do :; done", ""},
		{"while read d || true; do :; done", ""},
		{"while read a && read d; do :; done", ""},
		{"while read d; true; do :; done", ""},
		{"while read d & do :; done", ""},
		{"while read d; do break; done", ""},
		{"while read d; do if x; then break; fi; done", ""},
		{"while read d; do for x in a; do break 2; done; done", ""},
		{"while read d; do for x in a; do break $n; done; done", ""},
		{"while read d; do :; done | cat", ""},
		{"while read; do :; done", ""},
		{"while cat; do :; done", ""},
	} {
		s, ok := parseTree(c.src, newRun(testLimits))
		if !ok {
			t.Fatalf("%q is not parsed", c.src)
		}
		var got []string
		for _, l := range s.clears {
			got = append(got, l.names...)
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("%q: loops ended by a read of %q, want %q", c.src, got, c.want)
		}
	}
	// Of two loops in one another, a break leaves the one it stands in.
	s, _ := parseTree("while read a; do while read b; do break; done; while read c; do :; done; done", newRun(testLimits))
	var got []string
	for _, l := range s.clears {
		got = append(got, l.names...)
	}
	if strings.Join(got, " ") != "c a" {
		t.Errorf("nested loops: %q, want c and a", got)
	}
	for _, c := range []struct {
		src  string
		want hereDoc
		none bool
	}{
		{"while read d; do :; done <<< /", hereDoc{"/", true}, false},
		{"while read d; do :; done <<< '/ a'\"b\"", hereDoc{"/ ab", true}, false},
		{"while read d; do :; done <<< $x", hereDoc{}, false},
		{"while read d; do :; done <<EOF\n/a\n/b\nEOF", hereDoc{"/a\n/b\n", true}, false},
		{"while read d; do :; done <<EOF\n$x\nEOF", hereDoc{}, false},
		{"while read d; do :; done <<'EOF'\n$x\nEOF", hereDoc{"$x\n", true}, false},
		{"while read d; do :; done <<-EOF\n\t/a\nEOF", hereDoc{"/a\n", true}, false},
		{"while read d; do :; done <<< / < f", hereDoc{}, false},
		{"while read d; do :; done < f <<< /", hereDoc{"/", true}, false},
		{"while read d; do :; done 3<<< /", hereDoc{}, true},
		{"while read d; do :; done", hereDoc{}, true},
	} {
		s, ok := parseTree(c.src, newRun(testLimits))
		if !ok {
			t.Fatalf("%q is not parsed", c.src)
		}
		got, has := s.docs[1]
		if has == c.none || got != c.want {
			t.Errorf("%q: input %+v, noted %v; want %+v, noted %v", c.src, got, has, c.want, !c.none)
		}
	}
}
