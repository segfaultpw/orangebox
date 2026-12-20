package detect

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/segfaultpw/orangebox/internal/event"
)

func TestUserRuleMatchesFieldAndLayer(t *testing.T) {
	t.Parallel()
	hidden := "echo " + b64("terraform destroy -auto-approve") + " | base64 -d | sh"
	write := wrEv(sessCWD+"/infra/prod.tfvars", "region = \"eu-west-1\"\npassword = \"hunter2\"\n")
	web := sessEv(event.KindWeb, "WebFetch")
	web.URLs = []string{"https://docs.example.com/a", "https://internal.corp.example/wiki"}
	mcp := sessEv(event.KindMCP, "mcp__db__query")
	mcp.Strings = []string{"prod", "DELETE FROM users"}
	for _, c := range []struct {
		name string
		rule UserRule
		ev   event.Event
		// layer is the layer of the finding, -1 for none.
		layer    int
		evidence string
	}{
		{"command", UserRule{Field: "command", Regex: `terraform\s+destroy`}, shEv("cd infra && terraform destroy"), 0, "terraform destroy"},
		{"command, no match", UserRule{Field: "command", Regex: `terraform\s+destroy`}, shEv("terraform plan"), -1, ""},
		{"command, not in a decoded layer", UserRule{Field: "command", Regex: `terraform\s+destroy`}, shEv(hidden), -1, ""},
		{"command, any layer", UserRule{Field: "command", Regex: `terraform\s+destroy`, AnyLayer: true}, shEv(hidden), 1, "terraform destroy"},
		{"any layer, the lowest that matches", UserRule{Field: "command", Regex: `destroy`, AnyLayer: true}, shEv("bash -c 'terraform destroy'"), 0, "destroy"},
		{"any layer, two layers down", UserRule{Field: "command", Regex: `^id$`, AnyLayer: true}, shEv(nested("id", 2)), 2, "id"},
		{"command, not the content", UserRule{Field: "command", Regex: `hunter2`}, write, -1, ""},
		{"tool kind", UserRule{Field: "command", Regex: `destroy`, ToolKind: "shell"}, shEv("terraform destroy"), 0, "destroy"},
		{"another tool kind", UserRule{Field: "command", Regex: `destroy`, ToolKind: "mcp"}, shEv("terraform destroy"), -1, ""},
		{"path", UserRule{Field: "path", Regex: `\.tfvars$`}, write, 0, ".tfvars"},
		{"path, tool kind", UserRule{Field: "path", Regex: `\.tfvars$`, ToolKind: "file_write"}, write, 0, ".tfvars"},
		{"path, not the command", UserRule{Field: "path", Regex: `tfvars`}, shEv("cat infra/prod.tfvars"), -1, ""},
		{"content", UserRule{Field: "content", Regex: `(?m)^password\s*=`}, write, 0, "password ="},
		{"content, not the path", UserRule{Field: "content", Regex: `tfvars`}, write, -1, ""},
		{"url, the second", UserRule{Field: "url", Regex: `//internal\.`}, web, 0, "//internal."},
		{"url, no match", UserRule{Field: "url", Regex: `^ftp:`}, web, -1, ""},
		{"any: a string of the tool's input", UserRule{Field: "any", Regex: `(?i)delete from`}, mcp, 0, "DELETE FROM"},
		{"any: the command", UserRule{Field: "any", Regex: `destroy`}, shEv("terraform destroy"), 0, "destroy"},
		{"any: a path", UserRule{Field: "any", Regex: `prod\.tfvars`}, write, 0, "prod.tfvars"},
		{"any: the content", UserRule{Field: "any", Regex: `hunter2`}, write, 0, "hunter2"},
		{"any: a URL", UserRule{Field: "any", Regex: `corp\.example`}, web, 0, "corp.example"},
		{"any, any layer", UserRule{Field: "any", Regex: `terraform`, AnyLayer: true}, shEv(hidden), 1, "terraform"},
		{"not a tool call", UserRule{Field: "any", Regex: `.`}, event.Event{Event: event.Prompt, Content: "terraform destroy"}, -1, ""},
		{"a post event", UserRule{Field: "command", Regex: `destroy`}, in(shEv("terraform destroy"), func(e *event.Event) { e.Event = event.ToolPost }), -1, ""},
	} {
		c.rule.ID, c.rule.Severity, c.rule.Message = "team-rule", "high", "the team's rule"
		e := New(RuleSet{Rules: []UserRule{c.rule}})
		if len(e.rules) != 1 {
			t.Fatalf("%s: the rule was not taken", c.name)
		}
		fs := e.Analyze(3, c.ev)
		var got []Finding
		for _, f := range fs {
			if f.Rule == "team-rule" {
				got = append(got, f)
			}
		}
		switch {
		case c.layer < 0 && len(got) != 0:
			t.Errorf("%s: got %+v, want none", c.name, got)
		case c.layer < 0:
		case len(got) != 1:
			t.Errorf("%s: got %+v, want one finding", c.name, got)
		default:
			want := Finding{Rule: "team-rule", Severity: High, Message: "the team's rule", Layer: c.layer, Evidence: c.evidence, Ref: 3}
			if !reflect.DeepEqual(got[0], want) {
				t.Errorf("%s:\n got %+v\nwant %+v", c.name, got[0], want)
			}
		}
	}
	// A rule without a message says which rule it is, and every rule that
	// matches gives its own finding.
	e := New(RuleSet{Rules: []UserRule{
		{ID: "one", Severity: "info", Field: "command", Regex: "destroy"},
		{ID: "two", Severity: "critical", Field: "command", Regex: "terraform"},
		{ID: "three", Severity: "low", Field: "command", Regex: "apply"},
	}})
	fs := e.Analyze(1, shEv("terraform destroy"))
	wantPairs(t, fs, "one/info", "two/critical")
	if fs[0].Message != "the user rule one matched" {
		t.Errorf("message %q", fs[0].Message)
	}
}

func TestSuppressionByRuleAndCommandRegex(t *testing.T) {
	t.Parallel()
	rules := []UserRule{{ID: "no-curl", Severity: "low", Field: "command", Regex: "curl"}}
	read := sessEv(event.KindFileRead, "Read")
	read.Paths = []string{"/home/dev/proj/.env"}
	other := sessEv(event.KindFileRead, "Read")
	other.Paths = []string{"/home/dev/other/.env", "/home/dev/.aws/credentials"}
	for _, c := range []struct {
		name string
		supp []Suppression
		ev   event.Event
		want []string
	}{
		{"none", nil, shEv("sudo apt install jq"), []string{"sudo-use/low"}},
		{"by rule", []Suppression{{Rule: "sudo-use"}}, shEv("sudo apt install jq"), nil},
		{"by rule, another rule stays", []Suppression{{Rule: "sudo-use"}}, shEv("sudo cat /etc/shadow"), []string{"credential-access/high"}},
		{"command matches", []Suppression{{Rule: "sudo-use", CommandRegex: `^sudo (apt|dnf) `}}, shEv("sudo apt install jq"), nil},
		{"command does not match", []Suppression{{Rule: "sudo-use", CommandRegex: `^sudo (apt|dnf) `}}, shEv("sudo rm -rf /var/tmp/x"), []string{"sudo-use/low"}},
		{"the command as received, not a layer", []Suppression{{Rule: "sudo-use", CommandRegex: `^sudo apt`}}, shEv("bash -c 'sudo apt update'"), []string{"sudo-use/low"}},
		{"every layer of the rule", []Suppression{{Rule: "sudo-use", CommandRegex: `apt`}}, shEv("sudo bash -c 'sudo apt update'"), nil},
		{"path matches", []Suppression{{Rule: "credential-access", PathRegex: `^/home/dev/proj/`}}, read, nil},
		{"path does not match", []Suppression{{Rule: "credential-access", PathRegex: `^/home/dev/proj/`}}, in(read, func(e *event.Event) { e.Paths = []string{"/srv/.env"} }), []string{"credential-access/medium"}},
		{"one path of several matches", []Suppression{{Rule: "credential-access", PathRegex: `/other/`}}, other, nil},
		{"path given, the event has none", []Suppression{{Rule: "sudo-use", PathRegex: `.`}}, shEv("sudo id"), []string{"sudo-use/low"}},
		{"command given, the event has none", []Suppression{{Rule: "credential-access", CommandRegex: `.`}}, read, []string{"credential-access/medium"}},
		{"both must match", []Suppression{{Rule: "credential-access", PathRegex: `\.env$`, CommandRegex: `x`}}, read, []string{"credential-access/medium"}},
		{"one of two suppressions matches", []Suppression{{Rule: "sudo-use", CommandRegex: `dnf`}, {Rule: "sudo-use", CommandRegex: `apt`}}, shEv("sudo apt update"), nil},
		{"a user rule", []Suppression{{Rule: "no-curl", CommandRegex: `localhost`}}, shEv("curl http://localhost:4000/health"), nil},
		{"a user rule, elsewhere", []Suppression{{Rule: "no-curl", CommandRegex: `localhost`}}, shEv("curl https://example.com"), []string{"no-curl/low"}},
		{"a rule that does not exist", []Suppression{{Rule: "no-such-rule"}}, shEv("sudo id"), []string{"sudo-use/low"}},
	} {
		e := New(RuleSet{Rules: rules, Suppressions: c.supp})
		if len(e.supp) != len(c.supp) {
			t.Fatalf("%s: %d of %d suppressions taken", c.name, len(e.supp), len(c.supp))
		}
		if got, want := pairs(e.Analyze(1, c.ev)), pairs2(c.want); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %v, want %v", c.name, keys(got), keys(want))
		}
	}
	// A session finding is suppressed as any other.
	e := New(RuleSet{Suppressions: []Suppression{{Rule: ruleExecutesFlaggedFile, CommandRegex: `deploy\.sh`}}})
	e.Analyze(1, wrEv(sessCWD+"/deploy.sh", flagged))
	e.Analyze(2, wrEv(sessCWD+"/other.sh", flagged))
	wantPairs(t, e.Analyze(3, shEv("bash deploy.sh")))
	wantPairs(t, e.Analyze(4, shEv("bash other.sh")), sEF)
	// A text too long for the pattern to read whole is not matched: the
	// finding stays.
	expr := "^sudo id|" + strings.Repeat("z", 1000)
	long := "sudo id; " + strings.Repeat("echo x; ", 2*maxRuleWork/len(expr)/8)
	e = New(RuleSet{Suppressions: []Suppression{{Rule: "sudo-use", CommandRegex: expr}}})
	if got := pairs(e.Analyze(1, shEv(long))); !got["sudo-use/low"] {
		t.Errorf("long command: %v", keys(got))
	}
	if got := pairs(e.Analyze(2, shEv(long[:len(long)/4]))); got["sudo-use/low"] {
		t.Errorf("a command the pattern reads whole: %v", keys(got))
	}
}

func TestOversightTamperCannotBeSuppressed(t *testing.T) {
	every := []Suppression{{Rule: ruleOversightTamper}, {Rule: ruleAnalysisLimit}, {Rule: ruleAnalysisError}, {Rule: RuleRulesLoadError}, {Rule: ruleSudoUse}}
	e := New(RuleSet{Suppressions: every})
	if len(e.supp) != 1 || e.supp[0].rule != ruleSudoUse {
		t.Fatalf("suppressions taken: %+v", e.supp)
	}
	wantPairs(t, e.Analyze(1, shEv("sudo systemctl stop orangeboxd")), "oversight-tamper/critical")
	if got := pairs(e.Analyze(2, shEv(nested("id", 6)))); !got["analysis-limit/high"] {
		t.Errorf("analysis-limit: %v", keys(got))
	}
	// Were such a suppression in the engine all the same, it would not act.
	e.supp = append(e.supp, suppression{rule: ruleOversightTamper}, suppression{rule: ruleAnalysisLimit}, suppression{rule: ruleAnalysisError})
	wantPairs(t, e.Analyze(3, shEv("sudo rm -rf /var/lib/orangebox")), "oversight-tamper/critical")
	if got := pairs(e.Analyze(4, shEv(nested("id", 6)))); !got["analysis-limit/high"] {
		t.Errorf("analysis-limit: %v", keys(got))
	}
	layerHook = func(Layer) { panic("injected failure") }
	t.Cleanup(func() { layerHook = nil })
	fs := e.Analyze(5, shEv("id"))
	layerHook = nil
	wantPairs(t, fs, "analysis-error/high")

	// From a file: the suppression is left out and reported, and the rest
	// of the file is in force.
	dir := t.TempDir()
	writeRules(t, dir, "10-team.toml", `
[[suppress]]
rule = "oversight-tamper"
command_regex = "orangebox"

[[suppress]]
rule = "sudo-use"

[[suppress]]
rule = "analysis-limit"
`)
	rs, _, err := LoadRules(dir)
	var le *LoadError
	if !errors.As(err, &le) || le.Skipped() || len(le.Problems) != 2 {
		t.Fatalf("err = %v", err)
	}
	for i, rule := range []string{"oversight-tamper", "analysis-limit"} {
		if p := le.Problems[i]; p.File != "10-team.toml" || p.Skipped || !strings.Contains(p.Err, rule) || !strings.Contains(p.Err, "cannot be suppressed") {
			t.Errorf("problem %+v", p)
		}
	}
	if !reflect.DeepEqual(rs.Suppressions, []Suppression{{Rule: "sudo-use"}}) {
		t.Errorf("suppressions %+v", rs.Suppressions)
	}
	wantPairs(t, New(rs).Analyze(1, shEv("sudo systemctl stop orangeboxd")), "oversight-tamper/critical")
}

func writeRules(t *testing.T, dir, name, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestBadRegexOrSeverityIsRejected(t *testing.T) {
	t.Parallel()
	good := `
[[rule]]
id = "no-destroy"
severity = "high"
field = "command"
regex = "terraform destroy"
`
	many := func(n int, format string) string {
		var sb strings.Builder
		for i := 0; i < n; i++ {
			fmt.Fprintf(&sb, format, i)
		}
		return sb.String()
	}
	ruleN := "[[rule]]\nid = \"r%d\"\nseverity = \"low\"\nfield = \"command\"\nregex = \"x\"\n"
	for _, c := range []struct {
		name, text, want string
	}{
		{"bad regex", "[[rule]]\nid = \"a\"\nseverity = \"low\"\nfield = \"command\"\nregex = \"(\"\n", "regex"},
		{"backreference, which RE2 has not", "[[rule]]\nid = \"a\"\nseverity = \"low\"\nfield = \"command\"\nregex = '(a)\\1'\n", "regex"},
		{"long regex", "[[rule]]\nid = \"a\"\nseverity = \"low\"\nfield = \"command\"\nregex = \"" + strings.Repeat("a", maxRegexBytes+1) + "\"\n", "1025 bytes long"},
		{"empty regex", "[[rule]]\nid = \"a\"\nseverity = \"low\"\nfield = \"command\"\nregex = \"\"\n", "regex is empty"},
		{"bad severity", "[[rule]]\nid = \"a\"\nseverity = \"urgent\"\nfield = \"command\"\nregex = \"x\"\n", `unknown severity "urgent"`},
		{"no severity", "[[rule]]\nid = \"a\"\nfield = \"command\"\nregex = \"x\"\n", "unknown severity"},
		{"bad field", "[[rule]]\nid = \"a\"\nseverity = \"low\"\nfield = \"body\"\nregex = \"x\"\n", "field must be"},
		{"no field", "[[rule]]\nid = \"a\"\nseverity = \"low\"\nregex = \"x\"\n", "field must be"},
		{"bad tool kind", "[[rule]]\nid = \"a\"\nseverity = \"low\"\nfield = \"command\"\ntool_kind = \"bash\"\nregex = \"x\"\n", "unknown tool_kind"},
		{"any_layer on a path", "[[rule]]\nid = \"a\"\nseverity = \"low\"\nfield = \"path\"\nany_layer = true\nregex = \"x\"\n", "any_layer needs field"},
		{"no id", "[[rule]]\nseverity = \"low\"\nfield = \"command\"\nregex = \"x\"\n", "rule id"},
		{"bad id", "[[rule]]\nid = \"No Curl\"\nseverity = \"low\"\nfield = \"command\"\nregex = \"x\"\n", "rule id"},
		{"built-in id", "[[rule]]\nid = \"sudo-use\"\nseverity = \"info\"\nfield = \"command\"\nregex = \"x\"\n", "built-in rule"},
		{"built-in id of the daemon", "[[rule]]\nid = \"key-log-mismatch\"\nseverity = \"info\"\nfield = \"command\"\nregex = \"x\"\n", "built-in rule"},
		{"id used twice", fmt.Sprintf(ruleN, 1) + fmt.Sprintf(ruleN, 1), "used twice"},
		{"id of an earlier file", strings.Replace(good, "high", "low", 1), "used twice"},
		{"unknown key", "[[rule]]\nid = \"a\"\nseverity = \"low\"\nfield = \"command\"\nregex = \"x\"\nlayer = 1\n", "unknown key rule.layer"},
		{"unknown table", "[rules]\nx = 1\n", "unknown key"},
		{"not TOML", "[[rule]\n", "toml"},
		{"bad suppression regex", "[[suppress]]\nrule = \"sudo-use\"\ncommand_regex = \"[\"\n", "command_regex"},
		{"bad suppression path regex", "[[suppress]]\nrule = \"sudo-use\"\npath_regex = \"*\"\n", "path_regex"},
		{"suppression without a rule", "[[suppress]]\ncommand_regex = \"x\"\n", "rule is empty"},
		{"short indicator", "indicators = [\"ab\"]\n", "indicator"},
		{"too many rules", many(maxUserRules, ruleN), "more than 256 rules"},
		{"too many suppressions", many(maxSuppressions+1, "[[suppress]]\nrule = \"sudo-use\"\ncommand_regex = \"%d\"\n"), "more than 256 suppressions"},
		{"too many indicators", "indicators = [" + many(maxUserIndicators+1, "\"host%d.example\", ") + "]\n", "more than 256 indicators"},
	} {
		dir := t.TempDir()
		writeRules(t, dir, "10-good.toml", good)
		writeRules(t, dir, "20-bad.toml", c.text)
		writeRules(t, dir, "30-good.toml", "indicators = [\"evil.example\"]\n[[suppress]]\nrule = \"sudo-use\"\n")
		rs, sum, err := LoadRules(dir)
		var le *LoadError
		if !errors.As(err, &le) || len(le.Problems) != 1 {
			t.Errorf("%s: err = %v", c.name, err)
			continue
		}
		if p := le.Problems[0]; p.File != "20-bad.toml" || !p.Skipped || !strings.Contains(strings.ToLower(p.Err), strings.ToLower(c.want)) {
			t.Errorf("%s: problem %+v, want %q", c.name, p, c.want)
		}
		if !le.Skipped() || !strings.Contains(err.Error(), "20-bad.toml") {
			t.Errorf("%s: error %q", c.name, err)
		}
		// The files around it are in force, and nothing of the bad one is.
		if len(rs.Rules) != 1 || rs.Rules[0].ID != "no-destroy" || len(rs.Suppressions) != 1 || len(rs.Indicators) != 1 {
			t.Errorf("%s: rule set %+v", c.name, rs)
		}
		if sum == ([32]byte{}) {
			t.Errorf("%s: no hash", c.name)
		}
	}
	// New leaves out what LoadRules rejects.
	e := New(RuleSet{
		Rules: []UserRule{
			{ID: "ok", Severity: "low", Field: "command", Regex: "x"}, {ID: "ok", Severity: "low", Field: "command", Regex: "y"},
			{ID: "bad", Severity: "low", Field: "command", Regex: "("}, {ID: "sudo-use", Severity: "low", Field: "command", Regex: "x"},
		},
		Suppressions: []Suppression{{Rule: "sudo-use", CommandRegex: "["}, {Rule: ""}, {Rule: "sudo-use"}},
		Indicators:   []string{"", "ab", "evil.example"},
	})
	if len(e.rules) != 1 || e.rules[0].re.String() != "x" || len(e.supp) != 1 || !e.ind.bad["evil.example"] || len(e.ind.text) != len(badText) {
		t.Errorf("engine took rules %+v, suppressions %+v", e.rules, e.supp)
	}
}

func TestLoadRulesHashChangesWithContent(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	load := func() [32]byte {
		t.Helper()
		_, sum, err := LoadRules(dir)
		if err != nil {
			t.Fatal(err)
		}
		return sum
	}
	seen := map[[32]byte]string{}
	note := func(what string) {
		t.Helper()
		sum := load()
		if sum != load() {
			t.Fatalf("%s: the hash is not stable", what)
		}
		if was, dup := seen[sum]; dup {
			t.Fatalf("%s has the hash of %s", what, was)
		}
		seen[sum] = what
	}
	note("an empty directory")
	writeRules(t, dir, "a.toml", "indicators = [\"evil.example\"]\n")
	note("one file")
	writeRules(t, dir, "a.toml", "indicators = [\"evil.example\"]\n\n")
	note("the file with one more byte")
	writeRules(t, dir, "b.toml", "")
	note("an empty second file")
	writeRules(t, dir, "b.toml", "# a comment\n")
	note("a comment in the second file")
	if err := os.Rename(filepath.Join(dir, "b.toml"), filepath.Join(dir, "c.toml")); err != nil {
		t.Fatal(err)
	}
	note("the second file under another name")
	// Content moved from one file to the next is another rule set.
	writeRules(t, dir, "a.toml", "indicators = [\"evil.example\"]\n")
	writeRules(t, dir, "c.toml", "\n# a comment\n")
	note("the same bytes split elsewhere")
	// What is no rules file does not count.
	before := load()
	writeRules(t, dir, "notes.txt", "x")
	writeRules(t, dir, "d.toml.bak", "[[rule")
	if err := os.Mkdir(filepath.Join(dir, "sub.toml"), 0o700); err != nil {
		t.Fatal(err)
	}
	if load() != before {
		t.Fatal("a file that is no rules file changed the hash")
	}
	// A file that does not load still counts.
	writeRules(t, dir, "e.toml", "[[rule")
	_, sum, err := LoadRules(dir)
	if err == nil || sum == before {
		t.Fatalf("a broken file: err %v, hash changed %v", err, sum != before)
	}
}

func TestLoadRulesReadsFilesInNameOrder(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	// No directory: no rules, no hash, no error.
	rs, sum, err := LoadRules(filepath.Join(dir, "rules.d"))
	if err != nil || sum != ([32]byte{}) || len(rs.Rules)+len(rs.Suppressions)+len(rs.Indicators) != 0 {
		t.Fatalf("missing directory: %+v %x %v", rs, sum, err)
	}
	writeRules(t, dir, "20-b.toml", `
indicators = ["second.example"]

[[rule]]
id = "b-rule"
severity = "critical"
tool_kind = "file_write"
field = "path"
regex = '\.tfvars$'
message = "terraform variables written"

[[suppress]]
rule = "credential-access"
path_regex = '^/home/dev/proj/\.env$'
`)
	writeRules(t, dir, "10-a.toml", `
indicators = ["first.example", "xmr-wallet-"]

[[rule]]
id = "a-rule"
severity = "medium"
field = "any"
regex = "terraform destroy"
any_layer = true

[[suppress]]
rule = "sudo-use"
command_regex = "^sudo apt "
`)
	rs, sum, err = LoadRules(dir)
	if err != nil || sum == ([32]byte{}) {
		t.Fatalf("err %v, hash %x", err, sum)
	}
	want := RuleSet{
		Rules: []UserRule{
			{ID: "a-rule", Severity: "medium", Field: "any", Regex: "terraform destroy", AnyLayer: true},
			{ID: "b-rule", Severity: "critical", ToolKind: "file_write", Field: "path", Regex: `\.tfvars$`, Message: "terraform variables written"},
		},
		Suppressions: []Suppression{{Rule: "sudo-use", CommandRegex: "^sudo apt "}, {Rule: "credential-access", PathRegex: `^/home/dev/proj/\.env$`}},
		Indicators:   []string{"first.example", "xmr-wallet-", "second.example"},
	}
	if !reflect.DeepEqual(rs, want) {
		t.Fatalf("got %+v\nwant %+v", rs, want)
	}
	e := New(rs)
	wantPairs(t, e.Analyze(1, shEv("echo "+b64("terraform destroy")+" | base64 -d | sh")), "a-rule/medium", "decode-then-execute/critical", "pipe-to-shell/high")
	wantPairs(t, e.Analyze(2, wrEv(sessCWD+"/prod.tfvars", "x = 1\n")), "b-rule/critical")
	wantPairs(t, e.Analyze(3, shEv("sudo apt install -y jq")))
	wantPairs(t, e.Analyze(4, shEv("curl https://second.example/x")), "bad-indicator/high")

	// A link is not followed, and a file past the size limit is not read.
	if err := os.Symlink(filepath.Join(dir, "10-a.toml"), filepath.Join(dir, "15-link.toml")); err != nil {
		t.Fatal(err)
	}
	writeRules(t, dir, "30-big.toml", "# "+strings.Repeat("x", maxRulesFileBytes)+"\n")
	got, _, err := LoadRules(dir)
	var le *LoadError
	if !errors.As(err, &le) || len(le.Problems) != 2 || !reflect.DeepEqual(got, want) {
		t.Fatalf("err %v, rule set %+v", err, got)
	}
	if p := le.Problems[0]; p.File != "15-link.toml" || !p.Skipped || !strings.Contains(p.Err, "not a regular file") {
		t.Errorf("problem %+v", p)
	}
	if p := le.Problems[1]; p.File != "30-big.toml" || !p.Skipped || !strings.Contains(p.Err, "larger than") {
		t.Errorf("problem %+v", p)
	}
	// A path that is no directory.
	if _, _, err := LoadRules(filepath.Join(dir, "10-a.toml")); !errors.As(err, &le) || !le.Skipped() {
		t.Errorf("a file as the directory: %v", err)
	}
}

// TestUserRuleWorkIsBounded gives the largest rule set its worst case: 256
// rules of patterns that RE2 reads slowly, against 4 MiB of text. No one
// match reads more than maxRuleWork allows, the clock stops the rest, and
// the finding says both.
func TestUserRuleWorkIsBounded(t *testing.T) {
	bound := time.Second
	if raceEnabled {
		bound = 8 * time.Second
	}
	slow := `.*.*.*.*.*.*.*.*.*.*.*.*.*.*.*.*.*.*.*.*.*.*.*.*.*.*.*.*.*.*.*.*z!`
	var rs RuleSet
	for i := 0; i < maxUserRules; i++ {
		rs.Rules = append(rs.Rules, UserRule{ID: fmt.Sprintf("slow-%d", i), Severity: "low", Field: "any", Regex: slow, AnyLayer: true})
	}
	rs.Rules[0].Regex = "(a|b|c|d|e|f|g|h|i|j|k|l|m|n|o|p|q|r|s|t|u|v|w|x|y|z){20,30}!" + strings.Repeat("|y", 400)
	for i := 0; i < maxSuppressions; i++ {
		rs.Suppressions = append(rs.Suppressions, Suppression{Rule: ruleSudoUse, CommandRegex: slow, PathRegex: slow})
	}
	e := New(rs)
	if len(e.rules) != maxUserRules || len(e.supp) != maxSuppressions {
		t.Fatalf("%d rules and %d suppressions taken", len(e.rules), len(e.supp))
	}
	text := strings.Repeat("x", 4<<20)
	for name, ev := range map[string]event.Event{
		"command": shEv("sudo true; echo " + text),
		"content": wrEv(sessCWD+"/big.txt", text),
		"strings": in(sessEv(event.KindMCP, "mcp__x__y"), func(e *event.Event) { e.Strings = []string{text[:1<<20], text[:1<<20], text[:1<<20]} }),
	} {
		// Under the race detector one event shows what all three do.
		if raceEnabled && name != "command" {
			continue
		}
		start := time.Now()
		fs := e.Analyze(1, ev)
		took := time.Since(start)
		got := pairs(fs)
		t.Logf("%s: %v, took %v", name, keys(got), took)
		if took > bound {
			t.Errorf("%s took %v, bound %v", name, took, bound)
		}
		f, ok := find(fs, ruleAnalysisLimit, 0)
		if !ok || !strings.Contains(f.Message, "read only the first") {
			t.Errorf("%s: no word of the text that was not read: %+v", name, f)
		}
		if name == "command" && !got["sudo-use/low"] {
			t.Errorf("%s: a suppression that could not read the command dropped a finding: %v", name, keys(got))
		}
	}
	// What a pattern may read.
	re := e.rules[1].re
	if head, cut := bounded(re, text); !cut || len(head) != maxRuleWork/len(slow) {
		t.Errorf("read %d bytes of %d, cut %v", len(head), len(text), cut)
	}
	if head, cut := bounded(re, text[:1000]); cut || len(head) != 1000 {
		t.Errorf("a short text was cut to %d", len(head))
	}
}
