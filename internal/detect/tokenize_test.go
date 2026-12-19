package detect

import (
	"reflect"
	"strings"
	"testing"
)

func renderScript(s script) []string {
	var out []string
	for _, p := range s.pipelines {
		var cmds []string
		for _, c := range p {
			var ws []string
			for _, w := range c.words {
				ws = append(ws, w.val)
			}
			r := strings.Join(ws, "·")
			if c.stdin != nil {
				r += " <" + c.stdin.text
			}
			cmds = append(cmds, r)
		}
		out = append(out, strings.Join(cmds, " | "))
	}
	return out
}

func TestTokenize(t *testing.T) {
	tests := []struct {
		in   string
		want []string
	}{
		{`a 'b c' "d $e" f\ g`, []string{"a·b c·d $e·f g"}},
		{"a | b && c; d & e || f |& g", []string{"a | b", "c", "d", "e", "f | g"}},
		{"x $(y | z) w", []string{"y | z", "x·$(y | z)·w"}},
		{"echo hi >out 2>&1 <in &>all", []string{"echo·hi"}},
		{"cat <<'E' | sh\nbody\nE\nls", []string{"cat <body\n | sh", "ls"}},
		{"# comment\nls #x\necho a#b", []string{"ls", "echo·a#b"}},
		{`echo $'a\x41\'b'`, []string{"echo·aA'b"}},
		{"a\\\nb", []string{"ab"}},
		{`echo "a\"b\\c\d"`, []string{`echo·a"b\c\d`}},
		{"${x:-a b} c", []string{"${x:-a b}·c"}},
		{"echo `id`", []string{"id", "echo·`id`"}},
		{"diff <(a) >(b)", []string{"a", "b", "diff·<(a)·>(b)"}},
		{`echo "$(echo "in")"`, []string{"echo·in", "echo·$(echo \"in\")"}},
		{"(a; b) | c", []string{"a", "b", "c"}},
		{`sh <<< "x y"`, []string{"sh <x y"}},
		{"echo $\"x\" $", []string{"echo·x·$"}},
	}
	for _, tt := range tests {
		r := newRun(testLimits)
		got := renderScript(tokenize(tt.in, r))
		if !reflect.DeepEqual(got, tt.want) {
			t.Fatalf("tokenize(%q)\n got %q\nwant %q", tt.in, got, tt.want)
		}
	}

	t.Run("redirections", func(t *testing.T) {
		in := "a >o 2>&1 <i 10>>log &>all &>>more >|c <>rw <<E <<<s <(p) >(q) x\nbody\nE\n"
		sc := tokenize(in, newRun(testLimits))
		var got []string
		for _, r := range sc.pipelines[len(sc.pipelines)-1][0].redirs {
			got = append(got, r.op+" "+r.target.val)
		}
		want := []string{"> o", "2>& 1", "< i", "10>> log", "&> all", "&>> more", ">| c", "<> rw", "<< E", "<<< s"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("redirections %q\nwant %q", got, want)
		}
	})

	t.Run("pipelines completed before the deadline", func(t *testing.T) {
		in := "a | b; c " + strings.Repeat("x ", 300)
		r := newRun(testLimits)
		r.stopAt = 20
		got := renderScript(tokenize(in, r))
		if !reflect.DeepEqual(got, []string{"a | b"}) || !r.late {
			t.Fatalf("got %q, late %v", got, r.late)
		}
	})

	t.Run("substitution ranges", func(t *testing.T) {
		sc := tokenize("a $(b | c)x`d` e <(f) g", newRun(testLimits))
		got := renderScript(sc)
		if want := []string{"b | c", "d", "f", "a·$(b | c)x`d`·e·<(f)·g"}; !reflect.DeepEqual(got, want) {
			t.Fatalf("got %q", got)
		}
		var ranges [][2]int
		for _, w := range sc.pipelines[3][0].words {
			ranges = append(ranges, [2]int{w.subFrom, w.subTo})
		}
		if want := [][2]int{{0, 0}, {0, 2}, {0, 0}, {2, 3}, {0, 0}}; !reflect.DeepEqual(ranges, want) {
			t.Fatalf("ranges %v, want %v", ranges, want)
		}
	})

	t.Run("ansi spans", func(t *testing.T) {
		in := `a $'\x41' "$'b'" $'c'`
		got := tokenize(in, newRun(testLimits)).ansi
		want := []span{{start: 2, end: 9, val: "A", numeric: true}, {start: 17, end: 21, val: "c"}}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("spans = %+v, want %+v", got, want)
		}
	})
}
