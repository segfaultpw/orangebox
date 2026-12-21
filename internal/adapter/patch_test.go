package adapter

import (
	"reflect"
	"testing"
)

func TestParsePatchOddInput(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		paths      []string
		writes     int
	}{
		{"nothing", "", nil, 0},
		{"no patch", "ls -la\n", nil, 0},
		{"heredoc", "apply_patch <<'EOF'\n*** Begin Patch\n*** Add File: a.sh\n+echo hi\n*** End Patch\nEOF\n", []string{"a.sh"}, 1},
		{"crlf", "*** Begin Patch\r\n*** Add File: a.txt\r\n+one\r\n*** End Patch\r\n", []string{"a.txt"}, 1},
		{"no end", "*** Begin Patch\n*** Update File: a.txt\n@@\n-x\n+y", []string{"a.txt"}, 1},
		{"empty name", "*** Add File: \n+x\n", nil, 1},
		{"delete only", "*** Begin Patch\n*** Delete File: a.txt\n*** End Patch", []string{"a.txt"}, 0},
	} {
		p := ParsePatch(tc.text)
		if !reflect.DeepEqual(p.Paths, tc.paths) || len(p.Writes) != tc.writes {
			t.Errorf("%s: paths %q and %d writes, want %q and %d", tc.name, p.Paths, len(p.Writes), tc.paths, tc.writes)
		}
		if p.OnlyAdds && len(p.Writes) == 0 {
			t.Errorf("%s: a patch that writes nothing is not one that only adds files", tc.name)
		}
	}
	if p := ParsePatch("*** Add File: a.txt\r\n+one\r\n+two\r\n"); p.Writes[0].Content != "one\ntwo" {
		t.Errorf("content %q, want the lines without their carriage returns", p.Writes[0].Content)
	}
}
