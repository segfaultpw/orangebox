package store

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// item is one value Read or ReadSegment yields, reduced to what tells two
// readers apart.
type item struct {
	Seq     uint64
	Hash    string
	Segment string
	ErrLine int
	Err     string
}

func itemOf(rec Record, err error) item {
	it := item{Seq: rec.Body.Seq, Hash: rec.Line.Hash, Segment: rec.Segment}
	if err != nil {
		it.Err = err.Error()
		var le *LineError
		if errors.As(err, &le) {
			it.ErrLine = le.Line
		}
	}
	return it
}

func readItems(t *testing.T, dir string) []item {
	t.Helper()
	var out []item
	for rec, err := range Read(dir) {
		out = append(out, itemOf(rec, err))
	}
	return out
}

// segmentItems reads dir segment by segment with ListSegments and
// ReadSegment, treating a partial tail as Read does.
func segmentItems(t *testing.T, dir string) []item {
	t.Helper()
	segs, err := ListSegments(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []item
	for i, sg := range segs {
		end, err := ReadSegment(dir, sg.Name, SegmentPos{}, func(rec Record, err error) bool {
			out = append(out, itemOf(rec, err))
			return true
		})
		if err != nil {
			t.Fatal(err)
		}
		if end.Partial && i < len(segs)-1 {
			out = append(out, itemOf(Record{Segment: sg.Name},
				&LineError{Segment: sg.Name, Line: end.Pos.Line, Err: errors.New("unterminated last line")}))
		}
	}
	return out
}

func TestListSegmentsInReadOrder(t *testing.T) {
	dir, _ := buildLog(t, 6, Options{SegmentMaxBytes: 1})
	segs, err := ListSegments(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for i, sg := range segs {
		names = append(names, sg.Name)
		if !strings.HasPrefix(sg.Name, sg.Date+"-") || (i > 0 && sg.First <= segs[i-1].First) {
			t.Fatalf("segment %+v out of order or misnamed", sg)
		}
	}
	if !reflect.DeepEqual(names, segmentNames(t, dir)) || len(names) != 5 {
		t.Fatalf("ListSegments %v, listSegments %v", names, segmentNames(t, dir))
	}
	if _, err := ListSegments(filepath.Join(t.TempDir(), "absent")); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing dir: %v", err)
	}
}

func TestReadSegmentPositions(t *testing.T) {
	dir, _ := buildLog(t, 4, Options{})
	name := segmentNames(t, dir)[0]
	var all []Record
	end, err := ReadSegment(dir, name, SegmentPos{}, func(rec Record, err error) bool {
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, rec)
		return true
	})
	if err != nil || len(all) != 4 || end.Partial || end.Stopped || end.Pos.Line != 5 {
		t.Fatalf("whole segment: %d records, end %+v, err %v", len(all), end, err)
	}
	fi, err := os.Stat(filepath.Join(dir, name))
	if err != nil || end.Pos.Offset != fi.Size() {
		t.Fatalf("offset %d, size %d: %v", end.Pos.Offset, fi.Size(), err)
	}

	var first SegmentEnd
	first, err = ReadSegment(dir, name, SegmentPos{}, func(Record, error) bool { return false })
	if err != nil || !first.Stopped || first.Pos.Line != 2 || first.Pos.Offset != int64(len(all[0].Line.Encode())+1) {
		t.Fatalf("stopped after one line: %+v %v", first, err)
	}
	var rest []uint64
	if _, err := ReadSegment(dir, name, first.Pos, func(rec Record, err error) bool {
		if err != nil {
			t.Fatal(err)
		}
		rest = append(rest, rec.Body.Seq)
		return true
	}); err != nil || !reflect.DeepEqual(rest, []uint64{2, 3, 4}) {
		t.Fatalf("from the second line: %v %v", rest, err)
	}

	appendBytes(t, filepath.Join(dir, name), "not json\n"+`{"hash":"torn`)
	var errs []int
	end, err = ReadSegment(dir, name, end.Pos, func(_ Record, err error) bool {
		var le *LineError
		if !errors.As(err, &le) {
			t.Fatalf("want a line error, got %v", err)
		}
		errs = append(errs, le.Line)
		return true
	})
	if err != nil || !reflect.DeepEqual(errs, []int{5}) || !end.Partial || end.Pos.Line != 6 {
		t.Fatalf("garbage then torn tail: errors at %v, end %+v, err %v", errs, end, err)
	}

	if err := os.Truncate(filepath.Join(dir, name), 10); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadSegment(dir, name, end.Pos, func(Record, error) bool { return true }); !errors.Is(err, ErrSegmentShrank) {
		t.Fatalf("shrunk segment: %v", err)
	}
	if _, err := ReadSegment(dir, "20990101-000000000001.jsonl", SegmentPos{}, func(Record, error) bool { return true }); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing segment: %v", err)
	}
}

func TestReadSegmentAgreesWithRead(t *testing.T) {
	for _, tc := range []struct {
		name   string
		damage func(t *testing.T, dir string)
	}{
		{"clean", func(*testing.T, string) {}},
		{"torn tail in an old segment", func(t *testing.T, dir string) {
			appendBytes(t, filepath.Join(dir, segmentNames(t, dir)[1]), `{"hash":"to`)
		}},
		{"torn tail in the newest segment", func(t *testing.T, dir string) {
			appendBytes(t, lastSegmentPath(t, dir), `{"hash":"to`)
		}},
		{"garbage line in the middle", func(t *testing.T, dir string) {
			p := filepath.Join(dir, segmentNames(t, dir)[2])
			data, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, append([]byte("garbage\n"), data...), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, _ := buildLog(t, 6, Options{SegmentMaxBytes: 300})
			if n := len(segmentNames(t, dir)); n < 3 {
				t.Fatalf("%d segments, want rotation", n)
			}
			tc.damage(t, dir)
			want, got := readItems(t, dir), segmentItems(t, dir)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("segment reader:\n%s\nRead:\n%s", fmt.Sprint(got), fmt.Sprint(want))
			}
		})
	}
}
