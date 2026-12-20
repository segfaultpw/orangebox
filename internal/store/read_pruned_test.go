package store

import (
	"os"
	"path/filepath"
	"testing"
)

// TestReadSkipsASegmentPrunedAfterItWasListed: a prune between the listing
// and the read is not an error for the reader.
func TestReadSkipsASegmentPrunedAfterItWasListed(t *testing.T) {
	dir := t.TempDir()
	old, cur := "20261211-000000000001.jsonl", "20261212-000000000002.jsonl"
	for _, name := range []string{old, cur} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	segmentOpenHook = func(name string) {
		if name == cur {
			return
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { segmentOpenHook = nil })
	for rec, err := range Read(dir) {
		if err != nil {
			t.Fatalf("%s: %v", rec.Segment, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, old)); !os.IsNotExist(err) {
		t.Fatalf("the hook did not remove %s: %v", old, err)
	}
}
