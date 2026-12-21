package cli

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestReadPathIsTheOpenedDirectory: the path root reads the log by is the
// directory's name while that name still leads to the directory opened.
func TestReadPathIsTheOpenedDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	d, err := openStateDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	if got, err := d.readPath(); err != nil || got != dir {
		t.Fatalf("readPath = %q %v, want %q", got, err, dir)
	}
	// Another directory takes the name.
	if err := os.Rename(dir, dir+".moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	if got, err := d.readPath(); err == nil || !strings.Contains(err.Error(), dir+" is no longer the directory that was opened") {
		t.Fatalf("readPath after the name was taken = %q %v", got, err)
	}
}

// TestReadPathAsRootNeedsARootOwnedName: root does not read the log by a
// name that someone else could point elsewhere between the check and the
// read.
func TestReadPathAsRootNeedsARootOwnedName(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	d, err := openStateDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	parent := filepath.Dir(dir)
	owned := fakeFiles{}
	for _, p := range prefixes(parent) {
		owned[p] = node{0, fs.ModeDir | 0o755, ""}
	}
	if got, err := d.namedPath(0, owned); err != nil || got != dir {
		t.Fatalf("with a root-owned parent: %q %v", got, err)
	}
	owned[parent] = node{501, fs.ModeDir | 0o755, ""}
	_, err = d.namedPath(0, owned)
	if err == nil || !strings.Contains(err.Error(), "could be replaced by another while it is read") ||
		!strings.Contains(err.Error(), parent+" is owned by uid 501, not by root") {
		t.Fatalf("with a user's parent: %v", err)
	}
}
