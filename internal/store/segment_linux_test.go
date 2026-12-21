package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// TestRenameExclusiveRefusesATakenName: the rename under displaceRename
// must fail, and change nothing, when the new name exists.
func TestRenameExclusiveRefusesATakenName(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{"from": "a", "taken": "b"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	d, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	fd := int(d.Fd()) //nolint:gosec // descriptors fit in an int
	err = renameExclusive(fd, "from", "taken")
	if renameExclusiveUnsupported(err) {
		t.Skip("this filesystem has no exclusive rename")
	}
	if !errors.Is(err, unix.EEXIST) {
		t.Fatalf("rename onto a taken name: %v, want EEXIST", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "taken")); string(b) != "b" {
		t.Fatalf("the taken name now holds %q", b)
	}
	if err := renameExclusive(fd, "from", "free"); err != nil {
		t.Fatalf("rename onto a free name: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "free")); string(b) != "a" {
		t.Fatalf("the new name holds %q", b)
	}
	if !renameExclusiveUnsupported(unix.ENOSYS) || !renameExclusiveUnsupported(unix.EINVAL) || renameExclusiveUnsupported(unix.EEXIST) || renameExclusiveUnsupported(nil) {
		t.Fatal("which errors mean the rename is unsupported changed")
	}
	f, err := os.Open(filepath.Join(dir, "free"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := syncData(int(f.Fd())); err != nil { //nolint:gosec // descriptors fit in an int
		t.Fatalf("sync: %v", err)
	}
}
