package fdpath

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestOfReopensTheFile(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "a")
	if err := os.WriteFile(name, []byte("content"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	// The name goes to another file; the descriptor's path still gives
	// the one that was opened.
	if err := os.Rename(name, name+".moved"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte("other"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(Of(int(f.Fd()))) //nolint:gosec // descriptors fit in an int
	if err != nil || string(got) != "content" {
		t.Fatalf("read through the descriptor's path: %q, %v", got, err)
	}
}

func TestOfADirectoryLooksNamesUpInIt(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("a name joined to the path of a directory is looked up in it only on Linux")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a"), []byte("content"), 0o600); err != nil {
		t.Fatal(err)
	}
	d, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.Close() }()
	got, err := os.ReadFile(filepath.Join(Of(int(d.Fd())), "a")) //nolint:gosec // descriptors fit in an int
	if err != nil || string(got) != "content" {
		t.Fatalf("read below the directory's path: %q, %v", got, err)
	}
}
