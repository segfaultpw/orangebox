package cli

import (
	"io/fs"
	"strings"
	"syscall"
	"testing"
	"time"
)

// node is one entry of a fakeFiles tree.
type node struct {
	uid  uint32
	mode fs.FileMode
	// link is where a symbolic link leads, already resolved.
	link string
}

func (n node) Name() string       { return "" }
func (n node) Size() int64        { return 0 }
func (n node) Mode() fs.FileMode  { return n.mode }
func (n node) ModTime() time.Time { return time.Time{} }
func (n node) IsDir() bool        { return n.mode.IsDir() }
func (n node) Sys() any           { return &syscall.Stat_t{Uid: n.uid} }

type fakeFiles map[string]node

func (f fakeFiles) Lstat(path string) (fs.FileInfo, error) {
	n, ok := f[path]
	if !ok {
		return nil, &fs.PathError{Op: "lstat", Path: path, Err: fs.ErrNotExist}
	}
	return n, nil
}

func (f fakeFiles) EvalSymlinks(path string) (string, error) {
	n, ok := f[path]
	if !ok || n.link == "" {
		return "", &fs.PathError{Op: "readlink", Path: path, Err: fs.ErrInvalid}
	}
	return n.link, nil
}

func TestRootOwned(t *testing.T) {
	dir, file := fs.ModeDir|0o755, fs.FileMode(0o755)
	base := func() fakeFiles {
		return fakeFiles{
			"/": {0, dir, ""}, "/opt": {0, dir, ""}, "/opt/orangebox": {0, dir, ""}, "/opt/orangebox/bin": {0, dir, ""},
			"/opt/orangebox/bin/orangebox": {0, file, ""},
			"/etc":                         {0, fs.ModeSymlink | 0o755, "/private/etc"},
			"/private":                     {0, dir, ""}, "/private/etc": {0, dir, ""},
			"/private/etc/orangebox": {0, dir, ""},
		}
	}
	const bin = "/opt/orangebox/bin/orangebox"
	for name, tc := range map[string]struct {
		path   string
		change func(fakeFiles)
		want   string // "" when the path passes
	}{
		"all root":            {bin, func(fakeFiles) {}, ""},
		"a user's file":       {bin, func(f fakeFiles) { f[bin] = node{501, file, ""} }, bin + " is owned by uid 501, not by root"},
		"a user's parent":     {bin, func(f fakeFiles) { f["/opt/orangebox"] = node{501, dir, ""} }, "/opt/orangebox is owned by uid 501, not by root"},
		"group may write":     {bin, func(f fakeFiles) { f["/opt/orangebox/bin"] = node{0, fs.ModeDir | 0o775, ""} }, "/opt/orangebox/bin has mode 0775, which lets others than root write to it"},
		"others may write":    {bin, func(f fakeFiles) { f[bin] = node{0, 0o757, ""} }, bin + " has mode 0757, which lets others than root write to it"},
		"missing":             {bin, func(f fakeFiles) { delete(f, bin) }, bin + " does not exist"},
		"root's link":         {"/etc/orangebox", func(fakeFiles) {}, ""},
		"a user's link":       {"/etc/orangebox", func(f fakeFiles) { f["/etc"] = node{501, fs.ModeSymlink | 0o755, "/private/etc"} }, "/etc is owned by uid 501, not by root"},
		"link to user's dir":  {"/etc/orangebox", func(f fakeFiles) { f["/private/etc"] = node{501, dir, ""} }, "/etc is a symbolic link, and /private/etc is owned by uid 501, not by root"},
		"link that goes away": {"/etc/orangebox", func(f fakeFiles) { f["/etc"] = node{0, fs.ModeSymlink | 0o755, ""} }, "the symbolic link /etc cannot be followed"},
		"relative":            {"opt/orangebox", func(fakeFiles) {}, "opt/orangebox is not an absolute path"},
	} {
		f := base()
		tc.change(f)
		err := rootOwned(tc.path, f)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
}

// TestRootOwnedStopsAtALinkLoop: links that lead to each other end the
// check instead of running on.
func TestRootOwnedStopsAtALinkLoop(t *testing.T) {
	f := fakeFiles{"/": {0, fs.ModeDir | 0o755, ""}, "/a": {0, fs.ModeSymlink | 0o755, "/b"}, "/b": {0, fs.ModeSymlink | 0o755, "/a"}}
	if err := rootOwned("/a", f); err == nil || !strings.Contains(err.Error(), "too many symbolic links") {
		t.Fatalf("got %v", err)
	}
}
