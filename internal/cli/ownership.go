package cli

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"syscall"
)

// files is what rootOwned reads of the file system; tests replace it.
type files interface {
	Lstat(path string) (fs.FileInfo, error)
	EvalSymlinks(path string) (string, error)
}

// rootOwned reports whether only root can change what the absolute path
// names: path and every directory above it belong to root and are not
// writable by their group or by others, so nobody else can replace any
// part of the name. A symbolic link on the way must be root's, and what it
// leads to must pass the same check. The error names the first part that
// does not pass and why.
func rootOwned(path string, fsys files) error {
	if !filepath.IsAbs(path) {
		return fmt.Errorf("%s is not an absolute path", path)
	}
	return rootOwnedFrom(filepath.Clean(path), fsys, 0)
}

// maxLinkHops bounds the links followed while checking one path.
const maxLinkHops = 8

func rootOwnedFrom(path string, fsys files, hops int) error {
	for _, part := range prefixes(path) {
		fi, err := fsys.Lstat(part)
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("%s does not exist", part)
		}
		if err != nil {
			return fmt.Errorf("%s cannot be examined: %s", part, rootCause(err))
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok {
			return fmt.Errorf("the owner of %s cannot be read", part)
		}
		if st.Uid != 0 {
			return fmt.Errorf("%s is owned by uid %d, not by root", part, st.Uid)
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			if hops >= maxLinkHops {
				return fmt.Errorf("%s is behind too many symbolic links", part)
			}
			target, err := fsys.EvalSymlinks(part)
			if err != nil {
				return fmt.Errorf("the symbolic link %s cannot be followed: %s", part, rootCause(err))
			}
			// The rest of the path is looked up where the link leads.
			rest, _ := filepath.Rel(part, path)
			if err := rootOwnedFrom(filepath.Join(target, rest), fsys, hops+1); err != nil {
				return fmt.Errorf("%s is a symbolic link, and %w", part, err)
			}
			return nil
		}
		if perm := fi.Mode().Perm(); perm&0o022 != 0 {
			return fmt.Errorf("%s has mode %04o, which lets others than root write to it", part, perm)
		}
	}
	return nil
}

// prefixes are path and the directories above it, from the root down.
func prefixes(path string) []string {
	var out []string
	for p := path; ; p = filepath.Dir(p) {
		out = append([]string{p}, out...)
		if p == filepath.Dir(p) {
			return out
		}
	}
}
