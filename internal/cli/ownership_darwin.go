package cli

import (
	"io/fs"
	"os"
	"path/filepath"
)

// hostFiles is the file system of this machine.
type hostFiles struct{}

func (hostFiles) Lstat(path string) (fs.FileInfo, error)   { return os.Lstat(path) }
func (hostFiles) EvalSymlinks(path string) (string, error) { return filepath.EvalSymlinks(path) }
