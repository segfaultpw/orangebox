package store

import (
	"os"
	"time"
)

// These give the external tests, which need the verify package and so
// cannot be in this one, the seams of this package.

func SetRekeyStep(fn func(step int) error) { rekeyStep = fn }

func SetRecoverFault(fn func() error) { recoverFault = fn }

func SetProcessUID(fn func() int) { processUID = fn }

func SetNextKeyOpenHook(fn func()) { nextKeyOpenHook = fn }

func SetSegmentOpenHook(fn func(name string)) { segmentOpenHook = fn }

// SetDisplaceRename replaces the rename that moves a squatter aside and
// returns a function that puts the real one back.
func SetDisplaceRename(fn func(root *os.Root, from, to string) error) (restore func()) {
	old := displaceRename
	displaceRename = fn
	return func() { displaceRename = old }
}

func SetDatasync(s *Store, fn func(*os.File) error) { s.datasync = fn }

func SetMono(s *Store, fn func() time.Time) { s.mono = fn }

// Crash closes the files of s without syncing or finishing anything, as a
// crash leaves them.
func Crash(s *Store) {
	s.closeFiles()
	s.closed = true
}

// DisplaceRename is the rename that moves a squatter aside.
func DisplaceRename(root *os.Root, from, to string) error { return displaceRename(root, from, to) }

// DefaultDisplaceRename is that rename as the package sets it.
var DefaultDisplaceRename = displaceRename
