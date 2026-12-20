package store

import (
	"os"
	"time"
)

// These give the external tests, which need the verify package and so
// cannot be in this one, the seams of this package.

func SetRekeyStep(fn func(step int) error) { rekeyStep = fn }

func SetProcessUID(fn func() int) { processUID = fn }

func SetNextKeyOpenHook(fn func()) { nextKeyOpenHook = fn }

func SetDatasync(s *Store, fn func(*os.File) error) { s.datasync = fn }

func SetMono(s *Store, fn func() time.Time) { s.mono = fn }

// Crash closes the files of s without syncing or finishing anything, as a
// crash leaves them.
func Crash(s *Store) {
	s.closeFiles()
	s.closed = true
}
