package seal

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

const (
	magic       = "OBX1"
	keyFileSize = len(magic) + 8 + len(Key{})
)

// ErrNoKey is returned by LoadState when the key file does not exist.
var ErrNoKey = errors.New("seal key file not found")

// State is the ratchet position persisted between runs. Seq is the entry the
// key will sign next.
type State struct {
	Seq uint64
	Key Key
}

// LoadState reads and validates the key file at path.
func LoadState(path string) (State, error) {
	data, err := os.ReadFile(path) //nolint:gosec // path comes from daemon configuration
	if errors.Is(err, fs.ErrNotExist) {
		return State{}, ErrNoKey
	}
	if err != nil {
		return State{}, fmt.Errorf("read key file: %w", err)
	}
	return decodeState(path, data)
}

// ReadState reads and validates the key file f is open on, from its start
// and through the descriptor, so it reads that file whatever has become of
// its name.
func ReadState(f *os.File) (State, error) {
	// One byte more than a key file holds shows a file that is too long.
	data := make([]byte, keyFileSize+1)
	n, err := f.ReadAt(data, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return State{}, fmt.Errorf("read key file: %w", err)
	}
	return decodeState(f.Name(), data[:n])
}

func decodeState(name string, data []byte) (State, error) {
	if len(data) != keyFileSize {
		return State{}, fmt.Errorf("key file %s has %d bytes, want %d", name, len(data), keyFileSize)
	}
	if !bytes.HasPrefix(data, []byte(magic)) {
		return State{}, fmt.Errorf("key file %s has a bad magic number", name)
	}
	var s State
	s.Seq = binary.BigEndian.Uint64(data[len(magic) : len(magic)+8])
	copy(s.Key[:], data[len(magic)+8:])
	return s, nil
}

// SaveState persists s at path. An existing file is overwritten in place
// instead of replaced through a temporary file and rename, so the previous
// key bytes are not left behind in a second copy on disk.
func SaveState(path string, s State) error {
	buf := encodeState(s)
	created := true
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // path comes from daemon configuration
	if errors.Is(err, fs.ErrExist) {
		created = false
		f, err = os.OpenFile(path, os.O_WRONLY, 0) //nolint:gosec // path comes from daemon configuration
	}
	if err != nil {
		return fmt.Errorf("open key file: %w", err)
	}
	if err := writeSynced(f, buf); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close key file: %w", err)
	}
	if created {
		if err := syncDir(filepath.Dir(path)); err != nil {
			return err
		}
	}
	return nil
}

// WriteState overwrites the start of an open, valid key file with s, in place
// and without syncing, for callers that batch their syncs.
func WriteState(f *os.File, s State) error {
	if _, err := f.WriteAt(encodeState(s), 0); err != nil {
		return fmt.Errorf("write key file: %w", err)
	}
	return nil
}

func encodeState(s State) []byte {
	buf := make([]byte, keyFileSize)
	copy(buf, magic)
	binary.BigEndian.PutUint64(buf[len(magic):], s.Seq)
	copy(buf[len(magic)+8:], s.Key[:])
	return buf
}

func writeSynced(f *os.File, buf []byte) error {
	// The umask can narrow the mode on create, and an existing file may have
	// been loosened by hand, so the mode is set explicitly every time.
	if err := f.Chmod(0o600); err != nil {
		return fmt.Errorf("chmod key file: %w", err)
	}
	if _, err := f.WriteAt(buf, 0); err != nil {
		return fmt.Errorf("write key file: %w", err)
	}
	fi, err := f.Stat()
	if err != nil {
		return fmt.Errorf("stat key file: %w", err)
	}
	if fi.Size() > int64(len(buf)) {
		if err := f.Truncate(int64(len(buf))); err != nil {
			return fmt.Errorf("trim key file: %w", err)
		}
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync key file: %w", err)
	}
	return nil
}

// A new file's directory entry survives a power loss only once the directory
// itself is synced.
func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // directory of the configured key file
	if err != nil {
		return fmt.Errorf("open key directory: %w", err)
	}
	if err := d.Sync(); err != nil {
		_ = d.Close()
		return fmt.Errorf("sync key directory: %w", err)
	}
	if err := d.Close(); err != nil {
		return fmt.Errorf("close key directory: %w", err)
	}
	return nil
}
