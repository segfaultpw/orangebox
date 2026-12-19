package seal

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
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
	if len(data) != keyFileSize {
		return State{}, fmt.Errorf("key file %s has %d bytes, want %d", path, len(data), keyFileSize)
	}
	if !bytes.HasPrefix(data, []byte(magic)) {
		return State{}, fmt.Errorf("key file %s has a bad magic number", path)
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
	buf := make([]byte, keyFileSize)
	copy(buf, magic)
	binary.BigEndian.PutUint64(buf[len(magic):], s.Seq)
	copy(buf[len(magic)+8:], s.Key[:])

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE, 0o600) //nolint:gosec // path comes from daemon configuration
	if err != nil {
		return fmt.Errorf("open key file: %w", err)
	}
	if _, err := f.WriteAt(buf, 0); err != nil {
		_ = f.Close()
		return fmt.Errorf("write key file: %w", err)
	}
	if fi, err := f.Stat(); err == nil && fi.Size() > int64(keyFileSize) {
		if err := f.Truncate(int64(keyFileSize)); err != nil {
			_ = f.Close()
			return fmt.Errorf("trim key file: %w", err)
		}
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("sync key file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close key file: %w", err)
	}
	return nil
}
