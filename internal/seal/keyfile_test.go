package seal

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "seal.key")
	want := State{Seq: 0x0102030405060708, Key: fixedKey(0xAB)}
	if err := SaveState(path, want); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() != 44 {
		t.Fatalf("size = %d, want 44", fi.Size())
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o, want 600", fi.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(raw, []byte("OBX1")) {
		t.Fatalf("missing magic, got %q", raw[:4])
	}
	if !bytes.Equal(raw[4:12], []byte{1, 2, 3, 4, 5, 6, 7, 8}) {
		t.Fatalf("seq is not big-endian: %x", raw[4:12])
	}
	got, err := LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("round trip = %+v, want %+v", got, want)
	}
}

func TestLoadMissingReturnsErrNoKey(t *testing.T) {
	_, err := LoadState(filepath.Join(t.TempDir(), "absent.key"))
	if !errors.Is(err, ErrNoKey) {
		t.Fatalf("err = %v, want ErrNoKey", err)
	}
}

func TestLoadRejectsBadMagicOrLength(t *testing.T) {
	good := make([]byte, 44)
	copy(good, "OBX1")
	badMagic := append([]byte(nil), good...)
	badMagic[0] = 'X'
	cases := map[string][]byte{
		"bad magic": badMagic,
		"short":     good[:43],
		"long":      append(append([]byte(nil), good...), 0),
		"empty":     {},
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "seal.key")
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := LoadState(path)
			if err == nil {
				t.Fatal("expected an error")
			}
			if errors.Is(err, ErrNoKey) {
				t.Fatal("a corrupt file must not be reported as a missing key")
			}
		})
	}
}

func TestSaveOverwritesInPlace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "seal.key")
	if err := SaveState(path, State{Seq: 1, Key: fixedKey(1)}); err != nil {
		t.Fatal(err)
	}
	before := inode(t, path)
	if err := SaveState(path, State{Seq: 2, Key: fixedKey(2)}); err != nil {
		t.Fatal(err)
	}
	if after := inode(t, path); after != before {
		t.Fatalf("inode changed from %d to %d", before, after)
	}
	got, err := LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := (State{Seq: 2, Key: fixedKey(2)}); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	oldKey := fixedKey(1)
	if bytes.Contains(raw, oldKey[:]) {
		t.Fatal("old key bytes are still present in the file")
	}
	if len(raw) != 44 {
		t.Fatalf("size = %d, want 44", len(raw))
	}
}

func TestSaveRepairsShortExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "seal.key")
	if err := os.WriteFile(path, []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SaveState(path, State{Seq: 3, Key: fixedKey(3)}); err != nil {
		t.Fatal(err)
	}
	got, err := LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := (State{Seq: 3, Key: fixedKey(3)}); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestSaveTrimsOversizedExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "seal.key")
	if err := os.WriteFile(path, bytes.Repeat([]byte{'z'}, 100), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := SaveState(path, State{Seq: 4, Key: fixedKey(4)}); err != nil {
		t.Fatal(err)
	}
	got, err := LoadState(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := (State{Seq: 4, Key: fixedKey(4)}); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestSaveRepairsLooseModeOfExistingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "seal.key")
	if err := os.WriteFile(path, make([]byte, 44), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := SaveState(path, State{Seq: 5, Key: fixedKey(5)}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o, want 600", fi.Mode().Perm())
	}
}

func TestSaveCreatesExactModeDespiteUmask(t *testing.T) {
	path := filepath.Join(t.TempDir(), "seal.key")
	old := syscall.Umask(0o277)
	err := SaveState(path, State{Seq: 6, Key: fixedKey(6)})
	syscall.Umask(old)
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o, want 600", fi.Mode().Perm())
	}
}

func TestWriteStateOverwritesOpenFileInPlace(t *testing.T) {
	path := filepath.Join(t.TempDir(), "seal.key")
	if err := SaveState(path, State{Seq: 1, Key: fixedKey(1)}); err != nil {
		t.Fatal(err)
	}
	before := inode(t, path)
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	for seq := uint64(2); seq <= 3; seq++ {
		want := State{Seq: seq, Key: fixedKey(byte(seq))}
		if err := WriteState(f, want); err != nil {
			t.Fatal(err)
		}
		got, err := LoadState(path)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("got %+v, want %+v", got, want)
		}
	}
	if after := inode(t, path); after != before {
		t.Fatalf("inode changed from %d to %d", before, after)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) != 44 {
		t.Fatalf("size = %d, want 44", len(raw))
	}
	k2 := fixedKey(2)
	if bytes.Contains(raw, k2[:]) {
		t.Fatal("previous key bytes are still present in the file")
	}
}

func TestWriteStateFailsOnReadOnlyHandle(t *testing.T) {
	path := filepath.Join(t.TempDir(), "seal.key")
	if err := SaveState(path, State{Seq: 1, Key: fixedKey(1)}); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := WriteState(f, State{Seq: 2}); err == nil {
		t.Fatal("expected an error")
	}
}

func TestSaveFailsWhenDirectoryMissing(t *testing.T) {
	err := SaveState(filepath.Join(t.TempDir(), "nope", "seal.key"), State{})
	if err == nil {
		t.Fatal("expected an error")
	}
}

func TestLoadFailsOnUnreadablePath(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadState(dir); err == nil || errors.Is(err, ErrNoKey) {
		t.Fatalf("err = %v, want a read error", err)
	}
}

func inode(t *testing.T, path string) uint64 {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("no stat_t available")
	}
	return st.Ino
}

// TestReadStateReadsAnOpenFile: a key file that is already open is read
// through its descriptor, whatever has become of its name.
func TestReadStateReadsAnOpenFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "seal.key")
	want := State{Seq: 7, Key: Key{1, 2, 3}}
	if err := SaveState(path, want); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	if err := os.Rename(path, path+".moved"); err != nil {
		t.Fatal(err)
	}
	got, err := ReadState(f)
	if err != nil || got != want {
		t.Fatalf("ReadState = %+v %v, want %+v", got, err, want)
	}
	// It reads the file from its start, wherever the descriptor stands.
	if got, err = ReadState(f); err != nil || got != want {
		t.Fatalf("second ReadState = %+v %v", got, err)
	}
}

// TestReadStateRejectsWhatIsNotAKeyFile: the checks are those of LoadState.
func TestReadStateRejectsWhatIsNotAKeyFile(t *testing.T) {
	for name, data := range map[string][]byte{
		"short":     []byte("OBX1"),
		"long":      bytes.Repeat([]byte{1}, keyFileSize+1),
		"bad magic": bytes.Repeat([]byte{1}, keyFileSize),
		"empty":     nil,
	} {
		path := filepath.Join(t.TempDir(), "k")
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ReadState(f); err == nil {
			t.Errorf("%s: read as a key file", name)
		}
		_ = f.Close()
	}
}
