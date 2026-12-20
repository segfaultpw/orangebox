package cli

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/segfaultpw/orangebox/internal/daemon"
	"github.com/segfaultpw/orangebox/internal/seal"
	"github.com/segfaultpw/orangebox/internal/store"
)

// victimFile is a file outside the state directory that a link planted by
// the daemon's account points at. Root must never write, chmod or chown it.
type victimFile struct {
	t    *testing.T
	path string
}

const victimText = "root must not touch this file\n"

func newVictim(t *testing.T) victimFile {
	t.Helper()
	v := victimFile{t: t, path: filepath.Join(t.TempDir(), "victim")}
	if err := os.WriteFile(v.path, []byte(victimText), 0o644); err != nil { //nolint:gosec // the test checks this mode stays
		t.Fatal(err)
	}
	return v
}

func (v victimFile) assertUntouched() {
	v.t.Helper()
	fi, err := os.Stat(v.path)
	if err != nil {
		v.t.Fatal(err)
	}
	data, err := os.ReadFile(v.path)
	if err != nil {
		v.t.Fatal(err)
	}
	if string(data) != victimText || fi.Size() != int64(len(victimText)) || fi.Mode().Perm() != 0o644 {
		v.t.Fatalf("the victim changed: %q, %d bytes, mode %v", data, fi.Size(), fi.Mode().Perm())
	}
}

// plantLink replaces the entry name in dir with a link to target, the way
// a hostile owner of dir would: atomically, by renaming a link over it.
func plantLink(t *testing.T, dir, name, target string) {
	t.Helper()
	tmp := filepath.Join(dir, ".plant")
	if err := os.Symlink(target, tmp); err != nil {
		t.Error(err)
		return
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		t.Error(err)
	}
}

func setKeyFileStep(t *testing.T, fn func(step string)) {
	t.Helper()
	keyFileStep = fn
	t.Cleanup(func() { keyFileStep = nil })
}

func TestWriteKeyFileIgnoresALinkPlantedAtAnyStep(t *testing.T) {
	for _, step := range []string{"created", "written", "chmod", "chown"} {
		for _, how := range []string{"over the file", "after moving the file away"} {
			t.Run(step+" "+how, func(t *testing.T) {
				dir := filepath.Join(t.TempDir(), "state")
				if err := os.Mkdir(dir, 0o750); err != nil {
					t.Fatal(err)
				}
				victim := newVictim(t)
				d := openTestDir(t, dir)
				setKeyFileStep(t, func(s string) {
					if s != step {
						return
					}
					if how != "over the file" {
						if err := os.Rename(filepath.Join(dir, store.KeyFileName), filepath.Join(dir, "moved")); err != nil {
							t.Error(err)
						}
					}
					plantLink(t, dir, store.KeyFileName, victim.path)
				})
				k, err := seal.NewRoot()
				if err != nil {
					t.Fatal(err)
				}
				_, err = writeKeyFile(newFakeSystem(), d, store.KeyFileName, seal.State{Seq: 1, Key: k}, os.Getuid(), os.Getgid())
				if err == nil {
					t.Fatal("writeKeyFile succeeded although its file was replaced")
				}
				victim.assertUntouched()
				fi, lerr := os.Lstat(filepath.Join(dir, store.KeyFileName))
				if lerr != nil || fi.Mode()&fs.ModeSymlink == 0 {
					t.Fatalf("the planted link should be left as it is: %v %v", fi, lerr)
				}
			})
		}
	}
}

func TestInitFailsCleanlyWhenTheKeyFileIsSwapped(t *testing.T) {
	dir, cfg := initDir(t)
	victim := newVictim(t)
	setKeyFileStep(t, func(s string) {
		if s == "written" {
			plantLink(t, dir, store.KeyFileName, victim.path)
		}
	})
	code, out, errs := runAdmin(newFakeSystem(), initArgs(dir, cfg, "--no-systemd")...)
	if code != 1 || out != "" || !strings.HasPrefix(errs, "orangebox: cannot write the key file "+filepath.Join(dir, store.KeyFileName)+": ") ||
		recoveryCode.MatchString(errs) {
		t.Fatalf("init: %d %q %q", code, out, errs)
	}
	victim.assertUntouched()
}

func TestRekeyFailsCleanlyWhenThePendingKeyIsSwapped(t *testing.T) {
	r := newRekeyLog(t)
	victim := newVictim(t)
	setKeyFileStep(t, func(s string) {
		if s == "chmod" {
			plantLink(t, r.dir, daemon.RekeyPendingName, victim.path)
		}
	})
	sys := newFakeSystem()
	code, out, errs := runAdmin(sys, r.args()...)
	if code != 1 || out != "" || !strings.HasPrefix(errs, "orangebox: cannot write "+r.pending+": ") {
		t.Fatalf("rekey: %d %q %q", code, out, errs)
	}
	victim.assertUntouched()
	for _, c := range sys.recorded() {
		if strings.HasPrefix(c, "systemctl reload") {
			t.Fatalf("reload after the pending key was swapped: %v", sys.recorded())
		}
	}
}

func TestStateDirThatIsALinkIsRefused(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o750); err != nil {
		t.Fatal(err)
	}
	seedKey(t, real)
	link := filepath.Join(base, "state")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(base, "config.toml")
	if err := os.WriteFile(cfg, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := runAdmin(newFakeSystem(), "rekey", "--state-dir", link, "--config", cfg)
	want := "orangebox: cannot open the state directory: " + link + " is a symbolic link, not a directory\n"
	if code != 1 || out != "" || errs != want {
		t.Fatalf("rekey: %d %q %q, want %q", code, out, errs, want)
	}
	if present(filepath.Join(real, daemon.RekeyPendingName)) {
		t.Fatal("rekey wrote through the link")
	}
}

func TestRekeyLeavesAnyExistingPendingEntryAlone(t *testing.T) {
	kinds := map[string]func(t *testing.T, path string, victim victimFile){
		"regular file": func(t *testing.T, path string, _ victimFile) {
			if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"symlink": func(t *testing.T, path string, victim victimFile) {
			if err := os.Symlink(victim.path, path); err != nil {
				t.Fatal(err)
			}
		},
		"directory": func(t *testing.T, path string, _ victimFile) {
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"fifo": func(t *testing.T, path string, _ victimFile) {
			if err := syscall.Mkfifo(path, 0o600); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, make := range kinds {
		t.Run(name, func(t *testing.T) {
			r := newRekeyLog(t)
			victim := newVictim(t)
			make(t, r.pending, victim)
			before, err := os.Lstat(r.pending)
			if err != nil {
				t.Fatal(err)
			}
			sys := newFakeSystem()
			code, out, errs := runAdmin(sys, r.args()...)
			want := "orangebox: another rekey is in progress: " + r.pending + " exists. If no rekey is running, run rekey again in 30s: it then replaces the file\n"
			if code != 1 || out != "" || errs != want {
				t.Fatalf("rekey: %d %q %q", code, out, errs)
			}
			after, err := os.Lstat(r.pending)
			if err != nil || !os.SameFile(before, after) || after.Mode() != before.Mode() || after.Size() != before.Size() {
				t.Fatalf("the existing entry changed: %v %v", after, err)
			}
			if name == "regular file" {
				if data, err := os.ReadFile(r.pending); err != nil || !bytes.Equal(data, []byte("x")) {
					t.Fatalf("content %q %v", data, err)
				}
			}
			victim.assertUntouched()
			for _, c := range sys.recorded() {
				if strings.HasPrefix(c, "chown") || strings.HasPrefix(c, "systemctl reload") {
					t.Fatalf("call %q with an entry in the way", c)
				}
			}
		})
	}
}
