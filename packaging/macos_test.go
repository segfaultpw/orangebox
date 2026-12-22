package packaging

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// settingsOf returns the commented-out settings of a configuration file in
// their order, as key and value; a table header is a key without a value.
func settingsOf(t *testing.T, name string) [][2]string {
	t.Helper()
	var out [][2]string
	for line := range strings.Lines(string(readFile(t, name))) {
		m := settingLine.FindStringSubmatch(strings.TrimRight(line, "\n"))
		if m == nil {
			continue
		}
		k, v, _ := strings.Cut(m[1], " = ")
		out = append(out, [2]string{k, v})
	}
	return out
}

// TestMacConfigDiffersFromLinuxOnlyInPaths: the two default configurations
// document the same settings with the same defaults; only where things
// live differs.
func TestMacConfigDiffersFromLinuxOnlyInPaths(t *testing.T) {
	linux, mac := settingsOf(t, "config.toml"), settingsOf(t, "macos/config.toml")
	if len(linux) == 0 || len(linux) != len(mac) {
		t.Fatalf("%d settings on Linux, %d on macOS", len(linux), len(mac))
	}
	paths := map[string]string{
		"state_dir":             `"/var/db/orangebox"`,
		"run_dir":               `"/opt/orangebox/run"`,
		"managed_settings_path": `"/Library/Application Support/ClaudeCode/managed-settings.d/50-orangebox.json"`,
	}
	var seen []string
	for i := range linux {
		if linux[i][0] != mac[i][0] {
			t.Fatalf("setting %d is %s on Linux and %s on macOS", i, linux[i][0], mac[i][0])
		}
		want, isPath := paths[mac[i][0]]
		if !isPath {
			want = linux[i][1]
		} else {
			seen = append(seen, mac[i][0])
		}
		if mac[i][1] != want {
			t.Errorf("%s = %s on macOS, want %s", mac[i][0], mac[i][1], want)
		}
	}
	if slices.Sort(seen); len(seen) != len(paths) {
		t.Fatalf("the macOS configuration sets only %v of its own paths", seen)
	}
	text := string(readFile(t, "macos/config.toml"))
	for _, linuxOnly := range []string{"systemd", "systemctl", "/var/lib/orangebox", "/run/orangebox", "/etc/claude-code"} {
		if strings.Contains(text, linuxOnly) {
			t.Errorf("the macOS configuration mentions %s", linuxOnly)
		}
	}
}

// plist reads a property list of the XML kind into Go values: a dict as a
// map, an array as a slice, a string, an integer and a boolean as
// themselves.
func plist(t *testing.T, name string) map[string]any {
	t.Helper()
	dec := xml.NewDecoder(bytes.NewReader(readFile(t, name)))
	var value func() (any, bool)
	value = func() (any, bool) {
		for {
			tok, err := dec.Token()
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			switch el := tok.(type) {
			case xml.EndElement:
				return nil, false
			case xml.StartElement:
				switch el.Name.Local {
				case "dict":
					m := map[string]any{}
					for {
						k, ok := value()
						if !ok {
							return m, true
						}
						v, ok := value()
						if !ok {
							t.Fatalf("%s: key %v has no value", name, k)
						}
						m[k.(string)] = v
					}
				case "array":
					var list []any
					for {
						v, ok := value()
						if !ok {
							return list, true
						}
						list = append(list, v)
					}
				case "true", "false":
					if err := dec.Skip(); err != nil {
						t.Fatal(err)
					}
					return el.Name.Local == "true", true
				default:
					var text string
					if err := dec.DecodeElement(&text, &el); err != nil {
						t.Fatalf("%s: %v", name, err)
					}
					if el.Name.Local == "integer" {
						n, err := strconv.Atoi(text)
						if err != nil {
							t.Fatalf("%s: integer %q", name, text)
						}
						return n, true
					}
					return text, true
				}
			}
		}
	}
	for {
		tok, err := dec.Token()
		if err != nil {
			t.Fatalf("%s: no plist element: %v", name, err)
		}
		if el, ok := tok.(xml.StartElement); ok && el.Name.Local == "plist" {
			v, _ := value()
			m, ok := v.(map[string]any)
			if !ok {
				t.Fatalf("%s: the plist is not a dict", name)
			}
			return m
		}
	}
}

// TestLaunchdPlistsDeclareWhatTheDaemonNeeds pins the settings of the two
// launchd jobs that the recorder depends on: who the daemon runs as, that
// it is kept running only once init made the key, and that the notifier
// belongs to the graphical session and is not restarted in a tight loop.
func TestLaunchdPlistsDeclareWhatTheDaemonNeeds(t *testing.T) {
	d := plist(t, "macos/pw.segfault.orangeboxd.plist")
	wantDaemon := map[string]any{
		"Label":            "pw.segfault.orangeboxd",
		"ProgramArguments": []any{"/opt/orangebox/bin/orangeboxd"},
		"UserName":         "_orangebox",
		"GroupName":        "_orangebox",
		// 027: group orangebox reads the log, nobody else does.
		"Umask":     23,
		"KeepAlive": map[string]any{"PathState": map[string]any{"/var/db/orangebox/seal.key": true}},
		// The modes of the systemd sockets, 0666 and 0660.
		"Sockets": map[string]any{
			"ingest": map[string]any{"SockPathName": "/opt/orangebox/run/ingest.sock", "SockPathMode": 0o666},
			"alerts": map[string]any{"SockPathName": "/opt/orangebox/run/alerts.sock", "SockPathMode": 0o660},
		},
		"SoftResourceLimits": map[string]any{"NumberOfFiles": 16384},
		"HardResourceLimits": map[string]any{"NumberOfFiles": 16384},
		"StandardErrorPath":  "/var/log/orangeboxd.log",
		"ProcessType":        "Interactive",
	}
	if !reflect.DeepEqual(d, wantDaemon) {
		t.Errorf("daemon job\n%#v\nwant\n%#v", d, wantDaemon)
	}
	n := plist(t, "macos/pw.segfault.orangebox.notify.plist")
	wantNotify := map[string]any{
		"Label":                  "pw.segfault.orangebox.notify",
		"ProgramArguments":       []any{"/opt/orangebox/bin/orangebox", "notify"},
		"LimitLoadToSessionType": "Aqua",
		"RunAtLoad":              true,
		"KeepAlive":              map[string]any{"SuccessfulExit": false},
		"ThrottleInterval":       30,
	}
	if !reflect.DeepEqual(n, wantNotify) {
		t.Errorf("notifier job\n%#v\nwant\n%#v", n, wantNotify)
	}
}

// macInstalled are the files make install creates on macOS, relative to
// DESTDIR, with the file in packaging/ each must equal; the Claude Code
// hooks are checked apart, because their program path is rewritten.
var macInstalled = []installed{
	{"opt/orangebox/bin/orangebox", 0o755, "bin:orangebox"},
	{"opt/orangebox/bin/orangeboxd", 0o755, "bin:orangeboxd"},
	{"etc/orangebox/config.toml", 0o644, "macos/config.toml"},
	{"Library/LaunchDaemons/pw.segfault.orangeboxd.plist", 0o644, "macos/pw.segfault.orangeboxd.plist"},
	{"Library/LaunchAgents/pw.segfault.orangebox.notify.plist", 0o644, "macos/pw.segfault.orangebox.notify.plist"},
	{"etc/paths.d/orangebox", 0o644, "macos/paths.d-orangebox"},
}

const macHooks = "Library/Application Support/ClaudeCode/managed-settings.d/50-orangebox.json"

// macMake runs a target of the Makefile as it runs on macOS, on any system.
func macMake(t *testing.T, args ...string) string {
	t.Helper()
	return runMake(t, append(args, "UNAME_S=Darwin")...)
}

func TestMacInstallIntoDestdir(t *testing.T) {
	bin := buildBinaries(t)
	dest := t.TempDir()
	out := macMake(t, "install", "DESTDIR="+dest, "BINARIES_DIR="+bin)

	wantFiles := []string{macHooks}
	for _, f := range macInstalled {
		wantFiles = append(wantFiles, f.path)
		got := filepath.Join(dest, f.path)
		checkMode(t, got, f.mode)
		want := f.src
		if name, isBin := strings.CutPrefix(f.src, "bin:"); isBin {
			want = filepath.Join(bin, name)
		}
		if !bytes.Equal(readFile(t, got), readFile(t, want)) {
			t.Errorf("%s differs from %s", f.path, want)
		}
	}
	slices.Sort(wantFiles)
	if got := regularFiles(t, dest); !slices.Equal(got, wantFiles) {
		t.Errorf("installed files\n%v\nwant\n%v", got, wantFiles)
	}
	// A path with a space in it reached every command whole.
	if _, err := os.Stat(filepath.Join(dest, "Library/Application")); err == nil {
		t.Error("the install split a path at its space")
	}
	for _, d := range []string{"opt/orangebox", "opt/orangebox/bin", "etc/orangebox", "etc/orangebox/rules.d",
		"Library/Application Support/ClaudeCode", "Library/Application Support/ClaudeCode/managed-settings.d"} {
		checkMode(t, filepath.Join(dest, d), fs.ModeDir|0o755)
	}
	// The state and socket directories belong to the daemon's account,
	// which a staged install cannot give them, so it does not make them.
	for _, d := range []string{"var/db/orangebox", "opt/orangebox/run"} {
		if _, err := os.Stat(filepath.Join(dest, d)); err == nil {
			t.Errorf("a staged install created %s", d)
		}
	}
	checkMode(t, filepath.Join(dest, macHooks), 0o644)
	hooks := string(readFile(t, filepath.Join(dest, macHooks)))
	linux := string(readFile(t, "claude-code/50-orangebox.json"))
	if want := strings.ReplaceAll(linux, "/usr/bin/orangebox", "/opt/orangebox/bin/orangebox"); hooks != want || strings.Contains(hooks, "/usr/bin") {
		t.Errorf("the Claude Code hooks do not run /opt/orangebox/bin/orangebox throughout:\n%s", hooks)
	}
	if strings.Contains(out, "orangebox init") || strings.Contains(out, "dscl") {
		t.Errorf("a staged install acted on the running system:\n%s", out)
	}
	if got := strings.TrimSpace(string(readFile(t, "macos/paths.d-orangebox"))); got != "/opt/orangebox/bin" {
		t.Errorf("paths.d entry %q", got)
	}
}

// TestMacInstallTwiceKeepsAModifiedConfig: a second install is the first
// one again, except that it leaves a configuration someone changed.
func TestMacInstallTwiceKeepsAModifiedConfig(t *testing.T) {
	bin := buildBinaries(t)
	dest := t.TempDir()
	macMake(t, "install", "DESTDIR="+dest, "BINARIES_DIR="+bin)
	before := regularFiles(t, dest)
	conf := filepath.Join(dest, "etc/orangebox/config.toml")
	const local = "retention_days = 30\n"
	writeFile(t, conf, local)
	out := macMake(t, "install", "DESTDIR="+dest, "BINARIES_DIR="+bin)
	if got := string(readFile(t, conf)); got != local || !strings.Contains(out, "keeping the modified "+conf) {
		t.Errorf("the second install did not keep the modified configuration (%q):\n%s", got, out)
	}
	if after := regularFiles(t, dest); !slices.Equal(before, after) {
		t.Errorf("files after a second install\n%v\nwant\n%v", after, before)
	}
}

func TestMacInstallRefusesMissingBinaries(t *testing.T) {
	dest := t.TempDir()
	out, err := makeCmd(t, "install", "UNAME_S=Darwin", "DESTDIR="+dest, "BINARIES_DIR="+t.TempDir()).CombinedOutput()
	if err == nil || !strings.Contains(string(out), "make build") {
		t.Fatalf("make install without built binaries: %v\n%s", err, out)
	}
	if files := regularFiles(t, dest); len(files) != 0 {
		t.Errorf("a failed install left files: %v", files)
	}
}

// TestMacUninstallRemovesWhatInstallPut: uninstall leaves the log, rules
// someone wrote and a changed configuration, and says what it left.
func TestMacUninstallRemovesWhatInstallPut(t *testing.T) {
	bin := buildBinaries(t)

	t.Run("pristine", func(t *testing.T) {
		dest := t.TempDir()
		macMake(t, "install", "DESTDIR="+dest, "BINARIES_DIR="+bin)
		writeFile(t, filepath.Join(dest, "var/db/orangebox/seal.key"), "key")
		out := macMake(t, "uninstall", "DESTDIR="+dest)
		if got := regularFiles(t, dest); !slices.Equal(got, []string{"var/db/orangebox/seal.key"}) {
			t.Errorf("files left after uninstall = %v, want only the state directory", got)
		}
		for _, d := range []string{"opt/orangebox", "etc/orangebox", "Library/Application Support/ClaudeCode"} {
			if _, err := os.Stat(filepath.Join(dest, d)); err == nil {
				t.Errorf("%s left after uninstall", d)
			}
		}
		// Directories of the system that install found are not its to remove.
		for _, d := range []string{"Library/LaunchDaemons", "Library/LaunchAgents", "etc/paths.d", "Library/Application Support"} {
			if _, err := os.Stat(filepath.Join(dest, d)); err != nil {
				t.Errorf("uninstall removed %s", d)
			}
		}
		for _, want := range []string{"/var/db/orangebox", "_orangebox", "dscl . -delete /Users/_orangebox"} {
			if !strings.Contains(out, want) {
				t.Errorf("uninstall does not mention %q:\n%s", want, out)
			}
		}
		if strings.Contains(out, "launchctl") {
			t.Errorf("a staged uninstall acted on the running system:\n%s", out)
		}
	})

	t.Run("modified", func(t *testing.T) {
		dest := t.TempDir()
		macMake(t, "install", "DESTDIR="+dest, "BINARIES_DIR="+bin)
		conf := filepath.Join(dest, "etc/orangebox/config.toml")
		writeFile(t, conf, "retention_days = 30\n")
		writeFile(t, filepath.Join(dest, "etc/orangebox/rules.d/local.toml"), "")
		// Another tool's managed settings beside ours stay, with their
		// directory.
		other := "Library/Application Support/ClaudeCode/managed-settings.d/10-company.json"
		writeFile(t, filepath.Join(dest, other), "{}\n")
		out := macMake(t, "uninstall", "DESTDIR="+dest)
		want := []string{other, "etc/orangebox/config.toml", "etc/orangebox/rules.d/local.toml"}
		if got := regularFiles(t, dest); !slices.Equal(got, want) {
			t.Errorf("files left after uninstall = %v, want %v", got, want)
		}
		if !strings.Contains(out, "keeping the modified "+conf) {
			t.Errorf("uninstall did not say it kept the modified config:\n%s", out)
		}
	})
}

// TestMacInstallNeedsNoGo: as on Linux, install and uninstall run as root
// and must not run go.
func TestMacInstallNeedsNoGo(t *testing.T) {
	bin := buildBinaries(t)
	shims := t.TempDir()
	ran := filepath.Join(t.TempDir(), "go-ran")
	writeFile(t, filepath.Join(shims, "go"), "#!/bin/sh\necho \"$@\" >> "+ran+"\nexit 1\n")
	if err := os.Chmod(filepath.Join(shims, "go"), 0o755); err != nil {
		t.Fatal(err)
	}
	dest := t.TempDir()
	for _, target := range []string{"install", "uninstall"} {
		cmd := makeCmd(t, target, "UNAME_S=Darwin", "DESTDIR="+dest, "BINARIES_DIR="+bin)
		cmd.Env = append(withoutPath(os.Environ()), "PATH="+shims+string(os.PathListSeparator)+os.Getenv("PATH"))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("make %s: %v\n%s", target, err, out)
		}
	}
	if data, err := os.ReadFile(ran); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("make install or uninstall ran go: %q %v", data, err)
	}
}

// fakeDscl writes a dscl that answers -read and -list from the given
// users and ids and records every call, and returns the script's path and
// the file of its record.
func fakeDscl(t *testing.T, users map[string]int, groups map[string]int) (script, calls string) {
	t.Helper()
	dir := t.TempDir()
	calls = filepath.Join(dir, "calls")
	var sb strings.Builder
	sb.WriteString("#!/bin/sh\necho \"$*\" >> " + calls + "\ncase \"$2 $3 $4\" in\n")
	list := func(kind, key string, ids map[string]int) {
		sb.WriteString("\"-list /" + kind + " " + key + "\")\n")
		for name, id := range ids {
			sb.WriteString("  echo \"" + name + "  " + strconv.Itoa(id) + "\"\n")
		}
		sb.WriteString("  exit 0;;\n")
	}
	list("Users", "UniqueID", users)
	list("Groups", "PrimaryGroupID", groups)
	for name := range users {
		sb.WriteString("\"-read /Users/" + name + " \") exit 0;;\n")
	}
	for name := range groups {
		sb.WriteString("\"-read /Groups/" + name + " \") exit 0;;\n")
	}
	sb.WriteString("\"-read \"*) exit 56;;\nesac\nexit 0\n")
	script = filepath.Join(dir, "dscl")
	writeFile(t, script, sb.String())
	if err := os.Chmod(script, 0o755); err != nil {
		t.Fatal(err)
	}
	return script, calls
}

func runAccountScript(t *testing.T, dscl string) string {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "/bin/sh", "macos/create-account.sh")
	// The script asks id who runs it; this one says root.
	id := filepath.Join(t.TempDir(), "id")
	writeFile(t, id, "#!/bin/sh\necho 0\n")
	if err := os.Chmod(id, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd.Env = append(os.Environ(), "DSCL="+dscl, "ID="+id)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("create-account.sh: %v\n%s", err, out)
	}
	return string(out)
}

// TestCreateAccountScript: the daemon's account is created once, hidden
// and without a shell, on the lowest free id from 300 that is free both as
// a user id and as a group id.
func TestCreateAccountScript(t *testing.T) {
	dscl, calls := fakeDscl(t, map[string]int{"root": 0, "_www": 70, "_a": 300, "dev": 501}, map[string]int{"wheel": 0, "_b": 301, "staff": 20})
	out := runAccountScript(t, dscl)
	if !strings.Contains(out, "created the account _orangebox with id 302") {
		t.Errorf("output %q", out)
	}
	got := string(readFile(t, calls))
	for _, want := range []string{
		". -create /Groups/_orangebox\n",
		". -create /Groups/_orangebox PrimaryGroupID 302\n",
		". -create /Groups/_orangebox Password *\n",
		". -create /Users/_orangebox\n",
		". -create /Users/_orangebox UniqueID 302\n",
		". -create /Users/_orangebox PrimaryGroupID 302\n",
		". -create /Users/_orangebox UserShell /usr/bin/false\n",
		". -create /Users/_orangebox NFSHomeDirectory /var/empty\n",
		". -create /Users/_orangebox RealName orangebox audit trail daemon\n",
		". -create /Users/_orangebox Password *\n",
		". -create /Users/_orangebox IsHidden 1\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("dscl was not called with %q:\n%s", want, got)
		}
	}
	if g, u := strings.Index(got, "-create /Groups/_orangebox"), strings.Index(got, "-create /Users/_orangebox"); g < 0 || u < g {
		t.Errorf("the group must exist before the user that names it:\n%s", got)
	}

	// An account that is there is left as it is.
	dscl, calls = fakeDscl(t, map[string]int{"_orangebox": 302}, map[string]int{"_orangebox": 302})
	out = runAccountScript(t, dscl)
	if got := string(readFile(t, calls)); strings.Contains(got, "-create") || !strings.Contains(out, "already exists") {
		t.Errorf("an existing account: output %q, calls:\n%s", out, got)
	}

	// A group without its user, as an interrupted run leaves, is taken up:
	// only the user is created, on the group's id.
	dscl, calls = fakeDscl(t, map[string]int{}, map[string]int{"_orangebox": 310})
	runAccountScript(t, dscl)
	got = string(readFile(t, calls))
	if strings.Contains(got, "-create /Groups/_orangebox") || !strings.Contains(got, ". -create /Users/_orangebox PrimaryGroupID 310\n") ||
		!strings.Contains(got, ". -create /Users/_orangebox UniqueID 310\n") {
		t.Errorf("a group left by an interrupted run is not taken up:\n%s", got)
	}
}

// TestCreateAccountScriptNeedsRoot: the script refuses to run as anyone
// but root, before it calls dscl.
func TestCreateAccountScriptNeedsRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root")
	}
	dscl, calls := fakeDscl(t, nil, nil)
	cmd := exec.CommandContext(t.Context(), "/bin/sh", "macos/create-account.sh")
	cmd.Env = append(os.Environ(), "DSCL="+dscl)
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "must run as root") {
		t.Fatalf("as a user: %v\n%s", err, out)
	}
	if _, err := os.Stat(calls); err == nil {
		t.Fatalf("dscl was called: %s", readFile(t, calls))
	}
}

// TestBuildSignsOnMacOS: make build signs both programs with the hardened
// runtime on macOS, so that the loader ignores DYLD_INSERT_LIBRARIES from
// the environment the hook runs in, and does not look for codesign
// anywhere else.
func TestBuildSignsOnMacOS(t *testing.T) {
	makefile := string(readFile(t, "../Makefile"))
	if !strings.Contains(makefile, "/usr/bin/codesign -s - -o runtime -f bin/orangebox bin/orangeboxd") {
		t.Fatal("make build does not sign the programs with the hardened runtime")
	}
	out := runMake(t, "-n", "build", "UNAME_S=Linux")
	if strings.Contains(out, "codesign") {
		t.Errorf("make build would run codesign on Linux:\n%s", out)
	}
	if out = runMake(t, "-n", "build", "UNAME_S=Darwin"); !strings.Contains(out, "/usr/bin/codesign -s - -o runtime -f bin/orangebox bin/orangeboxd") {
		t.Errorf("make build would not sign on macOS:\n%s", out)
	}
}

// TestMacInstallOnTheRunningSystem reads what make install would run on a
// Mac itself, without running it: the part a staged install leaves out.
func TestMacInstallOnTheRunningSystem(t *testing.T) {
	out := runMake(t, "-n", "install", "UNAME_S=Darwin", "BINARIES_DIR="+buildBinaries(t))
	// Owners are set on what install put there and on nothing else: other
	// tools keep their own files in Claude Code's directory.
	if strings.Contains(out, "chown -R") {
		t.Errorf("install changes owners recursively:\n%s", out)
	}
	for _, want := range []string{
		`"/opt/orangebox/bin/orangebox"`, `"/opt/orangebox/bin/orangeboxd"`, `"/etc/orangebox/config.toml"`,
		`"/Library/Application Support/ClaudeCode/managed-settings.d/50-orangebox.json"`,
	} {
		if !strings.Contains(chownLines(out), want) {
			t.Errorf("install does not give %s to root:\n%s", want, chownLines(out))
		}
	}
	// With a key in place there is a log, and init will not run again: a
	// reinstall, or an install after an uninstall, must start the daemon
	// itself, on the new program and job.
	for _, want := range []string{
		`if [ -e "/var/db/orangebox/seal.key" ]`,
		`/bin/launchctl bootout "system/pw.segfault.orangeboxd"`,
		`/bin/launchctl bootstrap system "/Library/LaunchDaemons/pw.segfault.orangeboxd.plist"`,
		`orangeboxd was restarted`,
		// Without a key the job must not come up at a boot before init: its
		// sockets would have every hook wait for a daemon that cannot run.
		`/bin/launchctl disable "system/pw.segfault.orangeboxd"`,
		`Run "sudo /opt/orangebox/bin/orangebox init" to finish setup.`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("install on the running system lacks %q:\n%s", want, out)
		}
	}
}

// chownLines are the lines of a recipe's text from a chown up to the end
// of its command.
func chownLines(recipe string) string {
	var sb strings.Builder
	in := false
	for line := range strings.Lines(recipe) {
		if strings.Contains(line, "chown ") {
			in = true
		}
		if in {
			sb.WriteString(line)
			in = strings.HasSuffix(strings.TrimRight(line, "\n"), `\`)
		}
	}
	return sb.String()
}
