// Package packaging checks the files that install orangebox on a system:
// the systemd units, the default configuration, the Claude Code managed
// settings drop-in and the Makefile install targets.
package packaging

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/BurntSushi/toml"

	"github.com/segfaultpw/orangebox/internal/config"
)

// hookEvents are the Claude Code events the spec registers the hook on.
var hookEvents = []string{
	"SessionStart", "SessionEnd", "UserPromptSubmit", "PreToolUse", "PreSkillShellCommand", "PostToolUse",
	"PostToolUseFailure", "PermissionRequest", "PermissionDenied", "SubagentStart",
	"SubagentStop", "ConfigChange", "Stop", "PreCompact",
}

// noMatcherEvents are the events Claude Code fires without a matcher; one
// set on them is ignored, so the drop-in leaves it out.
var noMatcherEvents = []string{"UserPromptSubmit", "Stop"}

const hookCommand = "/usr/bin/orangebox hook --harness claude-code"

var (
	systemUnits = []string{"orangeboxd.service", "orangeboxd.socket", "orangeboxd-alerts.socket"}
	userUnits   = []string{"orangebox-notify.service"}
)

type hookHandler struct {
	Type    string `json:"type"`
	Command string `json:"command"`
	Timeout int    `json:"timeout"`
}

type hookGroup struct {
	Matcher *string       `json:"matcher"`
	Hooks   []hookHandler `json:"hooks"`
}

func TestManagedSettingsIsValidAndCoversEveryEvent(t *testing.T) {
	data := readFile(t, "claude-code/50-orangebox.json")

	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		t.Fatalf("drop-in is not a JSON object: %v", err)
	}
	if _, ok := top["allowManagedHooksOnly"]; ok {
		t.Fatal("drop-in sets allowManagedHooksOnly, which would disable the user's own hooks")
	}
	if keys := mapKeys(top); !slices.Equal(keys, []string{"hooks"}) {
		t.Fatalf("top-level keys = %v, want only hooks", keys)
	}

	var settings struct {
		Hooks map[string][]hookGroup `json:"hooks"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	// Extra handler fields such as onFailure or async would change how the
	// hook runs or fails; it must run synchronously and fail open.
	dec.DisallowUnknownFields()
	if err := dec.Decode(&settings); err != nil {
		t.Fatalf("decode drop-in: %v", err)
	}

	want := slices.Clone(hookEvents)
	slices.Sort(want)
	if got := mapKeys(settings.Hooks); !slices.Equal(got, want) {
		t.Fatalf("registered events = %v, want %v", got, want)
	}
	for _, ev := range hookEvents {
		groups := settings.Hooks[ev]
		if len(groups) != 1 {
			t.Errorf("%s: %d matcher groups, want 1", ev, len(groups))
			continue
		}
		g := groups[0]
		switch {
		case slices.Contains(noMatcherEvents, ev) && g.Matcher != nil:
			t.Errorf("%s: matcher %q set on an event that takes none", ev, *g.Matcher)
		case !slices.Contains(noMatcherEvents, ev) && (g.Matcher == nil || *g.Matcher != "*"):
			t.Errorf("%s: matcher = %v, want \"*\"", ev, g.Matcher)
		}
		want := []hookHandler{{Type: "command", Command: hookCommand, Timeout: 2}}
		if !reflect.DeepEqual(g.Hooks, want) {
			t.Errorf("%s: handlers = %+v, want %+v", ev, g.Hooks, want)
		}
	}
}

func TestDefaultConfigLoadsToDefaults(t *testing.T) {
	cfg, sum, err := config.Load(defaultConfigFile)
	if err != nil {
		t.Fatalf("load packaged config: %v", err)
	}
	if sum == [32]byte{} {
		t.Fatalf("config.Load did not find packaging/%s", defaultConfigFile)
	}
	if !reflect.DeepEqual(cfg, config.Default()) {
		t.Fatalf("packaged config loads to\n%+v\nwant the defaults\n%+v", cfg, config.Default())
	}

	// Every key is shipped commented out with its default value, so the
	// file documents the defaults without pinning them across upgrades.
	// Uncommented, it must still load to the defaults and name every key.
	uncommented := uncommentSettings(readFile(t, defaultConfigFile))
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, uncommented, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, _, err = config.Load(path)
	if err != nil {
		t.Fatalf("load uncommented config: %v\n%s", err, uncommented)
	}
	if !reflect.DeepEqual(cfg, config.Default()) {
		t.Fatalf("uncommented config loads to\n%+v\nwant the defaults\n%+v", cfg, config.Default())
	}

	var shipped map[string]any
	if _, err := toml.Decode(string(uncommented), &shipped); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := toml.NewEncoder(&buf).Encode(config.Default()); err != nil {
		t.Fatal(err)
	}
	var all map[string]any
	if _, err := toml.Decode(buf.String(), &all); err != nil {
		t.Fatal(err)
	}
	if got, want := flatKeys("", shipped), flatKeys("", all); !slices.Equal(got, want) {
		t.Fatalf("commented settings name keys\n%v\nwant every config key\n%v", got, want)
	}
}

// settingLine matches a commented-out setting or table header, as opposed
// to a prose comment.
var settingLine = regexp.MustCompile(`^# ?([a-z_]+ = .+|\[[a-z_]+\])$`)

func uncommentSettings(data []byte) []byte {
	var out []string
	for line := range strings.Lines(string(data)) {
		line = strings.TrimRight(line, "\n")
		if m := settingLine.FindStringSubmatch(line); m != nil {
			line = m[1]
		}
		out = append(out, line)
	}
	return []byte(strings.Join(out, "\n") + "\n")
}

func flatKeys(prefix string, m map[string]any) []string {
	var keys []string
	for k, v := range m {
		if sub, ok := v.(map[string]any); ok {
			keys = append(keys, flatKeys(prefix+k+".", sub)...)
			continue
		}
		keys = append(keys, prefix+k)
	}
	slices.Sort(keys)
	return keys
}

func TestUnitsDeclareRequiredSettings(t *testing.T) {
	cases := map[string][]string{
		"systemd/orangeboxd.service": {
			"Requires=orangeboxd.socket orangeboxd-alerts.socket",
			"After=orangeboxd.socket orangeboxd-alerts.socket",
			"ConditionPathExists=/var/lib/orangebox/seal.key",
			"ExecStart=/usr/bin/orangeboxd",
			"ExecReload=/bin/kill -HUP $MAINPID",
			"Restart=always",
			"User=orangebox",
			"Group=orangebox",
			"StateDirectory=orangebox",
			"StateDirectoryMode=0750",
			"StartLimitIntervalSec=0",
			"RestartSec=1s",
			"OOMScoreAdjust=-900",
			"UMask=0027",
			"LimitNOFILE=16384",
			"ProtectSystem=strict",
			"ProtectHome=yes",
			"NoNewPrivileges=yes",
			"PrivateTmp=yes",
			"RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6",
		},
		"systemd/orangeboxd.socket": {
			"ConditionPathExists=/var/lib/orangebox/seal.key",
			"ListenStream=/run/orangebox/ingest.sock",
			"FileDescriptorName=ingest",
			"SocketMode=0666",
			"Service=orangeboxd.service",
			"WantedBy=sockets.target",
		},
		"systemd/orangeboxd-alerts.socket": {
			"ConditionPathExists=/var/lib/orangebox/seal.key",
			"ListenStream=/run/orangebox/alerts.sock",
			"FileDescriptorName=alerts",
			"SocketMode=0660",
			"SocketGroup=orangebox",
			"Service=orangeboxd.service",
			"WantedBy=sockets.target",
		},
		"systemd/orangebox-notify.service": {
			"ExecStart=/usr/bin/orangebox notify",
			"Restart=on-failure",
			"WantedBy=default.target",
		},
	}
	for file, want := range cases {
		lines := strings.Split(string(readFile(t, file)), "\n")
		for _, w := range want {
			if !slices.Contains(lines, w) {
				t.Errorf("%s: missing line %q", file, w)
			}
		}
		for _, l := range lines {
			if strings.HasPrefix(l, "PrivateNetwork=") {
				t.Errorf("%s: %q would cut the daemon off from the webhook and D-Bus", file, l)
			}
		}
	}
}

// verifyUnits runs systemd-analyze verify, with the extra arguments args
// and the environment variables env, on the unit files paths. problems are
// the lines of its output that are about them: those that name one of the
// files, its unit, or a binary under bin. The units pull in units of the
// machine, and verify reports what it finds wrong with those too, such as
// an option a newer systemd removed; those lines are others, and logged.
// A failing exit is a problem of its own when no line says what failed,
// so that it cannot pass unexplained.
func verifyUnits(t *testing.T, analyze, bin string, args, env, paths []string) (problems, others []string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), analyze, slices.Concat(args, []string{"verify", "--man=no"}, paths)...)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	var ee *exec.ExitError
	if err != nil && !errors.As(err, &ee) {
		t.Fatalf("run systemd-analyze: %v", err)
	}
	ours := func(line string) bool {
		if strings.Contains(line, bin+"/") {
			return true
		}
		for _, p := range paths {
			if strings.Contains(line, p) || strings.HasPrefix(line, filepath.Base(p)+":") {
				return true
			}
		}
		return false
	}
	for line := range strings.Lines(string(out)) {
		line = strings.TrimSpace(line)
		switch {
		case line == "":
		case ours(line):
			problems = append(problems, line)
		default:
			others = append(others, line)
		}
	}
	if len(others) > 0 {
		t.Logf("systemd-analyze on other units of this machine, not ours:\n%s", strings.Join(others, "\n"))
	}
	if err != nil && len(problems) == 0 && len(others) == 0 {
		problems = append(problems, "systemd-analyze: "+err.Error())
	}
	return problems, others
}

// TestUnitsPassSystemdAnalyze runs systemd-analyze verify on the units, and
// on copies broken on purpose to show that a problem of ours is caught
// while one of another unit of the machine is not taken for ours.
func TestUnitsPassSystemdAnalyze(t *testing.T) {
	analyze, err := exec.LookPath("systemd-analyze")
	if err != nil {
		t.Skip("systemd-analyze is not installed")
	}
	bin := buildBinaries(t)
	// A unit of the machine's own that the verify of ours pulls in, with an
	// option systemd has removed, as the CI runner's units have.
	foreign := t.TempDir()
	writeFile(t, filepath.Join(foreign, "obx-test-foreign.service"), "[Unit]\nDescription=a unit of the machine\n\n[Service]\nExecStart=/bin/true\nCPUAccounting=yes\n")
	for _, c := range []struct {
		name string
		// edit changes the copy of orangeboxd.service.
		edit func(string) string
		env  []string
		// want is a text one of the problems must hold; empty for none.
		want string
		// other is a text one of the lines about other units must hold.
		other string
	}{
		{name: "as shipped", edit: func(s string) string { return s }},
		{
			name: "a warning of another unit",
			edit: func(s string) string {
				return strings.Replace(s, "[Unit]\n", "[Unit]\nWants=obx-test-foreign.service\n", 1)
			},
			// The trailing colon keeps the default search path after it.
			env:   []string{"SYSTEMD_UNIT_PATH=" + foreign + ":"},
			other: "obx-test-foreign.service:6: Support for option CPUAccounting= has been removed",
		},
		{
			name: "an unknown option",
			edit: func(s string) string { return strings.Replace(s, "[Service]\n", "[Service]\nNoSuchOption=yes\n", 1) },
			want: "NoSuchOption",
		},
		{
			name: "a missing binary",
			edit: func(s string) string {
				return strings.Replace(s, "ExecStart="+bin+"/orangeboxd", "ExecStart="+bin+"/absent", 1)
			},
			want: "is not executable",
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			// verify reports an ExecStart binary that does not exist, so the
			// units are checked as copies that point at freshly built binaries.
			dir := t.TempDir()
			copyUnit := func(name string) string {
				data := strings.ReplaceAll(string(readFile(t, filepath.Join("systemd", name))), "/usr/bin/", bin+"/")
				if name == "orangeboxd.service" {
					edited := c.edit(data)
					if c.name != "as shipped" && edited == data {
						t.Fatalf("test setup: the edit changed nothing in %s", name)
					}
					data = edited
				}
				path := filepath.Join(dir, name)
				writeFile(t, path, data)
				return path
			}
			var system, user []string
			for _, u := range systemUnits {
				system = append(system, copyUnit(u))
			}
			for _, u := range userUnits {
				user = append(user, copyUnit(u))
			}
			problems, others := verifyUnits(t, analyze, bin, nil, c.env, system)
			if c.want == "" {
				userProblems, userOthers := verifyUnits(t, analyze, bin, []string{"--user"}, c.env, user)
				problems, others = append(problems, userProblems...), append(others, userOthers...)
			}
			if c.other != "" && !slices.ContainsFunc(others, func(o string) bool { return strings.Contains(o, c.other) }) {
				t.Errorf("test setup: systemd-analyze said nothing of the other unit; its lines on other units: %q", others)
			}
			switch {
			case c.want == "" && len(problems) > 0:
				t.Errorf("systemd-analyze verify reports on our units:\n%s", strings.Join(problems, "\n"))
			case c.want != "" && !slices.ContainsFunc(problems, func(p string) bool { return strings.Contains(p, c.want) }):
				t.Errorf("systemd-analyze verify does not report %q on a broken unit; it reported %q", c.want, problems)
			}
		})
	}
}

func TestSysusersAndTmpfilesEntriesApply(t *testing.T) {
	for _, tool := range []string{"systemd-sysusers", "systemd-tmpfiles"} {
		help, err := exec.CommandContext(t.Context(), tool, "--help").Output()
		if err != nil {
			t.Skipf("%s is not installed", tool)
		}
		// --dry-run reached systemd-tmpfiles in version 256.
		if !bytes.Contains(help, []byte("--dry-run")) {
			t.Skipf("%s has no --dry-run", tool)
		}
	}
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "etc/passwd"), "root:x:0:0::/root:/bin/sh\n")
	writeFile(t, filepath.Join(root, "etc/group"), "root:x:0:\n")

	out, err := exec.CommandContext(t.Context(), "systemd-sysusers", "--root="+root, "--dry-run", "sysusers.d/orangebox.conf").CombinedOutput()
	if err != nil {
		t.Fatalf("systemd-sysusers: %v\n%s", err, out)
	}
	for _, want := range []string{"Creating group 'orangebox'", "Creating user 'orangebox'"} {
		if !bytes.Contains(out, []byte(want)) {
			t.Errorf("systemd-sysusers output lacks %q:\n%s", want, out)
		}
	}

	// tmpfiles resolves owners in the root's account files, as they will
	// be once sysusers has run.
	writeFile(t, filepath.Join(root, "etc/passwd"), "root:x:0:0::/root:/bin/sh\norangebox:x:900:900::/var/lib/orangebox:/usr/bin/nologin\n")
	writeFile(t, filepath.Join(root, "etc/group"), "root:x:0:\norangebox:x:900:\n")
	out, err = exec.CommandContext(t.Context(), "systemd-tmpfiles", "--root="+root, "--dry-run", "--create", "tmpfiles.d/orangebox.conf").CombinedOutput()
	if err != nil {
		t.Fatalf("systemd-tmpfiles: %v\n%s", err, out)
	}
	for _, want := range []string{"/var/lib/orangebox", "/run/orangebox"} {
		if !bytes.Contains(out, []byte("Would create directory "+root+want+"\n")) {
			t.Errorf("systemd-tmpfiles would not create %s:\n%s", want, out)
		}
	}
}

// installed is one path make install creates, relative to DESTDIR with the
// default PREFIX of /usr.
type installed struct {
	path string
	mode fs.FileMode
	// src is the file in packaging/ the installed file must match, or the
	// name of a built binary.
	src string
}

var installedFiles = []installed{
	{"usr/bin/orangebox", 0o755, "bin:orangebox"},
	{"usr/bin/orangeboxd", 0o755, "bin:orangeboxd"},
	{"usr/lib/systemd/system/orangeboxd.service", 0o644, "systemd/orangeboxd.service"},
	{"usr/lib/systemd/system/orangeboxd.socket", 0o644, "systemd/orangeboxd.socket"},
	{"usr/lib/systemd/system/orangeboxd-alerts.socket", 0o644, "systemd/orangeboxd-alerts.socket"},
	{"usr/lib/systemd/user/orangebox-notify.service", 0o644, "systemd/orangebox-notify.service"},
	{"usr/lib/sysusers.d/orangebox.conf", 0o644, "sysusers.d/orangebox.conf"},
	{"usr/lib/tmpfiles.d/orangebox.conf", 0o644, "tmpfiles.d/orangebox.conf"},
	{"etc/orangebox/config.toml", 0o644, "config.toml"},
	{"etc/claude-code/managed-settings.d/50-orangebox.json", 0o644, "claude-code/50-orangebox.json"},
}

var installedDirs = []installed{
	{path: "etc/orangebox", mode: 0o755},
	{path: "etc/orangebox/rules.d", mode: 0o755},
}

func TestMakeInstallIntoDestdir(t *testing.T) {
	linuxInstall(t)
	bin := buildBinaries(t)
	dest := t.TempDir()
	runMake(t, "install", "DESTDIR="+dest, "BINARIES_DIR="+bin)

	var wantFiles []string
	for _, f := range installedFiles {
		wantFiles = append(wantFiles, f.path)
		got := filepath.Join(dest, f.path)
		checkMode(t, got, f.mode)
		want := filepath.Join(bin, strings.TrimPrefix(f.src, "bin:"))
		if !strings.HasPrefix(f.src, "bin:") {
			want = f.src
		}
		if !bytes.Equal(readFile(t, got), readFile(t, want)) {
			t.Errorf("%s differs from %s", f.path, want)
		}
	}
	for _, d := range installedDirs {
		checkMode(t, filepath.Join(dest, d.path), d.mode|fs.ModeDir)
	}
	if entries, err := os.ReadDir(filepath.Join(dest, "etc/orangebox/rules.d")); err != nil || len(entries) != 0 {
		t.Errorf("rules.d after install: %v entries, err %v; want an empty directory", len(entries), err)
	}
	slices.Sort(wantFiles)
	if got := regularFiles(t, dest); !slices.Equal(got, wantFiles) {
		t.Errorf("installed files\n%v\nwant\n%v", got, wantFiles)
	}
}

// TestLinuxPackagesHoldWhatMakeInstallInstalls: the .deb and the .rpm list
// their files one by one, so that they own no directory of the system. A
// file make install gains must be added there.
func TestLinuxPackagesHoldWhatMakeInstallInstalls(t *testing.T) {
	text := string(readFile(t, "linux/nfpm.yaml"))
	var want, got []string
	for _, f := range installedFiles {
		want = append(want, f.path)
	}
	for _, m := range regexp.MustCompile(`(?m)^  - src: \$\{STAGE\}/(\S+)\n    dst: /(\S+)$`).FindAllStringSubmatch(text, -1) {
		if m[1] != m[2] {
			t.Errorf("%s is installed as %s", m[1], m[2])
		}
		got = append(got, m[1])
	}
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("packaged files\n%v\nwant\n%v", got, want)
	}
	if !strings.Contains(text, "dst: /etc/orangebox/config.toml\n    type: config|noreplace\n") {
		t.Error("an upgrade would replace a changed configuration")
	}
}

func TestMakeInstallWithPrefixRewritesBinaryPaths(t *testing.T) {
	linuxInstall(t)
	bin := buildBinaries(t)
	dest := t.TempDir()
	runMake(t, "install", "DESTDIR="+dest, "BINARIES_DIR="+bin, "PREFIX=/usr/local")

	for _, f := range installedFiles {
		path := filepath.Join(dest, strings.Replace(f.path, "usr/", "usr/local/", 1))
		checkMode(t, path, f.mode)
	}
	for file, want := range map[string]string{
		"usr/local/lib/systemd/system/orangeboxd.service":       "ExecStart=/usr/local/bin/orangeboxd",
		"usr/local/lib/systemd/user/orangebox-notify.service":   "ExecStart=/usr/local/bin/orangebox notify",
		"etc/claude-code/managed-settings.d/50-orangebox.json":  `"command": "/usr/local/bin/orangebox hook --harness claude-code"`,
		"usr/local/lib/systemd/system/orangeboxd-alerts.socket": "Service=orangeboxd.service",
		"usr/local/lib/systemd/system/orangeboxd.socket":        "ListenStream=/run/orangebox/ingest.sock",
		"usr/local/lib/tmpfiles.d/orangebox.conf":               "d /var/lib/orangebox 0750 orangebox orangebox -",
	} {
		data := string(readFile(t, filepath.Join(dest, file)))
		if !strings.Contains(data, want) {
			t.Errorf("%s does not contain %q:\n%s", file, want, data)
		}
		if strings.Contains(data, "/usr/bin/") {
			t.Errorf("%s still names /usr/bin/:\n%s", file, data)
		}
	}
}

func TestMakeInstallRefusesMissingBinaries(t *testing.T) {
	linuxInstall(t)
	dest := t.TempDir()
	out, err := makeCmd(t, "install", "DESTDIR="+dest, "BINARIES_DIR="+t.TempDir()).CombinedOutput()
	if err == nil {
		t.Fatalf("make install without built binaries succeeded:\n%s", out)
	}
	if !strings.Contains(string(out), "make build") {
		t.Errorf("make install output does not say to run make build:\n%s", out)
	}
	if files := regularFiles(t, dest); len(files) != 0 {
		t.Errorf("failed install left files: %v", files)
	}
}

func TestMakeUninstallKeepsStateAndLocalChanges(t *testing.T) {
	linuxInstall(t)
	bin := buildBinaries(t)

	t.Run("pristine", func(t *testing.T) {
		dest := t.TempDir()
		runMake(t, "install", "DESTDIR="+dest, "BINARIES_DIR="+bin)
		state := filepath.Join(dest, "var/lib/orangebox/seal.key")
		writeFile(t, state, "key")
		runMake(t, "uninstall", "DESTDIR="+dest)

		if got := regularFiles(t, dest); !slices.Equal(got, []string{"var/lib/orangebox/seal.key"}) {
			t.Errorf("files left after uninstall = %v, want only the state directory", got)
		}
		for _, d := range []string{"etc/orangebox", "etc/claude-code"} {
			if _, err := os.Stat(filepath.Join(dest, d)); err == nil {
				t.Errorf("%s left after uninstall", d)
			}
		}
	})

	t.Run("modified", func(t *testing.T) {
		dest := t.TempDir()
		runMake(t, "install", "DESTDIR="+dest, "BINARIES_DIR="+bin)
		conf := filepath.Join(dest, "etc/orangebox/config.toml")
		const local = "retention_days = 30\n"
		writeFile(t, conf, local)
		writeFile(t, filepath.Join(dest, "etc/orangebox/rules.d/local.toml"), "")

		out := runMake(t, "install", "DESTDIR="+dest, "BINARIES_DIR="+bin)
		if got := string(readFile(t, conf)); got != local {
			t.Errorf("reinstall replaced the modified config with:\n%s", got)
		}
		if !strings.Contains(out, "keeping the modified "+conf) {
			t.Errorf("reinstall did not say it kept the modified config:\n%s", out)
		}

		out = runMake(t, "uninstall", "DESTDIR="+dest)
		want := []string{"etc/orangebox/config.toml", "etc/orangebox/rules.d/local.toml"}
		if got := regularFiles(t, dest); !slices.Equal(got, want) {
			t.Errorf("files left after uninstall = %v, want %v", got, want)
		}
		if !strings.Contains(out, "keeping the modified "+conf) {
			t.Errorf("uninstall did not say it kept the modified config:\n%s", out)
		}
	})
}

// TestMakeInstallNeedsNoGo: install and uninstall run as root and only copy
// what make build produced, so they must not run go, which as root could
// download modules into root's cache. With -n make runs only what it
// expands while reading the Makefile and the recipes, which is where a go
// command would hide.
func TestMakeInstallNeedsNoGo(t *testing.T) {
	linuxInstall(t)
	makeBin, err := exec.LookPath("make")
	if err != nil {
		t.Skip("make is not installed")
	}
	readFile(t, "../Makefile")
	noGo := t.TempDir()
	for _, target := range []string{"install", "uninstall"} {
		cmd := exec.CommandContext(t.Context(), makeBin, "-C", "..", "--no-print-directory", "-n", target, "DESTDIR="+t.TempDir())
		cmd.Env = append(withoutPath(os.Environ()), "PATH="+noGo)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Errorf("make -n %s without go on PATH: %v\n%s", target, err, out)
			continue
		}
		for line := range strings.Lines(string(out)) {
			if goCommand.MatchString(line) {
				t.Errorf("make -n %s runs or would run go: %q\nall output:\n%s", target, line, out)
			}
		}
	}

	// Run for real, with a go on PATH that records being run and fails.
	bin := buildBinaries(t)
	shims := t.TempDir()
	ran := filepath.Join(t.TempDir(), "go-ran")
	writeFile(t, filepath.Join(shims, "go"), "#!/bin/sh\necho \"$@\" >> "+ran+"\nexit 1\n")
	if err := os.Chmod(filepath.Join(shims, "go"), 0o755); err != nil {
		t.Fatal(err)
	}
	dest := t.TempDir()
	for _, target := range []string{"install", "uninstall"} {
		cmd := exec.CommandContext(t.Context(), makeBin, "-C", "..", "--no-print-directory", target, "DESTDIR="+dest, "BINARIES_DIR="+bin)
		cmd.Env = append(withoutPath(os.Environ()), "PATH="+shims+string(os.PathListSeparator)+os.Getenv("PATH"))
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("make %s: %v\n%s", target, err, out)
		}
	}
	if data, err := os.ReadFile(ran); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("make install or uninstall ran go: %q %v", data, err)
	}
}

// goCommand matches a line that runs the go tool, or a shell's complaint
// that it could not.
var goCommand = regexp.MustCompile(`(^|[\s;&|(])go(\s|:)|go: (command )?not found`)

func withoutPath(env []string) []string {
	return slices.DeleteFunc(slices.Clone(env), func(kv string) bool { return strings.HasPrefix(kv, "PATH=") })
}

func TestMakeUninstallRemindsToStopUnits(t *testing.T) {
	linuxInstall(t)
	out := runMake(t, "uninstall", "DESTDIR="+t.TempDir())
	want := "Stop and disable the units first: sudo systemctl disable --now orangeboxd.service orangeboxd.socket orangeboxd-alerts.socket\n"
	if !strings.HasPrefix(out, want) {
		t.Fatalf("make uninstall output does not start with %q:\n%s", want, out)
	}
}

// TestPKGBUILD sources the PKGBUILD in bash, as makepkg does, and checks
// its dependencies and that its Go caches stay under $srcdir.
func TestPKGBUILD(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is not installed")
	}
	// Read here so that go test's result cache sees an edit to the file the
	// subprocess reads.
	readFile(t, "arch/PKGBUILD")
	src := t.TempDir()
	script := `set -e
source arch/PKGBUILD
printf 'depends=%s\n' "${depends[*]}"
printf 'optdepends=%s\n' "${optdepends[@]}"
printf 'options=%s\n' "${options[*]}"
_goenv
printf 'GOPATH=%s\nGOMODCACHE=%s\nGOCACHE=%s\n' "$GOPATH" "$GOMODCACHE" "$GOCACHE"
`
	cmd := exec.CommandContext(t.Context(), bash, "-c", script)
	cmd.Env = append(os.Environ(), "srcdir="+src, "pkgdir="+t.TempDir())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("source PKGBUILD: %v\n%s", err, out)
	}
	lines := strings.Split(string(out), "\n")
	for _, want := range []string{
		"depends=systemd",
		// Stripped binaries leave a debug package of dangling links.
		"options=!debug",
		"optdepends=notification-daemon: desktop notifications of findings; any other notification server serves as well, such as the desktop environment's, dunst or mako",
		"GOPATH=" + src + "/go",
		"GOMODCACHE=" + src + "/go/pkg/mod",
		"GOCACHE=" + src + "/go-build",
	} {
		if !slices.Contains(lines, want) {
			t.Errorf("PKGBUILD output lacks %q:\n%s", want, out)
		}
	}
	for _, fn := range []string{"prepare", "build", "check"} {
		def, err := exec.CommandContext(t.Context(), bash, "-c", "source arch/PKGBUILD; declare -f "+fn).Output()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(def, []byte("    _goenv;")) && !bytes.Contains(def, []byte("    _goenv\n")) {
			t.Errorf("%s() does not set up the Go environment:\n%s", fn, def)
		}
	}
	out, err = exec.CommandContext(t.Context(), bash, "-c", "source arch/PKGBUILD; printf '%s\\n' \"$GOFLAGS\"; _goenv; printf '%s\\n' \"$GOFLAGS\"").Output()
	if err != nil {
		t.Fatal(err)
	}
	if flags := strings.Fields(strings.Split(string(out), "\n")[1]); !slices.Contains(flags, "-modcacherw") {
		t.Errorf("GOFLAGS %q leave the module cache read-only, so makepkg cannot clean $srcdir", flags)
	}
}

// TestPKGBUILDPackageInstallsDocsWhenPresent runs package() of the PKGBUILD
// with make install stubbed out, on a tree with and without the README and
// docs, and checks where the license and the documentation land.
func TestPKGBUILDPackageInstallsDocsWhenPresent(t *testing.T) {
	linuxInstall(t)
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is not installed")
	}
	readFile(t, "arch/PKGBUILD")
	for _, c := range []struct {
		name string
		tree []string
		want []string
	}{
		{
			name: "without documentation",
			tree: []string{"LICENSE"},
			want: []string{"usr/share/licenses/orangebox/LICENSE"},
		},
		{
			name: "with documentation",
			tree: []string{"LICENSE", "README.md", "docs/install.md", "docs/rules.md", "docs/docs_test.go", "docs/superpowers/plan.md"},
			want: []string{
				"usr/share/doc/orangebox/README.md", "usr/share/doc/orangebox/install.md", "usr/share/doc/orangebox/rules.md",
				"usr/share/licenses/orangebox/LICENSE",
			},
		},
	} {
		t.Run(c.name, func(t *testing.T) {
			src, pkg := t.TempDir(), t.TempDir()
			for _, f := range c.tree {
				writeFile(t, filepath.Join(src, "orangebox", f), f+"\n")
			}
			script := "set -e\nsource \"$1\"\nmake() { :; }\npackage\n"
			cmd := exec.CommandContext(t.Context(), bash, "-c", script, "bash", mustAbs(t, "arch/PKGBUILD"))
			cmd.Env = append(os.Environ(), "srcdir="+src, "pkgdir="+pkg)
			// makepkg runs package() in $srcdir, and it changes into $pkgname.
			cmd.Dir = src
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("package(): %v\n%s", err, out)
			}
			if got := regularFiles(t, pkg); !slices.Equal(got, c.want) {
				t.Fatalf("package() installed\n%v\nwant\n%v", got, c.want)
			}
			for _, f := range c.want {
				checkMode(t, filepath.Join(pkg, f), 0o644)
			}
		})
	}
}

func TestArchInstallScriptSaysWhatIsLeft(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is not installed")
	}
	readFile(t, "arch/orangebox.install")
	out, err := exec.CommandContext(t.Context(), bash, "-c", "set -e; source arch/orangebox.install; post_remove").CombinedOutput()
	if err != nil {
		t.Fatalf("post_remove: %v\n%s", err, out)
	}
	for _, want := range []string{
		"sudo systemctl stop orangeboxd.service orangeboxd.socket orangeboxd-alerts.socket",
		"sudo systemctl disable orangeboxd.service orangeboxd.socket orangeboxd-alerts.socket",
		"systemctl --user stop orangebox-notify.service",
		"systemctl --user disable orangebox-notify.service",
		"/var/lib/orangebox, which holds the log and its key",
		"/etc/orangebox/config.toml.pacsave",
		"/etc/orangebox/rules.d",
		"the orangebox user and group",
	} {
		if !strings.Contains(string(out), want) {
			t.Errorf("post_remove does not say %q:\n%s", want, out)
		}
	}
	// pre_remove takes the hooks out of the other harnesses' files while
	// the program that can do it is still installed, and never fails the
	// removal.
	script := string(readFile(t, "arch/orangebox.install"))
	if !strings.Contains(script, "pre_remove() {\n  /usr/bin/orangebox harness remove || true\n}") {
		t.Errorf("the install script has no pre_remove that removes the harness hooks:\n%s", script)
	}
	out, err = exec.CommandContext(t.Context(), bash, "-c", "set -e; source arch/orangebox.install; post_upgrade").CombinedOutput()
	if err != nil {
		t.Fatalf("post_upgrade: %v\n%s", err, out)
	}
	for _, want := range []string{
		"sudo systemctl daemon-reload",
		"sudo systemctl restart orangeboxd.service",
		"systemctl --user restart orangebox-notify.service",
		"sudo orangebox harness install",
	} {
		if !strings.Contains(string(out), want) {
			t.Errorf("post_upgrade does not say %q:\n%s", want, out)
		}
	}
	if !slices.Contains(systemUnits, "orangeboxd.service") || !slices.Equal(userUnits, []string{"orangebox-notify.service"}) {
		t.Fatal("test setup: the unit lists changed; update the units post_remove names")
	}
}

func mustAbs(t *testing.T, path string) string {
	t.Helper()
	abs, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

// TestPackagingFilesHaveNoEmDash covers the files around the Go code: this
// directory, the Makefile and the CI workflows.
func TestPackagingFilesHaveNoEmDash(t *testing.T) {
	for _, root := range []string{".", "../Makefile", "../.github"} {
		n := 0
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			n++
			if bytes.ContainsRune(readFile(t, path), '\u2014') {
				t.Errorf("%s contains an em dash", path)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			t.Errorf("%s holds no files to check", root)
		}
	}
}

func buildBinaries(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, name := range []string{"orangebox", "orangeboxd"} {
		cmd := exec.CommandContext(t.Context(), "go", "build", "-o", filepath.Join(dir, name), "github.com/segfaultpw/orangebox/cmd/"+name)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", name, err, out)
		}
	}
	return dir
}

func makeCmd(t *testing.T, args ...string) *exec.Cmd {
	t.Helper()
	// make reads the Makefile in a child process, which go test's result
	// cache does not see; reading it here makes an edit rerun the tests.
	readFile(t, "../Makefile")
	return exec.CommandContext(t.Context(), "make", append([]string{"-C", "..", "--no-print-directory"}, args...)...)
}

func runMake(t *testing.T, args ...string) string {
	t.Helper()
	out, err := makeCmd(t, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("make %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

func checkMode(t *testing.T, path string, want fs.FileMode) {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Errorf("%v", err)
		return
	}
	if got := fi.Mode() & (fs.ModeType | fs.ModePerm); got != want {
		t.Errorf("%s mode = %v, want %v", path, got, want)
	}
}

// regularFiles lists every non-directory under root, relative to it.
func regularFiles(t *testing.T, root string) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(root, path)
		files = append(files, rel)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(files)
	return files
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func writeFile(t *testing.T, path, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
}

func mapKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
