package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/segfaultpw/orangebox/internal/config"
)

// claudePreferences is the managed-preferences domain Claude Code reads
// its policy from when a device-management profile delivers one.
const claudePreferences = "com.anthropic.claudecode"

// thisMachine reports whether the command reads this machine's own log
// with its own configuration, and not a copy or a test's.
func (c *common) thisMachine() bool {
	return c.dir == "" && c.config == config.DefaultPath
}

// installCheck tells whether only root can change the installed files
// paths. An administrator's own files and directories can be changed
// without a password, and so by an agent running as that user: a hook
// client or a daemon there is whatever the agent makes of it. This file
// has no build constraint so that the checks are tested on every system;
// status runs them where the installation is not a package's.
func installCheck(paths []string, fsys files) check {
	ch := check{name: "install"}
	for _, p := range paths {
		if err := rootOwned(p, fsys); err != nil {
			ch.text = err.Error()
			if !strings.HasSuffix(ch.text, "does not exist") {
				ch.text += fmt.Sprintf(": whoever that is can replace %s, and with it what is recorded", p)
			}
			return ch
		}
	}
	ch.ok, ch.text = true, fmt.Sprintf("only root can change the %s and the directories above them", count(uint64(len(paths)), "installed file", "installed files"))
	return ch
}

// policyCheck fails when a managed-preferences file for Claude Code is in
// dir, for the machine or for one user. Claude Code takes its policy from
// the highest-ranked source that delivers one, a profile before the
// managed settings files, and then ignores the files: the hooks would be
// registered and never run.
func policyCheck(dir string) check {
	ch := check{name: "policy"}
	found := managedPreferences(dir, claudePreferences)
	if len(found) == 0 {
		ch.ok, ch.text = true, "no managed preferences for Claude Code in "+dir
		return ch
	}
	ch.text = fmt.Sprintf("a profile delivers policy to Claude Code (%s); Claude Code then ignores the hooks in its managed settings files "+
		"unless that profile sets managedSourcesBehavior to merge", strings.Join(found, ", "))
	return ch
}

// managedPreferences are the preference files of domain in dir: the one
// for the machine and those for single users, each in a directory of the
// user's name.
func managedPreferences(dir, domain string) []string {
	name := domain + ".plist"
	var found []string
	if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
		found = append(found, filepath.Join(dir, name))
	}
	users, _ := filepath.Glob(filepath.Join(dir, "*", name))
	slices.Sort(users)
	return append(found, users...)
}
