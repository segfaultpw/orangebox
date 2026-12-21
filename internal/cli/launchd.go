package cli

import "strconv"

// What orangebox is called in launchd, and the programs that manage it
// there. The programs are named by their full paths: sudo may keep the
// PATH of whoever called it. This file has no build constraint so that
// its command lines are tested on every system.
const (
	daemonLabel = "pw.segfault.orangeboxd"
	notifyLabel = "pw.segfault.orangebox.notify"
	daemonPlist = "/Library/LaunchDaemons/" + daemonLabel + ".plist"
	notifyPlist = "/Library/LaunchAgents/" + notifyLabel + ".plist"
	launchctl   = "/bin/launchctl"
	dseditgroup = "/usr/sbin/dseditgroup"
)

// runner runs one program and reports whether it succeeded.
type runner func(name string, args ...string) error

// launchdStartDaemon has launchd start the daemon now and at every boot.
// bootstrap fails for a job launchd already holds, which is then started
// where it is.
func launchdStartDaemon(run runner) error {
	if err := run(launchctl, "enable", "system/"+daemonLabel); err != nil {
		return err
	}
	return bootstrapOrStart(run, "system", daemonPlist, daemonLabel)
}

func bootstrapOrStart(run runner, domain, plist, label string) error {
	err := run(launchctl, "bootstrap", domain, plist)
	if err == nil {
		return nil
	}
	if run(launchctl, "kickstart", domain+"/"+label) == nil {
		return nil
	}
	return err
}

// launchdReloadDaemon has the daemon read its configuration again.
func launchdReloadDaemon(run runner) error {
	return run(launchctl, "kill", "HUP", "system/"+daemonLabel)
}

// launchdLoaded reports whether launchd holds the daemon's job. It does
// not say that the job runs: that is in the text launchctl prints, which
// is not meant to be read by programs.
func launchdLoaded(run runner) bool {
	return run(launchctl, "print", "system/"+daemonLabel) == nil
}

// launchdStartNotifier starts the notifier in the graphical session of
// the user with that uid.
func launchdStartNotifier(run runner, uid int) error {
	return bootstrapOrStart(run, "gui/"+strconv.Itoa(uid), notifyPlist, notifyLabel)
}

// dsAddToGroup adds user to group in the local directory.
func dsAddToGroup(run runner, user, group string) error {
	return run(dseditgroup, "-o", "edit", "-a", user, "-t", "user", group)
}
