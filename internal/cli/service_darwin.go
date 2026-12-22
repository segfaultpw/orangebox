package cli

import "fmt"

// What init and rekey tell the user about launchd.
const (
	// notifierForThatUser follows the advice to add an account to the
	// group when init found no user to do it for. The notifier is a
	// LaunchAgent for every user, so there is nothing to enable.
	notifierForThatUser = "The desktop notifier starts for that user at their next login.\n"
	// notifyUnseen is what to look at when a notification does not appear:
	// macOS drops one it does not allow without telling osascript.
	notifyUnseen = "If none appeared: a Focus hides them, and macOS drops them without a word until\n" +
		"Script Editor, whose name they carry, may show notifications. Open Script Editor\n" +
		"once, run: display notification \"x\"\n" +
		"and allow it, or see System Settings > Notifications > Script Editor.\n"
	daemonStartHint = `Start it with "sudo launchctl bootstrap system ` + daemonPlist + `" and run rekey again`
)

// startDaemonStep names the step of init that starts the daemon.
var startDaemonStep = "starting the launchd job " + daemonLabel

// noManagerText is what init prints instead of starting anything; as is
// the user the notifier is for.
func noManagerText(as string) string {
	return fmt.Sprintf("\nNo launchd job was started (--no-systemd). Start them with:\n"+
		"  sudo launchctl bootstrap system %s\n"+
		"  launchctl bootstrap gui/$(id -u) %s   (as %s)\n"+
		"or, without launchd, run orangeboxd as user %s.\n",
		daemonPlist, notifyPlist, as, daemonAccount)
}

// notifierLater says how user gets the notifier that init could not start.
func notifierLater(user string) string {
	return fmt.Sprintf("it starts at the next login of %s, or now, as %s, with: launchctl bootstrap gui/$(id -u) %s", user, user, notifyPlist)
}
