package cli

import (
	"fmt"
	"strings"
)

// What init and rekey tell the user about systemd.
const (
	// notifierForThatUser follows the advice to add an account to the
	// group when init found no user to do it for.
	notifierForThatUser = "and enable the desktop notifier as that user with:\n" +
		"  systemctl --user enable --now " + notifyUnit + "\n"
	// notifyUnseen is what to look at when a notification does not appear.
	notifyUnseen    = "If none appeared, look for a do-not-disturb setting of your desktop.\n"
	daemonStartHint = `Start it with "sudo systemctl start orangeboxd.service" and run rekey again`
)

// startDaemonStep names the step of init that starts the daemon.
var startDaemonStep = "enabling and starting " + strings.Join(daemonUnits, " ")

// noManagerText is what init prints instead of starting anything; as is
// the user the notifier is for.
func noManagerText(as string) string {
	return fmt.Sprintf("\nNo units were enabled (--no-systemd). Start them with:\n"+
		"  systemctl enable --now %s\n"+
		"  systemctl --user enable --now %s   (as %s)\n"+
		"or, without systemd, run orangeboxd as user %s.\n",
		strings.Join(daemonUnits, " "), notifyUnit, as, daemonAccount)
}

// notifierLater says how user gets the notifier that init could not start.
func notifierLater(user string) string {
	return fmt.Sprintf("enable it later as %s with: systemctl --user enable --now %s", user, notifyUnit)
}
