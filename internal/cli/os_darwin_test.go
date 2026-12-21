package cli

// What the messages say on macOS, spelled out so that the tests pin the
// text and not the constants it is built from.
const (
	wantAccount   = "_orangebox"
	wantGroupHint = `add your user to group "_orangebox" (sudo dseditgroup -o edit -a $USER -t user _orangebox) and log in again`

	wantNotifierLater = "it starts at the next login of alice, or now, as alice, with: " +
		"launchctl bootstrap gui/$(id -u) /Library/LaunchAgents/pw.segfault.orangebox.notify.plist"
	wantStartStep           = "starting the launchd job pw.segfault.orangeboxd"
	wantNotifierForThatUser = "The desktop notifier starts for that user at their next login.\n"
	wantNoManager           = "No launchd job was started (--no-systemd). Start them with:\n" +
		"  sudo launchctl bootstrap system /Library/LaunchDaemons/pw.segfault.orangeboxd.plist\n" +
		"  launchctl bootstrap gui/$(id -u) /Library/LaunchAgents/pw.segfault.orangebox.notify.plist   (as alice)\n" +
		"or, without launchd, run orangeboxd as user _orangebox.\n"
	wantStartHint = "Start it with \"sudo launchctl bootstrap system /Library/LaunchDaemons/pw.segfault.orangeboxd.plist\" and run rekey again"
)

func wantGroupAdd(user string) string {
	return "sudo dseditgroup -o edit -a " + user + " -t user _orangebox"
}

// Where harnesses read their system-wide files, below a staging root.
const (
	opencodePluginRel = "Library/Application Support/opencode/plugins/orangebox.js"
	geminiSettingsRel = "Library/Application Support/GeminiCli/settings.json"
	opencodeConfigRel = "Library/Application Support/opencode/opencode.json"
)
