package cli

// What the messages say on Linux, spelled out so that the tests pin the
// text and not the constants it is built from.
const (
	wantAccount   = "orangebox"
	wantGroupHint = `add your user to group "orangebox" (sudo usermod -aG orangebox $USER) and log in again`

	wantNotifierLater       = "enable it later as alice with: systemctl --user enable --now orangebox-notify.service"
	wantStartStep           = "enabling and starting orangeboxd.socket orangeboxd-alerts.socket orangeboxd.service"
	wantNotifierForThatUser = "and enable the desktop notifier as that user with:\n" +
		"  systemctl --user enable --now orangebox-notify.service\n"
	wantNoManager = "No units were enabled (--no-systemd). Start them with:\n" +
		"  systemctl enable --now orangeboxd.socket orangeboxd-alerts.socket orangeboxd.service\n" +
		"  systemctl --user enable --now orangebox-notify.service   (as alice)\n" +
		"or, without systemd, run orangeboxd as user orangebox.\n"
	wantStartHint = "Start it with \"sudo systemctl start orangeboxd.service\" and run rekey again"
)

func wantGroupAdd(user string) string { return "sudo usermod -aG orangebox " + user }

// Where harnesses read their system-wide files, below a staging root.
const (
	opencodePluginRel = "etc/opencode/plugins/orangebox.js"
	geminiSettingsRel = "etc/gemini-cli/settings.json"
	opencodeConfigRel = "etc/opencode/opencode.json"
)
