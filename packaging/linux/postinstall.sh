#!/bin/sh
# Runs for .deb, with "configure" and the version it replaces, if any, and
# for .rpm, with the number of installed versions.
set -e
systemd-sysusers /usr/lib/sysusers.d/orangebox.conf
systemd-tmpfiles --create /usr/lib/tmpfiles.d/orangebox.conf
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload
fi
if { [ "$1" = configure ] && [ -z "$2" ]; } || [ "$1" = 1 ]; then
	echo 'Run "sudo orangebox init" to finish setup.'
	echo 'To record Codex, Gemini CLI and OpenCode as well: sudo orangebox harness install'
	exit 0
fi
cat <<'MSG'
The running orangeboxd is still the old one until you restart it:
  sudo systemctl restart orangeboxd.service
and, in each desktop session that runs the notifier:
  systemctl --user daemon-reload
  systemctl --user restart orangebox-notify.service
If Codex, Gemini CLI or OpenCode are recorded, bring what orangebox wrote
for them up to date:
  sudo orangebox harness install
MSG
