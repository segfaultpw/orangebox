#!/bin/sh
# Runs for .deb with "remove" or "upgrade", and for .rpm with the number of
# versions that stay. The hooks orangebox added to the files of other
# harnesses are no files of the package: left behind, they would run a
# program that is gone on every event.
case "$1" in
remove | 0) ;;
*) exit 0 ;;
esac
/usr/bin/orangebox harness remove || true
if [ -d /run/systemd/system ]; then
	systemctl disable --now orangeboxd.service orangeboxd.socket orangeboxd-alerts.socket || true
fi
