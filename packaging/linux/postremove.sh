#!/bin/sh
case "$1" in
remove | purge | 0) ;;
*) exit 0 ;;
esac
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload || true
fi
if [ "$1" != purge ]; then
	cat <<'MSG'
Left in place:
  /var/lib/orangebox, which holds the log and its key
  the orangebox user and group
In each desktop session that ran the notifier:
  systemctl --user disable --now orangebox-notify.service
MSG
fi
