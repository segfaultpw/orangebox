#!/bin/sh
# Installs orangebox on this Mac, records one event, verifies the log,
# changes the key, restarts the daemon and uninstalls again, and stops at
# the first step that does not go as it should.
#
# With --prebuilt it installs the programs of an unpacked release archive:
# run it from the top of the archive, by its path in a checkout.
#
# Run it from a checkout, as an administrator and not as root: it calls
# sudo for the steps that need it. It refuses a Mac that already has an
# orangebox log. When every step passed it has removed all it installed,
# the log of its run and the daemon's account included, so that a real
# install can follow. When a step fails it stops there, leaves everything
# as it is to be looked at, and prints how to remove it.
#
# While it runs, the hooks are installed for the whole Mac: a Claude Code
# session started meanwhile is recorded into the log of this run, which is
# then removed.
set -eu

BIN=/opt/orangebox/bin
STATE=/var/db/orangebox
RUN=/opt/orangebox/run
JOB=pw.segfault.orangeboxd
ACCOUNT=_orangebox
HOOKS="/Library/Application Support/ClaudeCode/managed-settings.d/50-orangebox.json"

prebuilt=no
if [ "${1:-}" = --prebuilt ]; then
	prebuilt=yes
	shift
fi
if [ "$#" -ne 0 ]; then
	echo "usage: $0 [--prebuilt]" >&2
	exit 2
fi
EVENT=$(cd "$(dirname "$0")/.." && pwd)/testdata/claudecode/pretooluse_bash.json

step() { printf '== %s\n' "$*"; }
fail() { printf 'FAILED: %s\n' "$*" >&2; exit 1; }

# fail_daemon is fail for a step that depends on the daemon running: it
# first shows what launchd and the daemon say.
fail_daemon() {
	echo "-- launchctl print system/$JOB" >&2
	sudo /bin/launchctl print "system/$JOB" 2>&1 | sed -n '1,60p' >&2 || true
	echo "-- /var/log/orangeboxd.log" >&2
	sudo tail -n 40 /var/log/orangeboxd.log >&2 || true
	echo "-- $STATE and $RUN" >&2
	sudo ls -la "$STATE" "$RUN" >&2 || true
	echo "-- what init printed besides the key" >&2
	grep -v 'obx1' "$work/init.out" "$work/init.err" >&2 || true
	fail "$@"
}

[ "$(uname -s)" = Darwin ] || fail "this script is for macOS"
[ "$(id -u)" != 0 ] || fail "run it as your own user; it calls sudo where it needs root"
[ -d packaging/macos ] || fail "run it from the top of an orangebox checkout or of an unpacked release"
[ -f "$EVENT" ] || fail "$EVENT is missing: this script belongs in a checkout"
if sudo test -e "$STATE/seal.key"; then
	fail "$STATE/seal.key exists: this Mac has an orangebox log, and this script would end by removing it. It is for a Mac without one"
fi

work=$(mktemp -d)
keys="$work/keys"
umask 077
: > "$keys"

# At the end of a run that passed, the keys go with the log they belong
# to. After a step that failed, nothing is undone: what is installed is
# what there is to look at, and the hooks stay in place for every Claude
# Code session on this Mac until it is removed.
passed=no
installed=no
finish() {
	if [ "$passed" = yes ]; then
		rm -rf "$work"
		return
	fi
	if [ "$installed" = yes ]; then
		{
			echo "orangebox is still installed, with its hooks in place for every Claude Code session on this Mac."
			echo "To remove it and the log of this run:"
			echo "  sudo make uninstall"
			echo "  sudo rm -rf $STATE; sudo dscl . -delete /Users/$ACCOUNT; sudo dscl . -delete /Groups/$ACCOUNT"
			echo "The keys of this run, should you want to verify that log first, are in $keys"
		} >&2
	fi
}
trap finish EXIT

# daemon_pid prints the pid launchd shows for the daemon, or nothing.
daemon_pid() {
	sudo /bin/launchctl print "system/$JOB" 2>/dev/null | awk '$1 == "pid" && $2 == "=" { print $3; exit }'
}

# daemon_answers succeeds when the daemon takes events.
daemon_answers() {
	sudo "$BIN/orangebox" status 2>/dev/null | grep -q '^ok    daemon'
}

# as_root runs orangebox as root, which may read the log whether or not this
# session already holds the daemon's group.
as_root() { sudo "$BIN/orangebox" "$@"; }

# wait_for runs a command once a second until it succeeds, ten times.
wait_for() {
	n=0
	until "$@" >/dev/null 2>&1; do
		n=$((n + 1))
		[ "$n" -lt 10 ] || return 1
		sleep 1
	done
}

# root_only fails unless the path belongs to root and neither its group nor
# others may write to it.
root_only() {
	owner=$(stat -f %Su "$1") || fail "$1 is missing"
	perm=$(stat -f %Lp "$1")
	[ "$owner" = root ] || fail "$1 is owned by $owner, not by root"
	case "$perm" in
	*[2367]? | *[2367]) fail "$1 has mode $perm, which lets others than root write to it" ;;
	esac
}

if [ "$prebuilt" = yes ]; then
	step "the programs of the archive"
	for b in orangebox orangeboxd; do
		/usr/bin/lipo "bin/$b" -verify_arch x86_64 arm64 || fail "bin/$b is not for both processors"
	done
else
	step "build"
	make build
fi
for b in orangebox orangeboxd; do
	/usr/bin/codesign -dv "bin/$b" 2>&1 | grep -q 'flags=.*runtime' || fail "bin/$b is not signed with the hardened runtime"
done

step "install, twice"
installed=yes
sudo make install
sudo make install
/usr/bin/dscl . -read "/Users/$ACCOUNT" UniqueID >/dev/null || fail "the account $ACCOUNT was not created"
/usr/bin/dscl . -read "/Groups/$ACCOUNT" PrimaryGroupID >/dev/null || fail "the group $ACCOUNT was not created"

step "owners and modes"
for p in /opt/orangebox "$BIN" "$BIN/orangebox" "$BIN/orangeboxd" /etc/orangebox /etc/orangebox/config.toml \
	"/Library/LaunchDaemons/$JOB.plist" /Library/LaunchAgents/pw.segfault.orangebox.notify.plist \
	"/Library/Application Support/ClaudeCode" "$HOOKS" /etc/paths.d/orangebox; do
	root_only "$p"
done
[ "$(stat -f '%Su:%Sg %Lp' "$STATE")" = "$ACCOUNT:$ACCOUNT 750" ] || fail "$STATE is $(stat -f '%Su:%Sg %Lp' "$STATE"), want $ACCOUNT:$ACCOUNT 750"
[ "$(stat -f '%Su:%Sg %Lp' "$RUN")" = "$ACCOUNT:$ACCOUNT 755" ] || fail "$RUN is $(stat -f '%Su:%Sg %Lp' "$RUN"), want $ACCOUNT:$ACCOUNT 755"
sudo /bin/launchctl print-disabled system | grep "\"$JOB\"" | grep -Eq 'disabled|true' || fail "the job $JOB is not disabled before init"
grep -q "$BIN/orangebox hook --harness claude-code" "$HOOKS" || fail "the Claude Code hooks do not run $BIN/orangebox"

step "init"
as_root init > "$work/init.out" 2> "$work/init.err" || { cat "$work/init.out" "$work/init.err"; fail "orangebox init"; }
cat "$work/init.err"
# The key is this script's alone: it is in a directory only you can read,
# and the log it belongs to is removed at the end.
grep -o 'obx1[-A-Z2-7]*' "$work/init.out" >> "$keys" || fail "init printed no key"

step "the daemon runs as $ACCOUNT"
wait_for test -S "$RUN/ingest.sock" || fail_daemon "$RUN/ingest.sock did not appear within 10 s"
pid=$(sudo /bin/launchctl print "system/$JOB" | awk '$1 == "pid" && $2 == "=" { print $3; exit }')
[ -n "$pid" ] || fail_daemon "launchd shows no pid for $JOB"
[ "$(ps -o user= -p "$pid" | tr -d ' ')" = "$ACCOUNT" ] || fail "the daemon runs as $(ps -o user= -p "$pid"), not as $ACCOUNT"
[ "$(stat -f '%Lp' "$RUN/ingest.sock")" = 666 ] || fail "ingest.sock has mode $(stat -f '%Lp' "$RUN/ingest.sock"), want 666"
[ "$(stat -f '%Sg %Lp' "$RUN/alerts.sock")" = "$ACCOUNT 660" ] || fail "alerts.sock is $(stat -f '%Sg %Lp' "$RUN/alerts.sock"), want $ACCOUNT 660"

step "a hook event is recorded"
out=$("$BIN/orangebox" hook --harness claude-code < "$EVENT" 2>&1) || fail "the hook exited $?"
[ -z "$out" ] || fail "the hook printed: $out"
wait_for sh -c "sudo '$BIN/orangebox' log --json | grep -q '\"tool_pre\"'" || fail_daemon "the event is not in the log"

step "status"
as_root status > "$work/status.out" 2>&1 || true
cat "$work/status.out"
if grep '^FAIL' "$work/status.out" | grep -v '^FAIL  notifier' | grep -q .; then
	fail "status has a failing line other than the notifier's"
fi
if "$BIN/orangebox" log >/dev/null 2>&1; then
	echo "note: $USER can read the log in this session already"
else
	echo "note: $USER cannot read the log in this session yet (the group takes effect at the next login)"
fi

# events prints how many hook events the log holds.
events() { as_root log --json | grep -c '"tool_pre"' || true; }

verify() { as_root verify --key-file "$keys"; }

step "verify"
verify || fail "verify exited $?"

step "rekey"
as_root rekey > "$work/rekey.out" 2> "$work/rekey.err" || { cat "$work/rekey.out" "$work/rekey.err"; fail "orangebox rekey"; }
grep -o 'obx1[-A-Z2-7]*' "$work/rekey.out" >> "$keys" || fail "rekey printed no key"
verify || fail "verify with both keys exited $?"

step "restart"
sudo /bin/launchctl kickstart -k "system/$JOB"
wait_for sh -c "sudo '$BIN/orangebox' status | grep -q '^ok    daemon'" || fail_daemon "the daemon did not come back within 10 s"
code=0
verify > "$work/verify.out" 2>&1 || code=$?
cat "$work/verify.out"
{ [ "$code" = 0 ] || [ "$code" = 2 ]; } || fail "verify after the restart exited $code"
! grep -q FAILED "$work/verify.out" || fail "verify after the restart reports a failure"

step "launchd brings a killed daemon back, and an event sent meanwhile is kept"
had=$(events)
before=$(daemon_pid)
[ -n "$before" ] || fail_daemon "launchd shows no pid for $JOB"
sudo kill -9 "$before"
"$BIN/orangebox" hook --harness claude-code < "$EVENT" || fail "the hook exited $?"
n=0
until after=$(daemon_pid) && [ -n "$after" ] && [ "$after" != "$before" ] && daemon_answers; do
	n=$((n + 1))
	[ "$n" -lt 30 ] || fail_daemon "launchd did not bring the daemon back within 30 s of its being killed"
	sleep 1
done
echo "pid $before was killed; pid $after answers after about $n s"
more_events() { [ "$(events)" -gt "$had" ]; }
wait_for more_events || fail_daemon "the event sent while the daemon was down is not in the log ($had events before, $(events) now)"

step "install over a running daemon"
before=$(daemon_pid)
# shellcheck disable=SC2024 # the output file is this user's own
sudo make install > "$work/reinstall.out" 2>&1 || { cat "$work/reinstall.out"; fail "make install over a running daemon"; }
grep -q 'orangeboxd was restarted' "$work/reinstall.out" || { cat "$work/reinstall.out"; fail "install did not say it restarted the daemon"; }
wait_for daemon_answers || fail_daemon "the daemon did not come back after the reinstall"
[ "$(daemon_pid)" != "$before" ] || fail_daemon "the daemon was not restarted on the installed program"
verify > "$work/verify.out" 2>&1 || code=$?
! grep -q FAILED "$work/verify.out" || { cat "$work/verify.out"; fail "verify after the reinstall reports a failure"; }

step "uninstall"
sudo make uninstall
for p in "$BIN/orangebox" "$BIN/orangeboxd" "/Library/LaunchDaemons/$JOB.plist" \
	/Library/LaunchAgents/pw.segfault.orangebox.notify.plist "$HOOKS" /etc/paths.d/orangebox /etc/orangebox/config.toml; do
	[ ! -e "$p" ] || fail "$p is left after uninstall"
done
! sudo /bin/launchctl print "system/$JOB" >/dev/null 2>&1 || fail "launchd still holds $JOB"
sudo test -e "$STATE/seal.key" || fail "uninstall removed the log"

step "install again on the log that was left: the daemon starts without init"
# shellcheck disable=SC2024 # the output file is this user's own
sudo make install > "$work/again.out" 2>&1 || { cat "$work/again.out"; fail "make install on the log that was left"; }
grep -q 'orangeboxd was restarted' "$work/again.out" || { cat "$work/again.out"; fail "install did not start the daemon on the log that was left"; }
wait_for daemon_answers || fail_daemon "the daemon did not start after the second install"
"$BIN/orangebox" hook --harness claude-code < "$EVENT" || fail "the hook exited $?"
verify > "$work/verify.out" 2>&1 || code=$?
cat "$work/verify.out"
! grep -q FAILED "$work/verify.out" || fail "verify on the log that was left reports a failure"
sudo make uninstall > /dev/null
! sudo /bin/launchctl print "system/$JOB" >/dev/null 2>&1 || fail "launchd still holds $JOB after the second uninstall"

step "remove the log of this run and the account"
sudo rm -rf "$STATE"
sudo /usr/bin/dscl . -delete "/Users/$ACCOUNT"
sudo /usr/bin/dscl . -delete "/Groups/$ACCOUNT"
passed=yes
echo "== all steps passed; nothing of orangebox is left on this Mac"
