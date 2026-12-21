#!/bin/sh
# Creates the account and the group the orangebox daemon runs as on macOS:
# _orangebox, hidden, without a password, a shell or a home. Run by
# "sudo make install"; running it again changes nothing.
#
# DSCL and ID name the two programs it calls, for the tests.
set -eu

DSCL=${DSCL:-/usr/bin/dscl}
ID=${ID:-/usr/bin/id}
NAME=_orangebox

if [ "$("$ID" -u)" != 0 ]; then
	echo "create-account.sh must run as root" >&2
	exit 1
fi

have_user=no
have_group=no
if "$DSCL" . -read "/Users/$NAME" >/dev/null 2>&1; then have_user=yes; fi
if "$DSCL" . -read "/Groups/$NAME" >/dev/null 2>&1; then have_group=yes; fi

if [ "$have_user" = yes ] && [ "$have_group" = yes ]; then
	echo "the account $NAME already exists"
	exit 0
fi

# id_of prints the id of the record named NAME in a listing of names and ids.
id_of() {
	awk -v name="$NAME" '$1 == name { print $NF; exit }'
}

users=$("$DSCL" . -list /Users UniqueID)
groups=$("$DSCL" . -list /Groups PrimaryGroupID)

# One of the two may be left from a run that was interrupted: the other
# takes its id. Otherwise both get the lowest id from 300 that neither a
# user nor a group has; macOS keeps the ids below 500 for system accounts.
id=
if [ "$have_user" = yes ]; then id=$(echo "$users" | id_of); fi
if [ "$have_group" = yes ]; then id=$(echo "$groups" | id_of); fi
if [ -z "$id" ]; then
	taken=$(printf '%s\n%s\n' "$users" "$groups" | awk '{ print $NF }')
	id=300
	while [ "$id" -lt 500 ] && echo "$taken" | grep -qx "$id"; do
		id=$((id + 1))
	done
	if [ "$id" -ge 500 ]; then
		echo "no free id between 300 and 499 for the account $NAME" >&2
		exit 1
	fi
fi

if [ "$have_group" = no ]; then
	"$DSCL" . -create "/Groups/$NAME"
	"$DSCL" . -create "/Groups/$NAME" PrimaryGroupID "$id"
	"$DSCL" . -create "/Groups/$NAME" RealName "orangebox audit trail daemon"
	"$DSCL" . -create "/Groups/$NAME" Password "*"
fi
if [ "$have_user" = no ]; then
	"$DSCL" . -create "/Users/$NAME"
	"$DSCL" . -create "/Users/$NAME" UniqueID "$id"
	"$DSCL" . -create "/Users/$NAME" PrimaryGroupID "$id"
	"$DSCL" . -create "/Users/$NAME" UserShell /usr/bin/false
	"$DSCL" . -create "/Users/$NAME" NFSHomeDirectory /var/empty
	"$DSCL" . -create "/Users/$NAME" RealName "orangebox audit trail daemon"
	"$DSCL" . -create "/Users/$NAME" Password "*"
	"$DSCL" . -create "/Users/$NAME" IsHidden 1
fi
echo "created the account $NAME with id $id"
