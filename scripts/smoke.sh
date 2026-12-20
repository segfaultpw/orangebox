#!/usr/bin/env bash
# Smoke test of an installed orangebox against a real Claude Code session.
# Needs: orangebox installed and initialised, orangeboxd running, your user
# in group orangebox (log in again after "sudo orangebox init"), and an
# authenticated claude. It asks Claude to run one echo command, then checks
# that the command is in the log and that the hash chain verifies.
# Prints PASS or FAIL and exits 0 or 1.
set -euo pipefail

missing=()
command -v orangebox >/dev/null 2>&1 || missing+=("orangebox is not on PATH: install it (see README.md)")
command -v claude >/dev/null 2>&1 || missing+=("claude is not on PATH: install and log in to Claude Code")
if command -v systemctl >/dev/null 2>&1; then
	systemctl is-active --quiet orangeboxd.service ||
		missing+=("orangeboxd.service is not active: run sudo orangebox init, or sudo systemctl start orangeboxd.service")
else
	missing+=("systemctl not found: orangebox needs systemd")
fi
grep -qx orangebox <<<"$(id -nG | tr ' ' '\n')" ||
	missing+=("$(id -un) is not in group orangebox in this session: log out and back in after sudo orangebox init")
if command -v orangebox >/dev/null 2>&1; then
	status=$(orangebox status 2>&1 || true)
	grep -q '^ok    daemon' <<<"$status" || missing+=("orangebox status does not report the daemon as ok")
	grep -q '^ok    hooks' <<<"$status" || missing+=("orangebox status does not report the hooks as ok")
fi
if ((${#missing[@]} > 0)); then
	printf 'missing: %s\n' "${missing[@]}" >&2
	echo FAIL
	exit 1
fi

token="orangebox-smoke-$RANDOM$RANDOM"
since=$(date -u +%Y-%m-%dT%H:%M:%SZ)
out=$(mktemp)
trap 'rm -f "$out"' EXIT

failed=0
echo "asking claude to run: echo $token"
if ! timeout 300 claude -p "run: echo $token" >"$out" 2>&1; then
	echo "claude -p did not finish successfully; its output:" >&2
	cat "$out" >&2
	failed=1
fi

log=$(orangebox log --since "$since" --tool Bash --grep "$token" 2>&1) || true
if grep -q "echo $token" <<<"$log"; then
	echo "ok: the log shows the Bash call"
	printf '%s\n' "$log"
else
	echo "the log since $since has no Bash call with $token; all entries since then:" >&2
	orangebox log --since "$since" >&2 || true
	failed=1
fi

if orangebox verify --no-key; then
	echo "ok: orangebox verify --no-key exited 0"
else
	echo "orangebox verify --no-key exited $?" >&2
	failed=1
fi

if ((failed)); then
	echo FAIL
	exit 1
fi
echo PASS
