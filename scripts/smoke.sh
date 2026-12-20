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
if grep -qF "$token" <<<"$log"; then
	echo "ok: the log shows the Bash call"
	printf '%s\n' "$log"
else
	echo "the log since $since has no Bash call with $token; all entries since then:" >&2
	orangebox log --since "$since" >&2 || true
	failed=1
fi

verify_status=0
orangebox verify --no-key || verify_status=$?
case $verify_status in
0) echo "ok: orangebox verify --no-key exited 0" ;;
2)
	echo "orangebox verify --no-key exited 2: the hash chain is intact, but the log has an unclean gap (a crash, a power loss or a kill); without a key, that is the only warning verify gives. See the report above. Counted as FAIL: this test needs a clean log." >&2
	failed=1
	;;
*)
	echo "orangebox verify --no-key exited $verify_status: the log did not verify; see the report above." >&2
	failed=1
	;;
esac

if ((failed)); then
	echo FAIL
	exit 1
fi
echo PASS
