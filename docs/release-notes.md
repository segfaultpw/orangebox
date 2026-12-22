# orangebox 0.1.0 (beta)

The first release. orangebox records what an AI coding agent runs, reads
and writes in a sealed, hash-chained log the agent cannot change, and flags
what looks dangerous. It is a paper trail, not a gate: it blocks nothing.

**What to expect**

- Linux with systemd: `.deb`, `.rpm`, an archive, and a PKGBUILD for Arch.
- macOS, Intel and Apple Silicon: one archive. Download it with `curl`, as
  the README shows: it is not signed by a developer Apple knows, and macOS
  refuses such programs when they come from a browser.
- Claude Code is what it is used with every day. Support for Codex, Gemini
  CLI and OpenCode is experimental: it was written from their sources and
  documentation and has not been seen recording a real session.
- `sudo orangebox init` prints a recovery key once. Keep it off the
  machine: it is what proves later that the log was not changed.
- The log keeps secrets as they were unless you set `redact_secrets`.
- The formats may still change before 1.0.

Read the limits in the README and `docs/threat-model.md` before you rely
on it. Report vulnerabilities as SECURITY.md says.
