# Threat model

orangebox keeps a record of what an AI coding agent did, made where the
agent cannot reach it, and makes any later change to that record
detectable. It does not block anything: stopping a tool call is the job of
the harness's own permission system. This document says who orangebox
defends the record against, what each of them can and cannot do, and which
limits are accepted.

## How the record is kept

- The harness (Claude Code) runs `orangebox hook` on every event, from a
  managed settings file under `/etc/claude-code/` that user and project
  settings cannot remove or switch off. `PreToolUse` fires before any
  permission check, so a tool call is recorded whether or not it is then
  allowed.
- The hook hands the event to `orangeboxd` over a Unix socket and, for
  every event, waits until the daemon has written the entry. A command is
  therefore on record before it runs, including a command that attacks the
  recorder.
- `orangeboxd` runs as its own system user, `orangebox`. The log lives in
  `/var/lib/orangebox/` (directory `0750`, files `0640`, owner
  `orangebox`), so members of group `orangebox` can read it and only the
  daemon can write it. The current key is in `seal.key`, mode `0600`.
- Every entry carries the SHA-256 hash of its body and of the entry before
  it, and an HMAC of its hash under a key that changes with every entry.
  The key that starts the chain, the root key, is printed once by
  `orangebox init` and not kept: the key file holds it only until the
  daemon writes its first entry (but see the limit on SSDs below).

## Actors

### The agent, running as your user

This is the case orangebox is built for. The agent can do anything your
user can, but it does not have root.

It can:

- Submit extra events to the intake socket, which accepts any local user.
  Each carries the sender's uid and pid, so a forged event adds noise and
  removes nothing.
- Flood the intake. Your hooks and the agent share a uid, so the daemon
  cannot tell them apart and does not drop events by rate. Flooding is made
  loud instead: a sustained rate above 200 events per second for 5 seconds
  from one uid raises the critical finding `intake-flood`, one uid may hold
  at most 64 connections at once, and below a free-space floor (the larger
  of 512 MiB and 5 percent of the file system) the daemon raises
  `storage-low` and stops storing raw event bodies and tool responses,
  keeping the normalized fields and hashes.
- Keep the detection queue full. Events are then still recorded, but not
  analysed; an `analysis-limit` finding says how many were skipped.
- Stop the desktop notifier, which runs as your user, or occupy your
  user's four slots on the alert stream so that the notifier cannot
  connect. The daemon records `alert-subscribers-full` in the log and sends
  it to the webhook, but it cannot reach your desktop then. The webhook,
  sent by the daemon itself, is the alert channel the agent cannot stop.
- Read the whole log, if your user is in group `orangebox` (which
  `orangebox init` arranges, so that you can read it). Whatever secrets
  passed through the agent's commands are in the log. It can also read
  `/etc/orangebox/config.toml`, including a webhook URL and any token in
  it, and post to that endpoint itself.
- Get a command past the detection rules (see the known gaps in
  [rules.md](rules.md)). The command is still recorded.
- Do things through programs it started earlier. orangebox records what
  the harness reports: the command that starts a script or a background
  job, not each thing that program does afterwards.

It cannot:

- Change, delete or reorder anything in the log, or read the key.
- Unregister the hooks: they are in root's managed settings, and
  `disableAllHooks` in user or project settings does not reach managed
  hooks. Writing `disableAllHooks` to a settings file raises
  `oversight-tamper` anyway.
- Change the daemon's configuration or rules, both owned by root.
- Stop the daemon, which runs as another user under systemd.

### A process that took over the daemon's account

A bug in the daemon, or a mistake in the system's configuration, could give
an attacker the `orangebox` account. That account owns the log and the
current key.

It can:

- Read and delete the log, and stop the daemon.
- Delete the newest entries, back to any point.
- Write new entries that verify, from the current key onward: every entry
  written after the takeover is suspect.
- Prune old segments as the retention setting does; a prune by someone
  holding the current key cannot be told apart from a legitimate one.

It cannot:

- Compute the key of any entry written before the takeover, so it cannot
  change or remove anything in the middle of the history without the
  signatures failing.
- Cut off the newest entries and leave a log that both verifies and keeps
  running. Entries the daemon writes after a cut link to the removed entry,
  or carry a sequence number past it, and either is a break.
- Use `orangebox init` or `orangebox rekey`, which run as root, against
  root: they handle the files in the state directory through file
  descriptors, never follow links there, and check what they open.

### Root

An agent with `sudo` is root. Nothing on a machine can stop root from
deleting files, so the guarantee against root is that it cannot change the
past unnoticed, not that it cannot destroy it.

Root can do everything the daemon's account can, and also:

- Delete the log and the key, uninstall orangebox, remove the hooks from
  the managed settings, or change the rules and configuration. From then
  on, nothing new is recorded.
- Replace the whole log with a new one under a new key. `orangebox verify`
  with your key then fails: every key you give must match a chain in the
  log.
- Cut off the newest entries and stop the daemon for good, so that the
  log simply ends at an earlier point. Only a copy of `orangebox head` kept
  elsewhere shows what was lost.

Root cannot change or remove anything in the middle of the history, or
recompute the signatures of entries written before it took over, without
`orangebox verify` reporting it.

### Someone with the disk offline

Someone who reads the disk with the machine off, from a stolen laptop, a
backup or another operating system, can read everything unless the disk is
encrypted, and holds the current key from `seal.key`. That is what the
daemon's account holds, with the same limits. Key bytes that remain in
freed disk blocks (see below) may give such a person older keys as well.
Full-disk encryption closes this case while the machine is off.

### Other local users

Every local user can submit events, each recorded with that user's uid.
Users outside group `orangebox` cannot read the log or subscribe to the
alert stream.

## Why the key changes with every entry

The key for entry `s+1` is HMAC-SHA256 of the key for entry `s` and a fixed
label. That function cannot be run backwards: holding one key gives every
later key and none of the earlier ones. The daemon keeps only the key for
the next entry, and overwrites the key file as soon as an entry is written,
before it acknowledges the event.

Whoever takes the key at some moment therefore holds only the key for the
entry after the newest one. To change an entry already written, they would
have to give it a valid HMAC, which needs that entry's key, which they
cannot compute. The hashes alone would not be enough: anyone can recompute
a hash chain, which is why `orangebox verify --no-key` catches only
careless edits and a check with your root key is the one that counts.

A key that changed with time instead, say every minute, would leave a
window in which the key on disk could still sign entries already written:
whoever took over in that minute could rewrite it. Changing the key with
every entry leaves no such window. The `PreToolUse` hook returns only
after the key that sealed its entry is gone, so the command that attacks
the recorder is itself on record, sealed with a key its author never saw.

## What verify checks

`orangebox verify` reads the whole log:

- Without a key: that each entry matches its hash, links to the entry
  before it and carries the next sequence number; where history starts; the
  time of the last entry; every gap longer than three heartbeats (three
  minutes by default), labelled clean when the daemon stopped or the machine
  suspended before it, and unclean otherwise (a crash, a power loss, a
  kill); and every time the clock stepped back.
- With your keys (`--key-file`, or typed at the prompt): every signature,
  from the root key of each chain on. The keys may be given in any order,
  and every key must match a chain of the log. A key that matches nothing
  fails the check: the log may have been cut back to before that key's
  rekey, or replaced.

The exit status is 0 when the log passed, 1 when it failed, and 2 when it
passed with warnings: unclean gaps, or a rekey that did not take effect.

`orangebox status` checks the chain of the newest 1,000 entries only, as a
quick look; `orangebox verify` checks everything.

## What rekey is for

`sudo orangebox rekey` starts a new chain with a new root key, which it
prints once. The daemon writes a `rekey` entry, sealed by the old chain,
that hands over to the new one; it needs the daemon running for that.

Use it when you lost the root key, when someone may have seen the key, or
to rotate keys on a schedule. After a lost key, the old chain's signatures
can no longer be checked: `verify` with the new key checks everything after
the rekey, lists the entries before it as not verified by any key given,
and exits 1, because it cannot tell a missing key from a chain rewritten
from its first entry. Rekey does not help while an
attacker still has root: the new key passes through the daemon's state
directory on its way in.

Keep every key. The old key verifies the entries before the rekey and the
new key those after it. Always give `verify` every key you hold for the
log. A log cut back to before a rekey passes if you do not give the later
key, because verify cannot know about a key it was never given.

## Accepted limits

- **Root can cut the tail or replace everything.** The defences are a
  copy of `orangebox head` kept off the machine, on a schedule, and
  `verify` with all your keys.
- **Key bytes on SSDs and copy-on-write file systems.** The key file is
  overwritten in place, but an SSD's flash translation layer or a
  copy-on-write file system (btrfs, ZFS) can keep the old bytes in freed
  blocks. That includes the root key itself, which is in the key file
  until the first entry is written, and the new root key during a rekey.
  Someone who recovers an old key from the raw device can forge entries
  from that key's position on.
- **A power loss can leave the key file ahead of the log.** Entries and the
  key file reach the disk in batches of up to 100 ms, and after a power
  loss the key file can be ahead of the last entry that made it to disk.
  The daemon then continues from the key's position and records a critical
  `key-log-mismatch` that says a power loss can cause it, and `verify`
  reports a sequence break at that point, for example:

  ```text
  Hash chain:  FAILED (1 break in 41 entries)
               seq 38 follows seq 36 in 20261220-000000000001.jsonl
  ```

  The same picture can come from tampering, so look at what the log shows
  around that time.
- **Flooding is loud, not prevented** (see the agent's section above).
- **Analysis can be skipped.** While the detection queue is full, events
  are recorded but not analysed, and a finding says how many.
- **Desktop notifications are best effort.** A process running as your user
  can stop the notifier or take its slots. Configure the webhook if alerts
  matter.
- **No secret redaction.** Redaction would weaken the log as evidence, so
  the log holds whatever the agent's commands, file writes and prompts
  held, readable by group `orangebox`.
- **The content of downloaded files is unseen.** The daemon never reads
  your files; it knows only what events tell it.
- **A failing recorder fails open.** When the daemon is not running, the
  hook exits 0 silently and the event is lost. Socket activation queues
  events across a restart; a longer outage shows in `verify` as a gap.
- **A retention prune by someone holding the current key is
  indistinguishable from a legitimate one.**
- **Linux with systemd only.**
