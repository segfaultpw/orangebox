# Threat model

orangebox keeps a record of what an AI coding agent did, made where the
agent cannot reach it. An agent running as your user can add to the record
but cannot change or delete what is already in it. A process with root, or
with the daemon's account, can delete the record or cut off its newest
entries, but cannot change or remove anything in the middle of the history
without `verify` noticing, except from a key state it recovers or reads
while it is on disk (see the accepted limits). Cutting off the newest
entries shows only against copies of `orangebox head` kept off the
machine, and only back to the newest copy. orangebox does not block
anything: stopping a tool call is the job of the harness's own permission
system. This document says who orangebox defends the record against, what
each of them can and cannot do, and which limits are accepted.

## How the record is kept

- The harness (Claude Code) runs `orangebox hook` on the events listed in
  the README, from a managed settings file under `/etc/claude-code/` that
  user and project settings cannot remove or switch off. `PreToolUse`
  fires before any permission check, so a tool call is recorded whether or
  not it is then allowed. A shell command that a skill or a slash command
  injects while it loads is no tool call: it fires `PreSkillShellCommand`,
  after the harness's permission check, so only the injected commands that
  were let through are recorded.
- The hook hands the event to `orangeboxd` over a Unix socket and waits at
  most 400 ms for the daemon to confirm the entry; the whole hook process
  is designed to finish within 500 ms. Normally the confirmation takes a
  few milliseconds, so a command is on record before it runs, including a
  command that attacks the recorder. Past 400 ms the hook gives up, so the
  agent is never held up for longer than that, and the tool runs; the
  event, if it was sent, is written after the tool may have started. See
  the accepted limits.
- `orangeboxd` runs as its own system user, `orangebox`. The log lives in
  `/var/lib/orangebox/` (directory `0750`, files `0640`, owner
  `orangebox`), so members of group `orangebox` can read it and only the
  daemon can write it. The current key state is in `seal.key`, mode
  `0600`.
- Every entry carries the SHA-256 hash of its body and of the entry before
  it, and an HMAC of its hash under a key that changes with every entry.
- The key shown to you, the root key R, is never written to disk and never
  reaches the daemon. `orangebox init` derives from it the seal start
  state S, which seals the first entry, and a separate tag key T, which
  names the chain. The daemon gets S only. See [Keys and
  chains](#keys-and-chains).

## Keys and chains

The derivations are those of `internal/seal`, with HMAC-SHA256(key,
message):

- S = HMAC-SHA256(R, `orangebox seal`), the seal start state.
- T = HMAC-SHA256(R, `orangebox tag`), the tag key.
- The key of a chain's first entry is S; the key of each next entry is
  HMAC-SHA256(previous key, `orangebox-ratchet`).
- The tag of chain number o is the hex HMAC-SHA256(T, `orangebox chain`
  followed by o as 8 bytes big endian).

A chain is the run of entries sealed from one root key. `init` starts
chain 0; each `rekey` that takes effect starts the next. Every segment
begins with a `segment_header` entry that names the chain in force (its
number, the seq of its first entry, and its tag) and lists every chain
before it; a `rekey` entry, sealed by the old chain, names the chain it
starts. The tags are public, but only the holder of a chain's root can
compute one, so a tag ties a root key to its chain number: nobody without
the root can make a chain pass under another number, or make up a chain
that your keys would vouch for. The formats are in
[protocol.md](protocol.md#keys).

### Why the key changes with every entry

The ratchet step cannot be run backwards: holding one key state gives
every later state of its chain and none of the earlier ones, and no state
gives R or T. The daemon keeps only the state for the next entry and
overwrites the key file as soon as an entry is written, before it
acknowledges the event. (Two exceptions are described in
[protocol.md](protocol.md#one-connection-one-event): a key file that
cannot be written, which leaves the state that sealed an acknowledged
entry on disk until the next append, and the moment between a rekey entry
and its sync.)

Whoever takes the key state at some moment therefore holds only the state
for the entry after the newest one. To change an entry already written,
they would need that entry's key, which they cannot compute. The hashes
alone would not be enough: anyone can recompute a hash chain, which is why
`orangebox verify --no-key` catches only careless edits and a check with
your keys is the one that counts.

A key that changed with time instead, say every minute, would leave a
window in which the key on disk could still sign entries already written:
whoever took over in that minute could rewrite it. Changing the key with
every entry leaves no such window. When the daemon confirms a `PreToolUse`
event within the hook's 400 ms, the hook returns only after the key that
sealed its entry is gone, so the command that attacks the recorder is
itself on record, sealed with a key its author never saw. When it does not
(see the accepted limits), the command may run first.

### What each kind of key state allows

- **The current key state** (chain n, next seq q): seal any entry of chain
  n from seq q on. It cannot seal anything at an earlier seq or in another
  chain, and it cannot compute a tag, so it cannot name a chain other than
  the one the log is in. A rekey entry to a key of its own making leaves
  entries that do not verify with your keys.
- **A stale key state** (chain j at seq q, copied earlier): rewrite the
  log from seq q on, in chain j. When chain j is the newest chain, the one
  in force, the rewrite passes `verify` with every key you hold, because no
  later chain exists whose key could be left over. This is the likely case:
  `seal.key` is overwritten after every entry, so most copies of it that a
  backup, an SSD or a copy-on-write file system leaves behind are states of
  the current chain. Giving `verify` more keys does not protect the current
  chain. What does: a copy of `orangebox head` that left the machine after
  seq q (the rewrite changes the hash at that seq), and a rekey, which
  makes every older state stale against a key you hold. When chain j is
  older than the newest chain, the rewrite passes only for anyone who
  verifies without a later chain's key; with every key given, each later
  chain's key matches nothing and the run fails ("key number N matches
  nothing in this log"). It cannot give chain j another number: "key
  number N verifies the entries from seq X on, but it is not the key of
  chain O, which the log says they are in".
- **A chain's start state S**: the same as a stale state at the chain's
  first entry, so the whole chain can be rewritten, also at another start
  seq.
- **R or T**: never on disk and never in the daemon, so no account on the
  machine holds them unless it reads them from you.

## Actors

### The agent, running as your user

This is the case orangebox is built for. The agent can do anything your
user can, but it does not have root.

It can:

- Submit extra events to the intake socket, which accepts any local user.
  Each carries the sender's uid and pid, so a forged event adds noise and
  removes nothing.
- Flood the intake. Your hooks and the agent share a uid, so the daemon
  cannot tell them apart and drops nothing for its rate. Instead:
  - a rate above `flood.events_per_second` (default 200) that lasts
    `flood.sustain_seconds` (default 5) raises the critical finding
    `intake-flood`, at most once per uid every 60 seconds, told again
    while the flood lasts and once more when it ends;
  - one uid may hold `flood.max_conns_per_uid` connections (default
    1,024); at the cap the uid's oldest connection that has not sent a
    whole message is closed without an ack, and when every one has, the
    new connection is closed unread, both counted in `intake-conns-full`.
    A hook whose connection is closed sends its event once more; one
    closed twice loses its event;
  - one uid's messages larger than 64 KiB share a budget of 64 MiB: each
    such read reserves room for the largest message allowed (about 4 MiB,
    so about 16 at a time whatever their real size); a reader that finds
    no room before its read deadline is closed without an ack and counted
    in `intake-bytes-full`.
  A message on a connection closed by eviction or by the byte budget is
  not recorded unless its sender sends it again; the hook does so once.
- Delay its own record. Messages of at most 64 KiB are written ahead of
  larger ones, so a small event waits behind at most one large append plus
  the small entries already queued. A flood of small messages, which queue
  up with the hook's own, can still make the daemon take longer than the
  hook's 400 ms, so that the next command runs before it is on record, or,
  if the hook's connection is closed twice at the cap, is not recorded at
  all. That is one reason flooding is made loud.
- Reduce the record of its own large file writes. A hook event larger
  than 64 KiB (a `Write` or `Edit` with large content, a `PostToolUse`
  with a large response) is itself a large message. While the agent's own
  large messages hold the uid's 64 MiB budget, such an event waits for
  room; after at most 250 ms of its 400 ms the hook sends a reduced copy
  under 64 KiB instead, which the daemon reads without the budget and
  writes ahead of large messages. The record of the write is then the
  copy: the tool, the path and the beginning of the content, with the rest
  only as its size and SHA-256 (see
  [protocol.md](protocol.md#reduced-copies)). What was cut is not analysed
  by detection and cannot be read later. If the whole event did reach the
  daemon and only its acknowledgement was late, both are in the log and the
  hashes tie them together. The flood raises `intake-bytes-full` and
  usually `intake-flood`; a flood of small messages on top can still delay
  or keep out the copy itself, as for any event.
- Fill the disk. Below the storage floor (the larger of
  `storage.floor_bytes`, default 512 MiB, and `storage.floor_percent`,
  default 5 percent of the file system holding the log and counting for at
  most 5 GiB) the daemon
  raises the critical finding `storage-low` and stores new events without
  their raw body: the normalized fields stay (session, tool, command,
  paths, URLs, working directory), with the size and SHA-256 of the raw
  event, but the content of file writes and tool output is not kept.
  Detection still sees the whole event. The daemon returns to normal, with
  `storage-recovered`, once free space is a tenth of the floor above it.
  If free space reaches zero, appends fail: hooks are still acknowledged,
  the events are lost, and only a later `refused` entry gives how many
  were lost and between which times. The floor is measured on the space
  available to unprivileged users and the daemon is not root, so blocks
  reserved for root do not help; when the log shares a file system with
  your files, the agent can drive free space to zero. A separate file
  system for `/var/lib/orangebox`, or a disk quota on your own account
  that keeps it short of the floor, prevents that.
- Keep the detection queue full. Events are then still recorded, but not
  analysed; an `analysis-limit` finding says how many were skipped.
- Stop the desktop notifier, which runs as your user, or occupy your
  user's four slots on the alert stream so that the notifier cannot
  connect. The daemon records `alert-subscribers-full` in the log and sends
  it to the webhook, but it cannot reach your desktop then. The webhook,
  sent by the daemon itself, is the alert channel the agent cannot stop.
  It can crowd it: at most 1,024 alerts wait for delivery, and a burst of
  findings the agent raises on purpose pushes older ones out unsent. The
  burst is itself delivered and recorded.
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
- Have the harness run commands that are not tool calls. The harness runs
  commands it reads from files your user can write: hooks in project and
  user settings, `statusLine`, `apiKeyHelper`, the commands of MCP servers.
  The write of such a file is recorded, and a write to a settings file
  raises `oversight-tamper`; the runs that follow are the harness's own and
  are not events.

It cannot:

- Change, delete or reorder anything already in the log, or read the key
  state.
- Edit the hook registration: it is in root's managed settings, and
  `disableAllHooks` in user or project settings does not reach managed
  hooks. Writing `disableAllHooks` to a settings file raises
  `oversight-tamper` anyway. This is not the same as being unable to keep
  the hooks from running; see the next section.
- Change the daemon's configuration or rules, both owned by root.
- Stop the daemon, which runs as another user under systemd.

#### What can keep the hooks from running

orangebox records what the harness reports, and the harness is a program
of your user: it lives in your home directory and decides for itself which
settings apply. The agent cannot edit root's settings file, but it has
ways to start a session, or continue one, in which the hooks in that file
do not run. Each of them takes a tool call, which is recorded, and most
raise `oversight-tamper`; after it, recording stops and nothing says so.

- **Another managed source wins.** Claude Code uses one source of managed
  settings. Per its documentation, settings delivered by its server (for
  an organisation account, or through a gateway login) come first, and
  when they are present the files under `/etc/claude-code/` are not used
  at all. `orangebox status` reads the file and cannot see this. If your
  account has server-managed settings, the hooks have to be registered
  there.
- **The cache of that source is yours to write.** The harness keeps the
  settings its server delivered in `~/.claude/remote-settings.json` and
  can apply that file at startup. A write to it raises `oversight-tamper`.
  Whether a made-up cache is honoured for an account that has no
  server-managed settings has not been tested.
- **The harness can be replaced or wrapped.** `~/.local/bin/claude` and
  `~/.local/share/claude` belong to your user. A write there raises
  `oversight-tamper`; an install somewhere else (npm, a version manager)
  is not watched, and neither is a shell alias or a `PATH` entry ahead of
  it, beyond the `persistence-shell-rc` finding for the startup file.
- **Flags and namespaces.** A session started with `--bare` skips hook
  discovery; whether that includes managed hooks has not been tested. A
  session started inside a user namespace that hides `/etc/claude-code`
  never sees the file.
- **Limits on the running session.** `prlimit --pid` on the harness can
  leave it unable to start a hook process, and a hook that does not start
  is treated as no hook. This raises `oversight-tamper`.

What to do about it: read `oversight-tamper` findings as the possible end
of the record, not as one more alert; send them somewhere the agent
cannot reach (the webhook); and after one, look at whether entries kept
arriving from that session. A session that goes quiet after such a finding
while the agent kept working is the sign.

#### Other harnesses

The same holds for the other harnesses, with their own details. Each was
read at one version (Codex 0.178, Gemini CLI 0.73, OpenCode 2.5.1), from
its source and the documentation it ships, and then run in a container
without a network, with the files `orangebox harness install` writes.

Codex and Gemini CLI loaded those files and ran the hook for the start of
the session, the prompt and the end of the session, and took a hook that
prints nothing as a success. Neither was run against a model, so their
tool events are as the schemas describe them and were not seen live.
OpenCode was run against a stand-in model that asked for one tool after
another, so its tool events were seen. What follows is what the sources
say, and for OpenCode what that run showed.

Codex:

- **System hooks are managed.** Hooks in `/etc/codex/hooks.json` are
  trusted without review and a user cannot disable them one by one.
  Hooks as a whole are a feature that a `config.toml` or a `-c` flag turns
  off, which is why install also requires `features.hooks = true` in
  `/etc/codex/requirements.toml`. `orangebox status` fails when that
  requirement is not there.
- **Managed requirements from elsewhere.** Codex also takes requirements
  from its cloud for a business account, and from MDM on macOS. How those
  combine with the system file was not tested.
- **Tools without hooks.** Codex's hooks cover the shell, `apply_patch`,
  MCP tools and its other local tools. Its documentation lists what they
  do not cover: hosted tools such as web search, and input written to a
  command that is already running (`write_stdin`), which can be a whole
  shell session typed into one recorded `bash`.
- **A patch through the shell.** A patch that reaches `apply_patch` by way
  of a shell command is recorded as that command, and as the patch when
  Codex intercepts it.

Gemini CLI:

- **A user can disable a hook by name.** The system settings file wins
  over a user's and a project's for single values, so `hooksConfig.enabled`
  cannot be turned off below it. The list `hooksConfig.disabled` is the
  union of all files, and a hook named there does not run: one line in
  `~/.gemini/settings.json`, which the agent can write, or the `/hooks
  disable` command, stops the recording. A write to that file raises
  `oversight-tamper`, and `orangebox status` reads the file of the user
  who runs it and fails when it names the recorder's hook. It does not
  read a project's `.gemini/settings.json`.
- **An untrusted folder runs no hooks.** Per its documentation, a session
  in a folder the user did not trust runs none of the configured hooks,
  the system's included. In the test above, a non-interactive run in an
  untrusted folder refused to start at all.
- **Another settings file.** `GEMINI_CLI_SYSTEM_SETTINGS_PATH` names the
  system settings file. A session started with it set reads another file.
- **Events not taken.** `BeforeModel`, `AfterModel` and
  `BeforeToolSelection` fire for every request to the model and carry the
  whole conversation; orangebox does not register on them, so what the
  model answered is recorded only as the tool calls it made and the final
  text of the turn is not recorded at all.
- **`SessionEnd` is not waited for.** Gemini CLI does not wait for that
  hook, so the last event of a session may be missing.
- **Subagents.** Whether the tool calls of a subagent fire `BeforeTool`
  was not tested, and the events carry no agent identifier.

OpenCode:

- **A plugin, not a hook command.** The recorder is the plugin
  `/etc/opencode/plugins/orangebox.js`, which OpenCode loads for every
  user. It runs inside the OpenCode server, as your user, and hands each
  event to `orangebox hook`. It waits for that program before a tool
  runs, for 1.5 seconds at most.
- **A configuration can turn a plugin off by its id.** `"-orangebox"` in
  `plugins` of a user's or a project's `opencode.json` turns the plugin
  off. The system configuration is applied last, so install names the
  plugin in `/etc/opencode/opencode.json`, and with that entry the plugin
  loaded in the test although both a user's and a project's file turned
  it off. `orangebox status` fails when the entry is not there. An
  `/etc/opencode/opencode.jsonc` is not rewritten: the command says to add
  the entry by hand.
- **Another plugin runs beside it.** A plugin of a project
  (`.opencode/plugins/`) or of the user (`~/.config/opencode/plugins/`) has
  the same hooks. Hooks run in plugin order and a later one sees what an
  earlier one changed, so such a plugin can replace a tool's input after
  the recorder read it, and the tool then runs something the record does
  not show. A write to those directories or to an `opencode.json` raises
  `oversight-tamper`.
- **Policies.** A managed policy that denies `plugin.use` for local
  plugins keeps the recorder's from loading as well. How a policy from
  the OpenCode Console combines with the system directory was not tested.
- **Subagents are recorded.** A subagent is a session of its own; its
  tool calls reached the plugin with that session's id, and the entry of
  its start names the session that started it.
- **Code mode.** The `execute` tool runs a JavaScript program that can
  call tools and make HTTP requests. The program's text is recorded and
  scanned for indicators; it is not analysed as a shell command, and
  whether the tool calls it makes reach a plugin's hooks was not seen.
- **Events not taken.** What the model answered is recorded only as the
  tool calls it made. A session the server already had when the plugin
  loaded has no entry for its start; its first entry is a prompt.
- **A remote server.** With `--server`, the tools run on another machine,
  and so does the plugin that would record them.

For all three, `/etc/codex`, `/etc/gemini-cli` and `/etc/opencode` are
watched like `/etc/claude-code`, and the files in the home directory and
the project that hold hooks, plugins or the switches for them
(`~/.codex/config.toml`, `~/.codex/hooks.json`, `~/.gemini/settings.json`,
`opencode.json` and `plugins/` under `~/.config/opencode` and `.opencode`)
like `~/.claude/settings.json`.

### A process that took over the daemon's account

A bug in the daemon, or a mistake in the system's configuration, could give
an attacker the `orangebox` account. That account owns the log and the
current key state, and at each rekey it receives the new chain's start
state.

It can:

- Read and delete the log, and stop the daemon. Stopping it shows as gaps;
  deleting every segment, or every readable header, loses the log's chains
  (below), which fails verify.
- Everything the current key state allows: delete the newest entries back
  to any point, and write new entries that verify, from the current state
  onward. Every entry written after the takeover is suspect.
- Write a chain it is starting at a rekey as it likes, or swap the start
  state in the offer for one of its own. `orangebox rekey` checks the
  handover before it prints the new key: when the new chain's first entry
  is not sealed with the start state of the key it made, or the `rekey`
  entry gives the chain another tag, it prints no key and exits 1, and
  `verify` with your keys fails from that chain on.
- Prune old segments as the retention setting does. A prune by someone
  holding the current key state cannot be told apart from a legitimate
  one. In the extreme it deletes everything before the current entry and
  writes a first header that copies the real chain list (the tags are
  public) and a prune entry for what it removed: `verify` passes, shows "History: starts at seq N" and names
  your older keys as the keys of pruned chains. Only comparing where the
  history starts with your retention setting catches it; `orangebox
  status` shows the setting and the date of the oldest segment, and
  `verify` shows the newest prune entry.

It cannot:

- Compute the key of any entry written before the takeover, so it cannot
  change or remove anything in the middle of the history without the
  signatures failing.
- Compute a tag. It cannot give a chain another number, invent a pruned
  chain to account for a key of yours, or make a chain your keys vouch
  for under any number but the one `orangebox rekey` offered.
- Cut off the newest entries and leave a log that both verifies and keeps
  running. Entries the daemon writes after a cut link to the removed entry,
  or carry a sequence number past it, and either is a break. If the cut
  removes a rekey, the cut chain's key matches nothing and `verify` with
  every key fails.
- Use `orangebox init` or `orangebox rekey`, which run as root, against
  root: they handle the files in the state directory through file
  descriptors, never follow links there, and check what they open.

### Root

An agent with `sudo` is root. Nothing on a machine can stop root from
deleting files, so the guarantee against root is that it cannot change the
past unnoticed, not that it cannot destroy it.

Root can do everything the daemon's account can, and also:

- Delete the log and the key state, uninstall orangebox, remove the hooks
  from the managed settings, or change the rules and configuration. From
  then on, nothing new is recorded.
- Replace the whole log with a new one under a new key. `orangebox verify`
  with your keys then fails: every key you give must seal a chain in the
  log or be the key of a chain its first header lists as pruned.
- Cut off the newest entries and stop the daemon for good, so that the
  log simply ends at an earlier point. If no rekey is cut, only a copy of
  `orangebox head` kept elsewhere shows what was lost, and only up to the
  newest copy that left the machine.
- Read a seal start state or a stale key state from disk, in the windows
  listed under the accepted limits, or from freed blocks on the raw
  device. What that allows is listed under [What each kind of key state
  allows](#what-each-kind-of-key-state-allows).

Apart from that, root cannot change or remove anything in the middle of
the history, or recompute the signatures of entries written before it
took over, without `orangebox verify` reporting it.

### Someone with the disk offline

Someone who reads the disk with the machine off, from a stolen laptop, a
backup or another operating system, can read everything unless the disk is
encrypted, and holds the current key state from `seal.key`. That is what
the daemon's account holds, with the same limits. Key states that remain
in freed disk blocks may give such a person older ones as well. Full-disk
encryption closes this case while the machine is off.

### Other local users

Every local user can submit events, each recorded with that user's uid,
and is subject to the same per-uid limits. Users outside group `orangebox`
cannot read the log or subscribe to the alert stream.

## What verify checks

`orangebox verify` reads the whole log:

- Without a key: that each entry matches its hash, links to the entry
  before it and carries the next sequence number; that the log starts with
  a segment header that names its chain; that headers and rekey entries
  name their chains consistently (chain 0 and only chain 0 starts at seq
  1, a rekey names the next chain number and starts it at the next seq, a
  header names the chain of the header before it or one a rekey started
  since); where history starts and the newest prune entry, and that a log
  which does not start at seq 1 holds a prune entry listing the segment
  its first header names as the one before it (deleting the oldest segment
  files takes no key, and leaves a log that starts with a sealed header
  like a pruned one; without the prune entry `verify` fails with "the log
  starts at seq N in S, after P, which no prune entry in the log lists");
  the time of the
  last entry; every gap longer than three heartbeats (three minutes by
  default), labelled clean when the daemon stopped or the machine
  suspended before it, and unclean otherwise (a crash, a power loss, a
  kill); and every time the clock stepped back.
- With your keys: every signature, from the start state of each chain,
  derived from its key. The key that seals a chain must reproduce the tag
  the log gives that chain, and must be the key of that chain's number: a
  recovery code names the chain it was printed for. A key that seals no
  chain present is accepted only if it reproduces the tag of the chain of
  its number among those the first header lists as earlier, which
  retention pruned; `verify` then prints "key number N is
  the key of chain K, which was pruned". Any other key fails the run: the
  log may have been cut back to before that key's rekey, or replaced, or
  the key belongs to another log. The keys may be given in any order.
- On a terminal, `verify` asks for every key first ("Enter every key you
  hold for this log, one per line; press Enter on an empty line to
  finish."), then checks once. Anywhere else it needs `--key-file`, or
  `--no-key` to check the hash chain only: without either, it prints "no
  key given and no terminal to ask on" and exits 1. Scripts and cron jobs
  must pass `--key-file`.
- With `--heads <file>`: that every saved line of `orangebox head` output
  in the file is in the log with the hash it was saved with. A saved head
  past the end of the log, or one whose seq has another hash, fails the
  run; this is the check that catches a cut tail and a rewrite made with
  a copied key state, which pass every check above. Saved heads from
  before a pruned start are counted and skipped, and a file with no head
  in the range of the log fails, since nothing was checked.

Where it runs decides what it proves. On the audited machine it shows
whether the agent, as your user, changed the log. It shows nothing
against root, who can replace `/usr/bin/orangebox` or read the keys as you
type them; and a `--key-file` your user can read is a key the agent can
read. Against root, verify a copy of `/var/lib/orangebox` on another
machine, with keys that were on the audited machine only when `init` and
`rekey` printed them, and saved heads fetched from where they are kept.

The exit status is 0 when the log passed, 1 when it failed or was used
wrongly, and 2 when it passed with warnings: unclean gaps, or a rekey that
did not take effect.

`orangebox status` checks the chain of the newest 1,000 entries only, as a
quick look; `orangebox verify` checks everything.

## What rekey is for

`sudo orangebox rekey` starts a new chain with a new root key. It writes
an offer for the daemon (the new chain's start state and its tag, not the
root key), the daemon writes a `rekey` entry sealed by the old chain and
starts the new chain in a new segment, and `rekey` prints the new key once
it has seen that the new chain is the one it offered. It needs the daemon
running.

When `rekey` saw neither the handover nor a rejection within 5 seconds, it
prints the key anyway and exits 1 with: "orangeboxd was signalled and the
key offer was removed, but within 5s the log showed no rekey entry, no
entry sealed with the new key and no rejection of it. The key above is in
force only if a later orangebox verify accepts it: put every key you hold
for this log in a file, this one included, and run "orangebox verify
--key-file <file>"." Keep the printed key and do that: if `verify` accepts
the new key as the key of a chain, it is in force; if it reports the key
as matching nothing, either the rekey did not take effect or the log was
cut back past it, so look at what the log shows around that time.

Use it when you lost a key, when someone may have seen one, or to rotate
keys on a schedule. After a lost key, the old chain's signatures can no
longer be checked: `verify` with the new key checks everything after the
rekey, lists the entries before it as not verified by any key given, and
exits 1, because it cannot tell a missing key from a chain rewritten from
its first entry. Rekey does not help while an attacker still has root or
the daemon's account: the new chain's start state passes through the
daemon.

A key that someone has seen stays the key of its own chain and nothing
else. Whoever learned an earlier key can still rewrite that chain, which
`verify` with every key shows once a later chain exists, but cannot seal
new entries with it as a chain after your newest and list your real later
chains as pruned: the key's code says which chain it is the key of, and
`verify` reports "key number N verifies the entries from seq S on, which
the log says are in chain K, but it is the key of chain J".

Keep every key. The old key verifies the entries before the rekey and the
new key those after it. Always give `verify` every key you hold for the
log. A log cut back to before a rekey passes if you do not give the later
key, because verify cannot know about a key it was never given.

## macOS

Everything above holds on macOS with other names: the daemon's account is
`_orangebox`, the log is in `/var/db/orangebox/`, the sockets are in
`/opt/orangebox/run/`, the Claude Code hooks are in
`/Library/Application Support/ClaudeCode/managed-settings.d/`, and
launchd keeps the daemon running. What is different for the actors:

- **Your user is an administrator.** On most Macs the account the agent
  runs as may use `sudo` with its password, and owns more of the disk than
  a Linux user does: all of Homebrew, which on an Intel Mac includes
  `/usr/local/bin`. An agent that has the password, or finds a `sudo`
  session still open in its terminal, is root, with what the section on
  root says. Without it, it cannot change anything orangebox installed:
  every program, launchd job, settings file and the directories above them
  belong to root and are not writable by the `admin` group. That is why
  the programs are in `/opt/orangebox/bin` and not where Homebrew would
  put them. `orangebox status` checks it (`install`) and names the first
  path someone else could change.
- **A profile outranks the hooks file.** Claude Code reads managed
  settings from a device-management profile (the preference domain
  `com.anthropic.claudecode`) before the files, and uses only the
  highest-ranked source that delivers a policy, unless that source sets
  `managedSourcesBehavior` to `merge`. Installing a profile needs root or
  the user's approval in System Settings. `orangebox status` fails
  (`policy`) when such a file is in `/Library/Managed Preferences`; like
  the server-managed settings above, what the profile holds is not
  orangebox's to read. Codex (`com.openai.codex`) and OpenCode
  (`ai.opencode.managed`) have such domains too, which status does not
  look at.
- **The loader's environment.** Every program on macOS is started by
  dyld, which loads the libraries named in `DYLD_INSERT_LIBRARIES`. The
  agent sets the environment its hook runs in. The programs are signed
  with the hardened runtime, under which dyld ignores those variables:
  on an Intel Mac a library named there was loaded into an unsigned build
  of the client and not into the signed one. The signature is ad hoc and
  proves nothing about who built the programs.
- **Sleep leaves no entry before it.** The daemon cannot record that the
  machine is about to sleep, so the last entry before a sleep is whatever
  came last, and the `resume` entry after it says what the daemon's clocks
  showed: how long the wall clock ran ahead of the process. `verify` lists
  the gap as slept. Root setting the clock forward gives the same entry,
  and whoever holds the daemon's account can write one, as it can write a
  `suspend` on Linux. An agent without root can neither stop the daemon
  nor set the clock, so it cannot have a gap of its own making listed as
  sleep.
- **A restart after a crash takes longer.** launchd holds the job back
  before it starts it again: a daemon killed with `kill -9` on a macOS
  runner answered after about ten seconds. launchd holds the intake
  socket meanwhile and queues what is sent, up to the length of the queue; past
  that, and when the job itself is unloaded, events are lost. An agent
  without root can cause neither; with root it can, and `launchctl kickstart -k` or `kill`
  of the job raises `oversight-tamper`. The gap shows in `verify` only
  when it lasts longer than three heartbeats, so a ten second one does
  not: the `daemon_start` entry is what says it happened.
- **The file system copies on write.** APFS never overwrites a block in
  place, so what the limits say of key states on btrfs and ZFS applies to
  every Mac: an overwritten `seal.key` leaves its old bytes in freed
  blocks until they are reused. FileVault is what protects them, and the
  log, from someone with the disk and not the machine.
- **Notifications** are shown through `osascript`, under the name of
  Script Editor, and are as easy for the agent to stop as on Linux.
- **Detection reads commands, on macOS as on Linux.** What a program does
  through the system's own interfaces, the keychain's among them, is not
  in any command; see the known gaps in [rules.md](rules.md).

## Accepted limits

- **The hook waits at most 400 ms.** Past that it exits 0 and the tool
  runs, so the agent is never held up for longer than that. An event
  already sent is still written, but after the tool may have started; one
  only partly sent is stored as an unreadable message (harness `unknown`);
  one that could not be sent, or whose connection was closed twice at the
  connection cap, is lost. The agent can cause this itself by flooding the
  intake with small messages, which is one reason flooding is made loud:
  the record of its next command can then come after the command ran, or
  not at all.
- **Root can cut the tail or replace everything.** The defences are a
  copy of `orangebox head` kept off the machine, on a schedule, and
  `verify` with all your keys. Entries written since the last copy left
  the machine (up to the schedule's interval) can be removed by root
  without a trace, and a daemon that root stops for good shows only as
  copies that stop advancing.
- **A log cut back to before a rekey passes verification if the later key
  is not given.** `verify` cannot know about a key it was never given, so
  keep every key and always give all of them.
- **A start state is on disk for short windows.** `seal.key` holds chain 0's
  start state from `init` until the daemon writes its first entry (`init`
  with systemd starts the daemon at once). At each rekey the new chain's
  start state is in `rekey.pending` from the moment `orangebox rekey` writes
  it until the daemon takes it, or `rekey` withdraws it after 5 seconds, and
  in `seal.key.next` while the daemon switches chains. A `rekey` that is
  killed before it withdraws its offer leaves `rekey.pending` until it is
  removed: by the daemon's next start (which records
  `rekey-pending-discarded`, low) or the next `rekey` once it is older
  than 30 seconds, or by the daemon's next reload, which rejects it when it
  is older than 30 seconds. That start state belongs to a chain whose key
  nobody was shown. A reload sooner than that takes the offer and starts
  that chain: `verify` then lists its entries as not verified by any key
  given and exits 1, and another rekey starts a chain your new key
  verifies but leaves that stretch unverified. `orangebox help` says to
  wait 30 seconds. R and T are in none of these files.
- **A holder of a stale key state can rewrite the log from that state's
  entry on.** A state of the chain in force, which is what most leftover
  copies of `seal.key` are, gives a rewrite that passes `verify` with every
  key; with the chain's start state the whole chain can be rewritten. Only
  a copy of `orangebox head` that left the machine after that entry shows
  it, and a rekey limits it to the chains before the new one, where a
  rewrite passes only for someone who does not give a later chain's key.
- **Key states on SSDs and copy-on-write file systems.** The key file is
  overwritten in place and the offer and side files are unlinked, but an
  SSD's flash translation layer or a copy-on-write file system (btrfs,
  ZFS) can keep the old bytes in freed blocks. Someone who recovers a key
  state from the raw device has a stale key state, with the limits above.
- **A power loss can leave the key file ahead of the log.** Entries and the
  key file reach the disk in batches of up to 100 ms, and after a power
  loss the key file can be ahead of the last entry that made it to disk.
  The daemon then continues from the key's position and records a critical
  `key-log-mismatch` that says a power loss can cause it, and `verify`
  reports a sequence break at that point, for example:

  ```text
  Hash chain:  FAILED (1 break in 38 entries)
               seq 35 follows seq 33 in 20261220-000000000001.jsonl
  ```

  The same picture can come from tampering, so look at what the log shows
  around that time.
- **A log whose chains are lost cannot verify again.** When every segment,
  or every readable segment header, is gone while the key file is past the
  first entry, the daemon can no longer tell which chains the log has. It
  goes on recording, raises `log-chains-lost` (critical) at every start,
  and `verify` fails on its first header. The way out is a new log: move
  the state directory aside and run `sudo orangebox init`.
- **Flooding is loud, not prevented** (see the agent's section above).
  orangebox is a recorder, not a guard. Flooding it or starving it of
  memory or disk is not prevented: it is made loud, and it is attributable.
  Every event entry, reduced copies included, carries the uid and pid of the
  process that sent it and, when the harness gives one, its session, and
  the `intake-flood`, `intake-conns-full` and `intake-bytes-full` findings
  name the uid that caused them. A `refused` entry gives only how many
  entries were lost and when.
- **Disk exhaustion drops raw bodies, then events.** Below the storage
  floor new events keep their normalized fields but not the content of file
  writes and tool output. When the disk is completely full, events are
  acknowledged and lost, and a later `refused` entry counts them. Put the
  state directory on a file system of its own, or give your account a disk
  quota, if the agent can write to the file system the log is on.
- **Large events can be reduced.** A hook event over 64 KiB that does not
  get into the log whole within 250 ms is recorded as a reduced copy: its
  path and the beginning of its content, with the rest only as a size and
  a hash. The agent can arrange that for its own large file writes by
  flooding large messages, which `intake-bytes-full` and `intake-flood`
  report. What was cut is neither analysed nor readable later.
- **An event over 4 MiB is recorded as its head.** `orangebox hook` reads
  at most 4 MiB. Of a longer event the log holds a marker and the first
  part of its text, in which the session, the tool and the path usually
  are, but not as fields: such an entry has no normalized tool, path or
  session, and only the indicator rules read it.
- **Stored tool input is capped.** A `tool_input` over `input_max_bytes`
  (1 MiB by default) and a `tool_response` over 8 KiB are stored as their
  size, their SHA-256 and their first part. The analysis ran on what the
  hook sent; what is kept to read later is the head.
- **Retention can stall.** When retention meets a segment whose age it
  cannot tell, it stops there and raises `retention-stalled` (medium, at
  most once a day); the log then grows past `retention_days` until someone
  looks at that segment.
- **Analysis can be skipped.** While the detection queue is full, events
  are recorded but not analysed, and a finding says how many.
- **Desktop notifications are best effort.** A process running as your user
  can stop the notifier or take its slots. Configure the webhook if alerts
  matter.
- **Secrets are kept unless `redact_secrets` is set.** Redaction weakens
  the log as evidence, so it is off by default and the log holds whatever
  the agent's commands, file writes and prompts held, readable by group
  `orangebox`. With it on, recognised secrets are replaced in an entry
  before it is sealed, and in the findings about it. Detection reads the
  original. A secret in a form that is not recognised, or an encoded one,
  stays, and an agent can keep text out of the log by dressing it as a
  secret; the entry's `redacted` count then shows that something was
  replaced.
- **Copies of the head are as good as the server that keeps them.** The
  daemon posts them (`[head_copy]`) and not the user, so the agent cannot
  stop them, but it can read the URL and post false lines of its own.
  `verify --heads` then fails on those, which is loud and not silent. The
  server must not let anyone who has the URL change or delete lines.
- **The content of downloaded files is unseen.** The daemon never reads
  your files; it knows only what events tell it.
- **A failing recorder fails open.** The intake socket belongs to systemd,
  and a connection to it starts the daemon if it is not running, so an
  event sent while the daemon is stopped or restarting waits in the
  socket's queue and is written once the daemon is up, after the tool has
  run if that took longer than the hook's 400 ms. The event is lost when
  the socket unit itself is not listening: stopped, failed, or not yet
  started because `sudo orangebox init` has not created the key state (the
  unit starts only once `/var/lib/orangebox/seal.key` exists). The hook
  then exits 0 silently. Time without a running daemon shows in `verify`
  as a gap.
- **A retention prune by someone holding the current key state is
  indistinguishable from a legitimate one** (see the daemon account's
  section).
- **Linux with systemd, and macOS.** On macOS without a package and without
  a suspend entry before a sleep; see [macOS](#macos).
