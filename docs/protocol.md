# Event intake protocol

This is the contract between a harness (an AI coding agent's runtime, such
as Claude Code) and orangeboxd. A harness that can run a command on each of
its events can be recorded today; one that is also given an adapter gets
its events normalized and fully analysed.

## The socket

orangeboxd listens on a Unix stream socket:

| | |
|---|---|
| Path | `/run/orangebox/ingest.sock` (`ingest.sock` in the `run_dir` setting; under systemd the `orangeboxd.socket` unit creates it) |
| Mode | `0666`: every local user may connect and submit events |
| Credentials | the daemon reads the sender's uid, gid and pid with `SO_PEERCRED` and stores them in the entry's `peer` field |
| On macOS | `/opt/orangebox/run/ingest.sock`; the uid and the first group come from `LOCAL_PEERCRED` and the pid from `LOCAL_PEERPID` |

Any process can add events. None can change or remove an event once it is
written, so a forged event adds noise to the record but takes nothing out
of it, and its `peer` field shows which process sent it.

The socket is held by systemd, and by launchd on macOS, so a connection
made while the daemon restarts waits in the socket's queue instead of
failing.

## One connection, one event

1. Connect to the socket.
2. Write the envelope (below).
3. Shut down the writing half of the connection (`shutdown(SHUT_WR)`). The
   daemon reads until the end of the input.
4. Read one byte. `0x06` is the acknowledgement.
5. Close the connection.

The daemon acknowledges once it is done with the message. Normally that is
after it has appended the sealed entry to the log file and overwritten the
key file with the key for the next entry, so a harness that waits for the
byte before it runs a tool has that tool call on record before it runs.
Two cases are acknowledged with the entry written but the key file not
advanced. When writing the key file fails, the daemon has already advanced
the key it holds in memory; the error goes to its log, rate limited, and
the next append writes the key for the entry after that one. Until then
the key that sealed the acknowledged entry stays on disk. And while a
rekey entry is not yet synced to disk, the key file stays where the rekey
entry left it. The log is synced to disk in batches at least every 100 ms;
a crash of the daemon loses nothing it acknowledged, while a power loss can
lose up to the last 100 ms.

If the daemon cannot write the entry at all (for example the disk is
full), it acknowledges anyway, so that a hook is not held up longer than
its own time limit or made to fail by the recorder. It counts what it
could not write, and with the next entry it does write it records a
`refused` entry with the count, how many of them were events, and the
times of the first and the last.

The daemon gives a client 2 seconds from accepting the connection to send
its message. If the client has not finished by then, what arrived is stored
once, as a message that is not an envelope, and acknowledged, unless the
connection is closed first to make room at the connection cap (below). A
connection that sends nothing at all is acknowledged and not stored, so it
can serve as a check that the daemon is up (`orangebox status` uses it that
way).

### Limits on one uid

The hooks and the agent run as the same user, so the daemon cannot tell
them apart and drops nothing for its rate. It bounds what one uid can hold
open instead, and says so in the log:

- **Connections.** One uid may have `flood.max_conns_per_uid` connections
  open at once (default 1,024, lowered at start to what the daemon's limit
  of open files allows). When a new one arrives at the cap, the uid's
  oldest connection that has not yet sent a whole message is closed,
  without an ack, and what it had sent is dropped. Only when every one of
  the uid's connections has sent a whole message and waits to be written is
  the new connection closed unread. Both are counted in an
  `intake-conns-full` finding, at most one per uid every 60 seconds.
- **Bytes of large messages.** A message shorter than 64 KiB is read
  without asking. For the rest a uid has a budget of 64 MiB. A read that
  reaches 64 KiB (a message of exactly 65,536 bytes included, since only
  reading on shows that it ends there) first reserves room for the largest message allowed
  (`message_max_bytes`, 4 MiB by default, less the first 64 KiB), so about
  16 large reads of one uid fit at once whatever their real size; once the
  message is in, the unused part of the reservation is given back, and the
  rest is held until the entry is written. A read that finds no room waits
  until its read deadline and is then closed without an ack; one that gets
  room has its 2 seconds start again, as it was not read while it waited,
  so a large message can take up to about 4 seconds in all; such closes
  are counted in an `intake-bytes-full` finding on the same 60-second
  limit. Most hook events are far below 64 KiB and never wait for this
  budget; an event that carries a large file write or tool output is a
  large message like any other, and a flood of large messages from the
  same uid can keep it waiting. `orangebox hook` then sends a reduced copy
  (below).
- **Rate.** A rate above `flood.events_per_second` (default 200) from one
  uid that lasts `flood.sustain_seconds` (default 5) raises the critical
  finding `intake-flood`, at most once per uid every 60 seconds; while the
  flood goes on it is told again each minute, and once more when it ends.
  Every event is still recorded.

A message on a connection the daemon closes at the connection cap or for
the byte budget is not recorded unless its sender sends it again.
`orangebox hook` sends it once more within its time limit.

### Time budget on the client side

Set a time limit on the whole exchange and never let a failure reach the
agent. The Claude Code hook client, `orangebox hook`, gives reading the
event from the harness, the connect, the write and the wait for the byte
400 ms together (`cli.HookBudget`), so that the process is designed to
finish within the 500 ms it promises the harness, and on any failure it
exits 0 without printing anything. When the daemon closes the connection
without an ack (an eviction at the connection cap, for example), the hook
sends the event once more in what is left of the 400 ms.

An event whose envelope is 64 KiB or more (`client.SmallMessage`, the size
the daemon reads without the byte budget) is offered whole for five eighths
of what is left of the 400 ms, at most 250 ms (`client.FullTry`), the one
retry included. Meanwhile the hook builds a reduced copy. If the whole
event is not acknowledged in that time, the hook sends the copy in the
time that is left. The copy's envelope is at most 60 KiB
(`client.ReducedMax`), so the daemon reads it without the budget and
writes it ahead of large messages. See [Reduced copies](#reduced-copies).

The daemon reads connections concurrently, so a slow sender does not delay
anyone else, but a single writer appends the entries one at a time. Messages
of at most 64 KiB, which most hook events are, have a queue of their own
that the writer serves first: a larger message is written only when no small
one waits, or after 8 small ones went by while it waited. A flood of large
messages therefore delays a small event's entry by at most the one large
write in progress, while a flood of small messages delays it by the backlog
of small entries ahead of it. When the byte does not come within the 400 ms,
the hook gives up and the tool runs: an event already sent is still written,
after the tool may have started; one only partly sent is stored as a message
that is not an envelope; one that could not be sent at all, or whose
connection was closed twice without an ack, is lost. A client that sends its
message and closes without waiting for the byte is in the same position: the
event is normally recorded, but not necessarily before the tool runs.

## The envelope

```json
{"v":1,"harness":"claude-code","event":{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}}
```

| Key | Value |
|---|---|
| `v` | The number `1`. |
| `harness` | A non-empty JSON string naming the harness. It selects the adapter. |
| `event` | Any JSON value: the harness's own event, byte for byte as the harness produced it. |

The envelope is strict: exactly these three keys, each once, with this
spelling and case, and nothing but whitespace after the object. The limit
on a message is 4 MiB (`message_max_bytes`).

Nothing is ever dropped for failing to parse:

| What arrives | What is stored |
|---|---|
| A valid envelope for a harness with an adapter | The event, normalized by the adapter. In the stored raw, a `tool_input` over 1 MiB or a `tool_response` over 8 KiB (the defaults) is then replaced by `{"truncated": true, "size": ..., "sha256": ..., "head": ...}`: its size, its SHA-256 and its first part. |
| A valid envelope whose `event` the adapter cannot read (not a JSON object) | The event as received, with `harness` as given and `event` set to `other`. |
| A valid envelope for a harness without an adapter | The event as received, with `harness` as given and `event` set to `other`. Every string in it gets the indicator rules. |
| Anything else: not JSON, a wrong or extra key, `v` other than `1`, an empty `harness`, a message over the limit, or an `event` nested so deep (close to 10,000 arrays and objects inside one another) that its entry could not be read back | The message base64 encoded as `raw: {"unparsed_b64": "..."}`, with `"truncated": true` when it was over the limit and cut to it, harness `unknown` and `event` set to `other`. Its strings, or the whole message when it is not JSON, get the indicator rules. |

## Submitting from a shell

The script below sends one event for a harness named `my-harness`, waits
for the byte and reports the outcome. It takes the socket path as an
optional argument and needs `socat`.

```sh
#!/bin/sh
# Submit one event for the harness "my-harness" and wait for the ack byte.
sock=${1:-/run/orangebox/ingest.sock}
event='{"session_id":"s-1","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls -la"}}'
ack=$(printf '{"v":1,"harness":"my-harness","event":%s}' "$event" |
  socat -t 2 - "UNIX-CONNECT:$sock" | od -An -tx1 | tr -d ' \n')
if [ "$ack" = 06 ]; then echo "on record"; else echo "no ack" >&2; exit 1; fi
```

It prints `on record`, and `orangebox log` then shows:

```text
17:10:19  -     other                  my-harness PreToolUse
```

A harness that can run a command for each event does not need to speak the
protocol itself. `orangebox hook --harness <name>` reads one event from
standard input, wraps it in the envelope, sends it and waits for the byte,
always exits 0 and prints nothing:

```sh
orangebox hook --harness my-harness < event.json
```

## Reduced copies

A reduced copy is the event as the harness gave it, with the same members
in the same order and every value that is short enough unchanged. Strings
longer than a bound are cut to their head at a character boundary; the
bound starts at 4,096 bytes and is halved, down to 64, until the copy fits.
If even that does not fit, objects and arrays give way to the head of their
JSON text, from the deepest level up. An event that is not a JSON object
becomes an object holding only the marker. The marker is the last top-level
member, `orangebox_reduced`:

| Field | Meaning |
|---|---|
| `reason` | Why the copy was sent, such as `the daemon did not acknowledge the whole event within 249ms`. |
| `event_bytes`, `event_sha256` | Size and SHA-256 of the event exactly as the harness gave it. |
| `envelope_bytes`, `envelope_sha256` | Size and SHA-256 of the whole message the hook first tried to send. |
| `members` | For each top-level member the copy changed: `path` (a JSON Pointer), `bytes` and `sha256` of its JSON text as the event held it, and `"json": true`. |
| `cut` | For each value cut to its head: `path` (a JSON Pointer, RFC 6901), and `bytes` and `sha256` of the whole value: of the string's own bytes, or, with `"json": true`, of the JSON text of an object or array. |
| `unparsed`, `head` | Only for an event the hook did not read as a JSON object: `head` is the beginning of its text. |

Two more cases give a copy of the marker and the head alone, with
`unparsed` set, although the event may have been a JSON object:

- Reducing reads the event's structure, which an event of tens of
  thousands of nested containers can make slow. When the reduced copy is
  not ready by half of the time left, or reducing fails, the head goes
  instead, and its `reason` ends with "reducing it took too long or failed,
  so this is the head of its text".
- `orangebox hook` reads at most 4 MiB of an event. A longer one is cut
  JSON, which would be no envelope, so the hook sends the head of what it
  read with the reason "the event is longer than the 4194304 bytes the
  hook reads; ...". `event_bytes` and the hashes are then those of the
  bytes read, not of the event.

The end of a real copy of a `Write` of 1 MiB, its content cut to 4,096
bytes:

```text
"tool_use_id":"toolu_01Hn7gDk3PzQa6VmWs1CrYeF","orangebox_reduced":{"reason":"the daemon did not acknowledge the whole event within 249ms","event_bytes":1049188,"event_sha256":"68a6321efd8d7613b927e37edb678eba10f356b291f1d6ad521254f8fdeb9e3a","envelope_bytes":1049228,"envelope_sha256":"e9423d84003d5676912eeb6ccc2cc6a9e81a98b3266a52feab6faf4c2ea24c5e","members":[{"path":"/tool_input","bytes":1048647,"sha256":"e6f4cf8eadf074c77f368cd756008de2c3794208d6bd04f8c173c3694d209f05","json":true}],"cut":[{"path":"/tool_input/content","bytes":1048576,"sha256":"4e29ad18ab9f42d7c233500771a39d7c852b200baf328fd00fbbe3fecea1eb56"}]}}
```

The Claude Code adapter normalizes a copy like any event (tool, session,
working directory, `tool_use_id`, paths, and the heads of the content and
the command) and sets `reduced` in the norm; when the command itself was
cut, it sets `command_truncated` and `command_bytes` from the marker.
Detection reads what arrived: the heads. What was cut is not analysed and
cannot be read later; the log keeps only its size and hash.

If the whole event did reach the daemon and only its acknowledgement was
late, the log holds both the whole event and the copy. The copy's
`event_sha256` equals the SHA-256 of the whole entry's raw when that raw is
stored whole (or the `sha256` of its degraded marker), and each `members`
entry equals the `size` and `sha256` of the daemon's truncation record when
that raw was trimmed; for Claude Code the two entries also share the
session and `tool_use_id`.

`orangebox show` names a copy after the `harness:` line:

```text
reduced:  this is a reduced copy that orangebox hook sent: the daemon did not acknowledge the whole event within 249ms
          the whole event: 1,049,188 bytes, SHA-256 68a6321efd8d7613b927e37edb678eba10f356b291f1d6ad521254f8fdeb9e3a; if it reached the log after all, its entry's raw has that hash, or, trimmed to the caps, the size and hash of a member below
          the whole message: 1,049,228 bytes, SHA-256 e9423d84003d5676912eeb6ccc2cc6a9e81a98b3266a52feab6faf4c2ea24c5e
          member /tool_input as the event held it: 1,048,647 bytes, SHA-256 e6f4cf8eadf074c77f368cd756008de2c3794208d6bd04f8c173c3694d209f05
          cut to its head: /tool_input/content, 1,048,576 bytes
```

`orangebox log` and `orangebox tail` do not mark a reduced row; only
`show` and the norm's `reduced` field do. A harness payload that already
held a top-level `orangebox_reduced` member would be shown as a copy too;
the hook writes its own marker last, so for a real copy the hook's marker
is the one read.

## The normalized event

An adapter turns the harness's event into these fields, stored as the
entry's `norm`. Fields that do not apply are left out.

| Field | Meaning |
|---|---|
| `harness` | The harness name from the envelope. |
| `session_id` | The harness's session identifier. |
| `agent_id` | The subagent that produced the event, when it was not the main agent. |
| `event` | What happened, one of the values below. |
| `tool_name` | The tool as the harness names it, such as `Bash`, `Edit` or `mcp__github__create_issue`. |
| `tool_kind` | The kind of tool, one of the values below. |
| `tool_use_id` | The harness's identifier of the tool call, which links its `tool_pre` and `tool_post` events. |
| `command` | The shell command of a shell tool, or a shell command an MCP or other tool was given in a field such as `command` or `script`. When such a tool gives a program and a list of arguments (`args`, `argv` or `arguments` beside the command, or the command itself as a list), the list is joined into one command line, each word quoted for a shell. A command longer than `input_max_bytes` (1 MiB by default) is cut to that length at a character boundary. |
| `command_truncated` | `true` when `command` holds only the head of the command: cut by the daemon at `input_max_bytes`, or cut by the hook in a reduced copy. |
| `command_bytes` | With `command_truncated`, the length in bytes of the whole command. |
| `reduced` | `true` when the event is a reduced copy sent by `orangebox hook` (see [Reduced copies](#reduced-copies)). |
| `redacted` | How many secrets were replaced in the entry before it was stored, with `redact_secrets` on. Set by the daemon. |
| `paths` | The file paths the tool names. These are not always plain files: a glob tool contributes its pattern, and `config_change` the settings file that changed. |
| `urls` | The URLs the tool names. |
| `cwd` | The working directory the harness reports. |
| `permission_mode` | The harness's permission mode at the time, such as `default` or `auto`. |

Values of `event`, and the hook of each harness with an adapter (`claude-code`,
`codex`, `gemini-cli`, `opencode`) that gives it:

| Value | Claude Code | Codex | Gemini CLI | OpenCode |
|---|---|---|---|---|
| `session_start` | `SessionStart` | `SessionStart` | `SessionStart` | `session.created` |
| `session_end` | `SessionEnd` | `SessionEnd` | `SessionEnd` | |
| `prompt` | `UserPromptSubmit` | `UserPromptSubmit` | `BeforeAgent` | `session.prompt` |
| `tool_pre` | `PreToolUse`, and `PreSkillShellCommand`, the command a skill injects while it loads; the entry's `raw` keeps the event's own name | `PreToolUse` | `BeforeTool` | `tool.execute.before` |
| `tool_post` | `PostToolUse` | `PostToolUse` | `AfterTool` | `tool.execute.after` of a call that completed |
| `tool_error` | `PostToolUseFailure` | | | `tool.execute.after` of a call that failed |
| `permission_request` | `PermissionRequest` | `PermissionRequest` | `Notification` | `permission.evaluate` that asks |
| `permission_denied` | `PermissionDenied` | | | `permission.evaluate` that denies |
| `subagent_start` | `SubagentStart` | `SubagentStart` | | `session.created` of a session with a parent |
| `subagent_stop` | `SubagentStop` | `SubagentStop` | | |
| `config_change` | `ConfigChange` | | | |
| `stop` | `Stop` | `Stop` | `AfterAgent` | `session.execution.succeeded`, `.failed`, `.interrupted` |
| `compact` | `PreCompact` | `PreCompact` | `PreCompress` | `session.compaction.started` |
| `other` | anything else, and every event of a harness without an adapter | | | |

OpenCode's names are those of its plugin hooks and server events. Its
payloads are built by the recorder's plugin, which gives them the member
names the other harnesses use: `hook_event_name`, `session_id`, `cwd`,
`tool_name`, `tool_use_id`, `tool_input`, `tool_response` and `prompt`,
with `parent_session_id` and `agent_id` for the session of a subagent.

How each harness's tools map to `tool_kind`:

| Kind | Claude Code | Codex | Gemini CLI | OpenCode |
|---|---|---|---|---|
| `shell` | `Bash`, `PowerShell` | `Bash` | `run_shell_command`; `cwd` is the `dir_path` the command is given | `shell`; `cwd` is its `workdir` |
| `file_write` | `Write`, `NotebookEdit` | `apply_patch` that only adds files | `write_file` | `write`, and `patch` that only adds files |
| `file_edit` | `Edit`, `MultiEdit` | any other `apply_patch` | `replace` | `edit`, and any other `patch` |
| `file_read` | `Read`, `Glob`, `Grep` | | `read_file`, `read_many_files`, `list_directory`, `glob`, `grep_search` | `read`, `glob`, `grep` |
| `web` | `WebFetch`, `WebSearch` | | `web_fetch` (the URLs in its prompt), `google_web_search` | `webfetch`, `websearch` |
| `mcp` | `mcp__<server>__<tool>` | `mcp__<server>__<tool>` | `mcp_<server>_<tool>` | |
| `other` | every other tool | every other tool | every other tool | every other tool, those of MCP servers and plugins included |

A Codex `apply_patch` carries the patch as its `command`, and an OpenCode
`patch` as its `patchText`. It is no shell command: `paths` names every file the patch adds, updates, deletes or
moves to, and detection reads each file with the lines the patch adds to
it.

Values of `tool_kind`: `shell`, `file_write`, `file_edit`, `file_read`,
`web`, `mcp` and `other`.

Two more things an adapter produces are used by the detection engine but
not stored in `norm`, because `raw` already holds them: the content written
to a file or the text of a prompt, and every string leaf of the tool's
input, for generic scanning.

The daemon normalizes the event, and hands it to detection, as it was
received, before it cuts the raw body to the size caps. Detection therefore
reads the whole command and the whole content of an event up to the 4 MiB
message limit, while the entry keeps the command up to `input_max_bytes` in
`norm` and the raw `tool_input` up to the same cap, with the size and
SHA-256 of what was cut.

## Writing an adapter

Adapters are Go code in this repository. An adapter implements
`event.Adapter` from `internal/event`:

```text
type Adapter interface {
    Name() string
    Normalize(raw json.RawMessage) (Event, error)
    Trim(raw json.RawMessage, c Caps) json.RawMessage
}
```

`Name` is the harness name of the envelope. `Normalize` returns an error
only when the payload is not a JSON object, in which case the daemon stores
it as `other`; a missing or unknown field yields an event with what could
be read. `Trim` cuts oversized values before the payload is stored and
returns the payload itself when nothing is over a cap. The adapter
registers itself with `event.Register` in an `init` function, and the
daemon package imports it. `internal/adapter/claudecode` is the reference,
`internal/adapter` holds what the adapters share, and `internal/harness`
says where a harness reads its system-wide hooks from, for
`orangebox harness install` and `orangebox status`.

## Log entries

Each line of a segment file in `/var/lib/orangebox/` is one entry. This is
the fourth entry of a new log, the record of loading an empty rules
directory:

```json
{"hash":"bea37033ddbd07637cdcc8944b75271ac4dbb39e1f8b4fbaf4b374c759aa9df5","mac":"32c74162e825f0d25da8818a0b2579d8640ce1fecd9da780cc90ddce942fe6f1","body":{"seq":4,"ts":"2026-12-20T20:06:04.110047911Z","prev":"df0fd22bbbd01d755e9f7e6ef57ce434b02823257ce103eb5bafbd1584778f14","kind":"config_load","data":{"file":"rules.d","sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","rules":0,"suppressions":0,"indicators":0}}}
```

The body of an event entry also has `peer`, `harness`, `norm` (the
normalized event) and `raw` (the harness's event as received). Optional
body fields come in the order `peer`, `harness`, `norm`, `raw`, `data`.

`hash` is the SHA-256 of the bytes of `body` exactly as written, so
checking it never re-serializes anything. `prev` is the `hash` of the entry
before, and is empty for the first entry of a log and for the first entry
after a recovered corrupt segment.

### Keys

These are the derivations in `internal/seal`, with HMAC-SHA256(key, message):

| Name | Value | Where it is |
|---|---|---|
| R, the root key | 32 random bytes | Printed once by `orangebox init` or `orangebox rekey` as the recovery code. In no file; the daemon never has it. |
| S, the seal start state | HMAC-SHA256(R, `orangebox seal`) | The key of the chain's first entry (`seal.Start`). |
| T, the tag key | HMAC-SHA256(R, `orangebox tag`) | Only in the memory of `init`, `rekey` and `verify` (`seal.TagKey`). |
| K_n, the key of the chain's n-th entry | K_1 = S, K_(n+1) = HMAC-SHA256(K_n, `orangebox-ratchet`) | The daemon holds the key for the next entry, in memory and in `seal.key` (`seal.Next`). |
| tag of chain number o | hex HMAC-SHA256(T, `orangebox chain` followed by o as 8 bytes big endian) | Public: in the log (`seal.ChainTag`). |

`mac` is the hex HMAC-SHA256, keyed with K of the entry's position in its
chain, of the 32 raw bytes of the hash: the entry with seq q in a chain
that starts at seq s is sealed with K_(q-s+1).

The recovery code is `obx1` followed, in groups of four separated by
dashes, by the unpadded base32 (standard alphabet) of 40 bytes: R, the
ordinal of R's chain as 4 bytes big endian, and the first 4 bytes of the
SHA-256 of those 36 bytes. Case, spaces and dashes are ignored when it is
read. The ordinal is part of what the owner holds because R computes its
own tag for any ordinal: `verify` takes a key only as the key of the chain
its code names.

### Chains

A chain is the run of entries sealed from one root key. The chain `init`
starts is chain 0; each rekey that takes effect starts the next. A chain is
named by a chain reference, `{"ordinal":O,"start":S,"tag":"<64 hex>"}`:
its number, the seq of its first entry, and its tag. Only whoever holds the
chain's root can compute the tag, but anyone can read it; it ties a root
key to its chain number, while the start is fixed by the sealed entries.

The first entry of every segment is a `segment_header`:

```json
{"prev_segment":"","chain":{"ordinal":0,"start":1,"tag":"1bef86714ea9520a2dfa86558920e614f3aa35ae1ebb50b629844d676c00c1f8"}}
```

`prev_segment` names the segment written before, empty in the first
segment of a log; `chain` is the chain in force; `earlier` lists every
chain before it, in order, and is left out for chain 0. A header without
`chain` is written only by a store that has lost its chains, and fails
verify.

A rekey is recorded by a `rekey` entry, the last entry the old chain
seals:

```text
{"next_seq":12,"chain":{"ordinal":1,"start":12,"tag":"<64 hex>"}}
```

The entry after it, at `next_seq`, is the `segment_header` of a new
segment, sealed with S of the new chain and naming the same chain.

### Other kinds

`kind` is one of `event`, `finding`, `heartbeat`, `notifier_connect`,
`notifier_disconnect`, `prune`, `daemon_start`, `daemon_stop`, `suspend`,
`resume`, `config_load`, `rekey`, `segment_header` and `refused`. Entries
other than events carry their details in `data`:

- A finding: `rule`, `severity`, `message`, `layer`, `evidence`, `ref`
  (the seq of the entry it is about) and, when it links several entries,
  `related`.
- `prune`: one entry per prune, written and synced before any segment is
  removed. `cutoff` is the time the segments were older than, and
  `segments` lists them oldest first, with the lowest and highest seq of
  each. The entry is in a segment the prune leaves, and a later prune that
  removes that segment lists it in turn, so a pruned log always holds a
  `prune` entry that lists the segment its first header names in
  `prev_segment`. `verify` requires it of every log that does not start at
  seq 1.
- `refused`: `count` entries the store could not write between the times
  `from` and `to`, `events` of them events whose hooks were acknowledged.
- `resume`: no data when the system announced the wake (logind on Linux,
  after a `suspend` entry). On macOS nothing announces sleep to the
  daemon, so there is no `suspend` entry: the daemon compares the wall
  clock with its own clock, which stands still during sleep, every five
  seconds, and when the wall clock ran more than 30 seconds ahead it
  writes a `resume` with `source` `clock`, the wall clock at its last
  look before the sleep (`from`) and at its first look after it (`to`),
  and the `seconds` slept. A clock set forward looks the same. `verify`
  lists a gap as `slept` instead of unclean when such an entry follows it
  within three heartbeats and its `from` and `to` cover all of the gap but
  three heartbeats.

```text
prune:   {"cutoff":"<time>","segments":[{"name":"<segment>","first_seq":N,"last_seq":M}]}
refused: {"count":N,"events":M,"from":"<time>","to":"<time>"}
resume:  {"source":"clock","from":"<time>","to":"<time>","seconds":N}
```

While free space is below the storage floor, an event entry keeps its
`norm` but its `raw` is replaced by
`{"degraded":true,"size":N,"sha256":"<64 hex>"}`, the size and SHA-256 of
the event as received. For a message that was not an envelope the marker
also has `"unparsed":true` (and `"truncated":true` when it was cut at
`message_max_bytes`), and the size and hash are those of the whole
message.

Segments are named `<UTC date>-<first seq, 12 digits>.jsonl` and rotate
daily, at 256 MiB, and at every rekey. `orangebox log --json` prints each
entry with its findings as one JSON object per line.

## The alert stream

Findings are also streamed on a second socket, `/run/orangebox/alerts.sock`,
mode `0660` and group `orangebox`, as one JSON object per line: the same
object the webhook receives (see the README). Subscribers only read; at
most 16 may be connected, and at most 4 per uid. `orangebox notify` is the
subscriber that shows desktop notifications.
