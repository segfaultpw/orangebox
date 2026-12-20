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

Any process can add events. None can change or remove an event once it is
written, so a forged event adds noise to the record but takes nothing out
of it, and its `peer` field shows which process sent it.

The socket is activated by systemd, so a connection made while the daemon
restarts waits in the socket's queue instead of failing.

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
full), it acknowledges anyway: a harness hook must never be held up or
fail because of the recorder. The daemon counts the events it could not
store and records the count as soon as it can write again.

The daemon gives a client 2 seconds from accepting the connection to send
its message. Whatever arrived by then is stored and acknowledged as usual.
A connection that sends nothing at all is acknowledged and not stored, so
it can serve as a check that the daemon is up (`orangebox status` uses it
that way).

### Time budget on the client side

Set a time limit on the whole exchange and never let a failure reach the
agent. The Claude Code hook client, `orangebox hook`, gives reading the
event from the harness, the connect, the write and the wait for the byte
400 ms together, so that the process finishes within the 500 ms it promises
the harness, and on any failure it exits 0 without printing anything.
Writing the entry usually takes a few milliseconds. The daemon reads
connections concurrently, so a slow sender does not delay anyone else, but
a single writer appends the entries one at a time, so a backlog of entries
to write, from a burst of messages by any local process, can delay the byte
past 400 ms. The hook then gives up and the
tool runs: an event already sent is still written, after the tool may have
started; one only partly sent is stored as a message that is not an
envelope; one that could not be sent at all is lost. A client that sends
its message and closes without waiting for the byte is in the same
position: the event is normally recorded, but not necessarily before the
tool runs.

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
| A valid envelope for a harness with an adapter | The event, normalized by the adapter. A `tool_input` over 1 MiB or a `tool_response` over 8 KiB (the defaults) is first replaced by `{"truncated": true, "size": ..., "sha256": ..., "head": ...}`: its size, its SHA-256 and its first part. |
| A valid envelope whose `event` the adapter cannot read (not a JSON object) | The event as received, with `harness` as given and `event` set to `other`. |
| A valid envelope for a harness without an adapter | The event as received, with `harness` as given and `event` set to `other`. Every string in it gets the indicator rules. |
| Anything else: not JSON, a wrong or extra key, `v` other than `1`, an empty `harness`, or a message over the limit | The message base64 encoded as `raw: {"unparsed_b64": "..."}`, with `"truncated": true` when it was over the limit and cut to it, harness `unknown` and `event` set to `other`. Its strings, or the whole message when it is not JSON, get the indicator rules. |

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
13:43:46  -     other                  my-harness PreToolUse
```

A harness that can run a command for each event does not need to speak the
protocol itself. `orangebox hook --harness <name>` reads one event from
standard input, wraps it in the envelope, sends it and waits for the byte,
always exits 0 and prints nothing:

```sh
orangebox hook --harness my-harness < event.json
```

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
| `command` | The shell command of a shell tool, or a shell command an MCP or other tool was given in a field such as `command` or `script`. |
| `paths` | The file paths the tool names. These are not always plain files: a glob tool contributes its pattern, and `config_change` the settings file that changed. |
| `urls` | The URLs the tool names. |
| `cwd` | The working directory the harness reports. |
| `permission_mode` | The harness's permission mode at the time, such as `default` or `auto`. |

Values of `event`:

| Value | Claude Code hook |
|---|---|
| `session_start` | `SessionStart` |
| `session_end` | `SessionEnd` |
| `prompt` | `UserPromptSubmit` |
| `tool_pre` | `PreToolUse` |
| `tool_post` | `PostToolUse` |
| `tool_error` | `PostToolUseFailure` |
| `permission_request` | `PermissionRequest` |
| `permission_denied` | `PermissionDenied` |
| `subagent_start` | `SubagentStart` |
| `subagent_stop` | `SubagentStop` |
| `config_change` | `ConfigChange` |
| `stop` | `Stop` |
| `compact` | `PreCompact` |
| `other` | anything else, and every event of a harness without an adapter |

Values of `tool_kind`: `shell`, `file_write`, `file_edit`, `file_read`,
`web`, `mcp` and `other`.

Two more things an adapter produces are used by the detection engine but
not stored in `norm`, because `raw` already holds them: the content written
to a file or the text of a prompt, and every string leaf of the tool's
input, for generic scanning.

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
daemon package imports it. `internal/adapter/claudecode` is the reference.

## Log entries

Each line of a segment file in `/var/lib/orangebox/` is one entry. This is
the third entry of a new log, the record of loading an empty rules
directory:

```json
{"hash":"d6c523d83041682a3982f8b5d8443c8d9fe164abd6bb658b083d549efd72915a","mac":"2cb6c2fdff465354f190a949ffb41798f5ca5ac74349bc6abfb77c3ef270ee6d","body":{"seq":3,"ts":"2026-12-20T16:45:01.141803756Z","prev":"89817e2392ea5dd774a94812c18b5006ee253a76379423b555e126c0eda35f34","kind":"config_load","data":{"file":"rules.d","sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","rules":0,"suppressions":0,"indicators":0}}}
```

The body of an event entry also has `peer`, `harness`, `norm` (the
normalized event) and `raw` (the harness's event as received).

`hash` is the SHA-256 of the bytes of `body` exactly as written, so
checking it never re-serializes anything. `mac` is HMAC-SHA256, keyed with
the key for that entry's `seq`, of the 32 raw bytes of the hash. The key
for the first entry of a chain is the root key printed by
`orangebox init` or `orangebox rekey`; each next key is
HMAC-SHA256(previous key, `orangebox-ratchet`). `prev` is the `hash` of the
entry before, and is empty for the first entry and after a recovered
corrupt segment.

`kind` is one of `event`, `finding`, `heartbeat`, `notifier_connect`,
`notifier_disconnect`, `prune`, `daemon_start`, `daemon_stop`, `suspend`,
`resume`, `config_load`, `rekey`, `segment_header` and `refused`. Entries
other than events carry their details in `data`; a finding's `data` holds
`rule`, `severity`, `message`, `layer`, `evidence`, `ref` (the seq of the
entry it is about) and, when it links several entries, `related`.

Segments are named `<UTC date>-<first seq>.jsonl`, rotate daily and at
256 MiB. Every segment but the first starts with a `segment_header` entry
naming the segment before it.
`orangebox log --json` prints each entry with its findings as one JSON
object per line.

## The alert stream

Findings are also streamed on a second socket, `/run/orangebox/alerts.sock`,
mode `0660` and group `orangebox`, as one JSON object per line: the same
object the webhook receives (see the README). Subscribers only read; at
most 16 may be connected, and at most 4 per uid. `orangebox notify` is the
subscriber that shows desktop notifications.
