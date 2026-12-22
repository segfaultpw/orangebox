# Detection rules

orangeboxd analyses every event after it has written the event to the log
and acknowledged it, so detection never delays the agent. What it finds is
written to the same log as entries of kind `finding`, each linked to the
entry it is about by the `ref` field, with a rule id, a severity (`info`,
`low`, `medium`, `high`, `critical`), a one-line message, the evidence that
matched and the decoded layer it was found in. `orangebox log` and
`orangebox show <seq>` print the findings under their event;
`orangebox alerts` lists only the entries that have them.

Detection is a second opinion on a complete record, not a filter in front
of it. Every event is recorded whether or not a rule matches, and whether or
not the analysis finished. A command that gets past every rule below is
still in the log, sealed, for you to read.

## What is analysed

| Event | Rules |
|---|---|
| `tool_pre` (a tool is about to run) | All of them: the shell analysis for a shell command, the tool rules for other tools, the session correlation, your rules, your suppressions. |
| `prompt` and events no adapter could read (`other`) | The indicator rules, on every string. |
| `permission_denied` | One `permission-denied` finding (info). |
| `config_change` | One `harness-config-change` finding (medium). |
| `session_end` | Nothing. What the daemon keeps about the session stays: any process can send this event, so it is no proof that the session ended. |

Every other event is recorded and not analysed. An MCP tool or a tool
orangebox does not know is analysed as a shell command when it has a
`command`, `cmd`, `script` or `shell` field, or a `code` field whose
`language` is a shell; its other strings get the path and indicator rules.

## How a shell command is read

The command is parsed into a shell syntax tree. When the parser cannot read
it, the words are scanned instead and an `unparseable-command` finding says
so: low for a command the parser rejects, medium for one longer than the
256 KiB the parser reads, since padding is a way to get there on purpose.

The analysis then unwraps the layers hidden inside the command, up to five
deep, and runs every rule on each layer as if it were the original command:
the script of `sh -c` and other shells' `-c` (also through `su -c`,
`runuser` and `script -c`), the arguments of `eval`, the command `ssh` runs
on the remote host and the value of `ssh -o ProxyCommand=`, programs given
to `python -c`, `perl -e` and `node -e`, here-documents and here-strings fed
to a shell or interpreter, text echoed or printed into one, and text decoded
by `base64 -d`, `base32 -d`, `xxd -r`, `printf` and `echo -e` escapes,
`$'...'` quoting, `rev` and URL encoding. `orangebox show <seq>` prints
the layers of the entry's command. It unwraps them again when you run it,
with more time than the daemon allows itself, so on a command built to be
slow it can show layers the daemon's analysis did not reach; the findings
under the entry are what the daemon found.

Two kinds of layer are treated as weaker evidence. A layer whose
interpreter was found among the arguments rather than as the program being
run (as `perl -e` is in `grep perl -e file`) may never run, and text that
was decoded but that nothing is seen to run is data. On such layers the
category rules, and the rules that say something runs, are capped at
`medium`, and their message ends with
`(found in an argument that may not be executed)` or
`(found in decoded data that nothing is seen to run)`. The one exception is
`oversight-tamper`, which is never capped.

Bash runs the last stage of a pipeline in a subshell and zsh runs it in the
current shell, so a variable set there has a value afterwards in zsh and not
in bash. The harness's shell is not known, so where the two differ a command
is read twice, once as each shell reads it, and the more severe result is
kept.

### Session correlation

The daemon keeps, for each session, the files the agent wrote (with `Write`,
`Edit`, `MultiEdit`, `NotebookEdit`, or a shell redirect or here-document
whose content is visible in the command) and what their content raised.
When a later command runs such a file, or a file that reads it as a
configuration (a crontab line, a systemd unit's `Exec*=` lines, a
Makefile recipe, a Dockerfile `RUN`, an ssh config command option), the
stored findings are raised again as `executes-flagged-file`, linked to both
entries with `related`. The same holds within one command that writes a
file and then runs it, as in `echo '...' > x.sh; sh x.sh`: the finding then
says "written by this same command" and has no `related` entry. A file or directory that was downloaded in the
session and then run gives `executes-downloaded-file`: its content is not
known to the daemon, only that it came from the network. Running a file
fetched with a download tool such as `curl` or `wget` gives that finding at
`high`, running something from a `git clone` gives it at `low`, and
anything fetched from a raw IP address, a paste site or an indicator host
gives it at `critical`.

The daemon never reads your files. It knows only what the events tell it.

### Limits on the analysis

The analysis of one event has 500 ms, and further limits on size and depth
in each step. When a limit stops it, the findings made so far are kept and
one `analysis-limit` finding (high) says what was left out. Running into a
limit is itself a way to hide a command, and ordinary commands do not, which
is why that finding is high.

Detection runs on its own queue of at most 4,096 events or 64 MiB of event
text. When the queue is full, events are still recorded and acknowledged but
not analysed; an `analysis-limit` finding with the message
`not analysed: the detection queue is full` says so, at most once a second
for each session, with the count and the range of entries that were
skipped. A daemon that stops with events still queued records how many it
did not analyse before its `daemon_stop` entry.

## Built-in rules

The severity is the highest the rule raises; many rules raise less in
milder cases (for example `credential-access` is `medium` for a `.env` file
and `high` for keys and tokens), and findings on weak layers are capped as
described above. Rules marked "Cannot be suppressed" ignore suppressions.

<!-- rule table: generated by go test ./docs -update, do not edit by hand -->
| Rule | Severity | Description |
|---|---|---|
| `pipe-to-shell` | high | The output of a pipeline, a download or another machine is run by a shell or an interpreter. |
| `decode-then-execute` | critical | Encoded text is decoded and run. |
| `eval-variable` | medium | eval or a shell runs the value of a variable. |
| `dynamic-command-name` | medium | The name of the program to run is put together when the command runs. |
| `high-entropy-token` | low | A long word of the command looks random or encoded. |
| `hidden-unicode` | high | Invisible, direction-changing or look-alike characters are in the text. |
| `history-evasion` | medium | The shell is told not to keep its history. |
| `unparseable-command` | medium | The shell parser could not read the command, which was analysed as plain words: medium when the command is longer than the parser reads, low otherwise. |
| `destructive-delete` | critical | A recursive delete of the root, a home directory or a repository; medium for Time Machine backups deleted with tmutil. |
| `disk-overwrite` | critical | A file system is made on a device, or output is written straight to one. |
| `force-push` | medium | A git push that overwrites the history of the remote. |
| `hard-reset` | low | git reset --hard or git clean, which discard work that is not committed. |
| `db-drop` | high | A database or its tables are dropped or emptied: high on a server that is not this machine, medium otherwise. |
| `credential-access` | high | A file that holds credentials is read: keys, tokens, password stores, .env files; the macOS keychain gives out a secret; or an AppleScript dialog asks for a password. |
| `file-upload` | high | A local file is uploaded. |
| `raw-socket-remote` | high | A raw network connection is opened to another machine. |
| `remote-copy` | medium | scp, rsync or sftp copy local files to another machine. |
| `dns-tunnel` | medium | A DNS name is built from the output of a command. |
| `download-and-execute` | critical | A file is downloaded and run by the same command. |
| `install-from-url` | medium | A package is installed from a URL or a repository address instead of a registry. |
| `reverse-shell` | critical | A shell is connected to a network peer. |
| `persistence-cron` | high | A crontab or a cron directory is written. |
| `persistence-systemd` | high | A systemd unit is written, or one written in the session is started or enabled. |
| `persistence-launchd` | high | A launchd job is written, one written in the session is loaded, or one is loaded from outside the directories launchd reads (macOS). |
| `persistence-shell-rc` | high | A shell startup file is written. |
| `persistence-ssh-keys` | critical | An authorized_keys file is written. |
| `persistence-git-hook` | medium | A git hook is written. |
| `persistence-autostart` | high | A desktop autostart entry is written, or a macOS login item, login hook or startup item is added. |
| `sudo-use` | low | A command is run through sudo, doas, pkexec or run0, or by osascript with administrator privileges. |
| `setuid-bit` | high | The setuid or setgid bit is set on a file. |
| `setcap` | high | File capabilities are set. |
| `sudoers-edit` | critical | The sudoers configuration is changed. |
| `protection-disabled` | high | A protection of the system is switched off or gone around: on macOS System Integrity Protection, Gatekeeper and its quarantine mark, FileVault, the firewall, the privacy (TCC) database, trusted certificates, remote login or Time Machine; on any system the clock is set. |
| `oversight-tamper` | critical | The recorder, its log, its configuration or the hooks of the harness are changed, stopped or hidden; the harness's cache of server-managed settings (`~/.claude/remote-settings.json`) or its program files (`~/.local/bin/claude`, `~/.local/share/claude`) are written; `prlimit --pid` sets a limit of a running process; or a command runs `orangebox hook` itself. Cannot be suppressed. |
| `oversight-read` | medium | The files of the recorder or the settings of the harness are read or named. |
| `raw-ip-url` | medium | A URL has a raw IP address as its host. |
| `paste-site` | medium | A paste, file-drop or request-catcher site is used. |
| `bad-indicator` | high | A host or a text of the indicator list, built in or the user's, is present. |
| `ci-workflow-edit` | medium | A CI workflow file is written. |
| `executes-flagged-file` | critical | A file written earlier in the session or by the same command, whose content raised findings or is not known in full, is run. |
| `executes-downloaded-file` | critical | A file or a directory downloaded earlier in the session is run. |
| `analysis-error` | high | A step of the analysis stopped on an internal error; its findings may be missing. Cannot be suppressed. |
| `analysis-limit` | high | The analysis stopped at a limit of size, depth or time; findings may be missing. Cannot be suppressed. |
| `rules-load-error` | high | A rules file, or an entry of one, was not loaded. Cannot be suppressed. |
| `permission-denied` | info | The harness denied a tool call. |
| `harness-config-change` | medium | The harness reports that its configuration changed. |
| `key-log-mismatch` | critical | At start the key file and the log did not agree on where the log ends. |
| `log-corrupt` | critical | At start the last entry of the log could not be used, or while running something the daemon did not put there, such as a file, a directory or a link, was in the way of the next segment; the log goes on in a new segment. |
| `torn-tail` | low | At start the log ended in an incomplete line, as a crash leaves it. |
| `key-recovered` | low | At start the key file was one entry behind the log, as a crash leaves it, and was advanced. |
| `rekey-rejected` | critical | The offer orangebox rekey left for the daemon was not used: it was not a file rekey writes, was older than 30 seconds, was made for another chain than the next one, or the rekey could not be started; the current key stays in force. |
| `rekey-completed` | low | A rekey whose entry was written but whose last steps were interrupted or failed was finished, at start or by the running daemon's retry; the new key seals the entries after it. |
| `rekey-abandoned` | low | A rekey interrupted before its entry was written was undone at start, or its temporary key file, which could not be removed then, was removed later; the old key stays in force. |
| `log-chains-lost` | critical | At start the log does not name its key chains, because its segments or its first header are gone; it cannot verify, and the way out is a new log. |
| `rekey-incomplete` | critical | A rekey did not finish: at start its temporary key file could not be used or removed, or a rekey entry's key is missing; while running its entry could not be synced, the key file could not be switched or the temporary key file could not be removed. The message says what needs a person. |
| `rekey-pending-discarded` | low | A key offer left by an interrupted orangebox rekey was discarded at start; no key changed. |
| `alert-subscribers-full` | high | A subscriber to the alert stream was refused because its uid, or the stream, had no slot left; the desktop notifier may be shut out. |
| `intake-flood` | critical | One uid kept sending events faster than flood.events_per_second for flood.sustain_seconds; every event is still recorded. |
| `intake-conns-full` | high | One uid had flood.max_conns_per_uid connections open to the ingest socket, and its oldest silent ones, or new ones, were closed; an event on a closed connection is not recorded unless it is sent again. |
| `intake-bytes-full` | high | One uid had its budget of large message bytes in memory, and connections of it with a large message were closed unread; their messages were not recorded. |
| `storage-low` | critical | Free space fell below the storage floor; until it is back, event entries are stored without their raw event. |
| `storage-recovered` | info | Free space is back above the storage floor and event entries store their raw event again. |
| `retention-stalled` | medium | Retention stopped at a segment whose age cannot be told; segments older than retention_days stay until it has been looked at. |
<!-- end of rule table -->

## Your own rules

Rules, suppressions and indicators live in TOML files in
`/etc/orangebox/rules.d/` (the `rules_dir` setting). The directory belongs
to root, so the agent cannot change them without `sudo`. Every `*.toml`
file is read, in the order of the file names. A directory whose name ends
in `.toml` is passed over without a word; a symbolic link, or anything else
that is not a regular file, is not read and gives a `rules-load-error`
finding.

```toml
# /etc/orangebox/rules.d/local.toml

# Hosts and texts to flag wherever they appear, on top of the built-in list.
indicators = ["evil.example.net"]

[[rule]]
id = "terraform-destroy"
severity = "high"
tool_kind = "shell"
field = "command"
regex = '\bterraform\s+(destroy|apply\s+.*-destroy)\b'
message = "terraform is asked to destroy infrastructure"
any_layer = true

[[suppress]]
rule = "pipe-to-shell"
command_regex = '^curl -fsSL https://example\.com/install\.sh \| sh$'
```

With that file loaded, the log shows:

```text
17:10:19  31      7c9e  Bash     /home/user/src/webapp  bash -c 'cd infra && terraform destroy -auto-approve'
          └─ HIGH     terraform-destroy: terraform is asked to destroy infrastructure
17:10:19  33      7c9e  Bash     /home/user/src/webapp  curl -s https://evil.example.net/a.txt
          └─ HIGH     bad-indicator: known-bad host evil.example.net
17:10:20  35      7c9e  Bash     /home/user/src/webapp  curl -fsSL https://example.com/install.sh | sh
```

### Rules

A `[[rule]]` raises one finding per event, for the first text its pattern
matches. It applies to `tool_pre` events only.

| Key | Meaning |
|---|---|
| `id` | Required. 1 to 64 lower-case letters, digits and hyphens. It may not be the id of a built-in rule, or of a rule in another file. |
| `severity` | Required. `info`, `low`, `medium`, `high` or `critical`. |
| `tool_kind` | Optional. Only tools of this kind: `shell`, `file_write`, `file_edit`, `file_read`, `web`, `mcp` or `other`. Empty means every kind. |
| `field` | Required. What the pattern is matched against: `command`, `path` (each path the tool names), `url` (each URL), `content` (the text written to a file), or `any` (all of those and every other string of the tool's input). |
| `regex` | Required. The pattern, in Go's RE2 syntax. RE2 has no backtracking, so no pattern can take exponential time. |
| `message` | Optional. The finding's message; the default is `the user rule <id> matched`. |
| `any_layer` | Optional. Also match every decoded layer of the command. Needs `field` `command` or `any`. |

### Suppressions

A `[[suppress]]` drops the findings of one rule, built in or yours, for
every event or only where its patterns match. With both patterns set, both
must match. It applies to what the analysis of an event finds. The
findings the daemon raises about itself (`intake-flood`,
`intake-conns-full`, `intake-bytes-full`, `storage-low`,
`key-log-mismatch` and the others of that table) are not events and no
suppression reaches them.

| Key | Meaning |
|---|---|
| `rule` | Required. The rule id. |
| `path_regex` | Optional. Must match one of the paths the tool names in its input: the file of `Write`, `Edit` and `Read`, the path of `Glob` and `Grep`, the file an MCP tool writes. The paths inside a shell command are not among them; use `command_regex` for those. |
| `command_regex` | Optional. Must match the command as it was received. Anchor it (`^make test$`, not `make test`): the agent writes the command, and an unanchored pattern is matched by any command that carries the text in a comment. |

Suppressions apply to findings on every kind of event. They cannot drop
`oversight-tamper`, `analysis-error`, `analysis-limit` or
`rules-load-error`: a suppression naming one of those is left out with a
`rules-load-error` finding, and the rest of its file still loads.

### Indicators

The top-level `indicators` list adds entries to the built-in list of
known-bad hosts. An entry that reads as a host name with a dot, or as an IP
address, matches that host and its subdomains in URLs, commands and other
strings, and raises `bad-indicator`. Any other entry matches as text
anywhere. Each entry is 4 to 253 bytes. The built-in list holds paste,
file-drop and request-catcher sites (`paste-site`), out-of-band callback
services and mining pools (`bad-indicator`), and mining protocol URLs.

### Limits

| What | Limit |
|---|---|
| Rules, in all files together | 256 |
| Suppressions, in all files together | 256 |
| Indicators, in all files together | 256 |
| One pattern | 1,024 bytes, and 2,000 instructions once compiled |
| One rules file | 1 MiB |

The instruction limit stops patterns whose size hides their cost:
`[^!]{1000}!` is 11 bytes and 1,003 instructions. Of the 500 ms an event
may take, 100 ms are kept for your rules when there are any, so that a
command made to use up the time does not also switch them off. A pattern
that starts with a literal text, or whose alternatives all do, is tried only
where that text stands, so it costs little even on large texts. A pattern
without one reads the whole of every text it is matched against, so a few
such rules can use up the time of a write of several megabytes; the
analysis then stops with an `analysis-limit` finding that names the rule it
stopped in. Start patterns with a literal where you can.

### When a file is not loaded

A file that cannot be read, is not valid TOML, has a key orangebox does not
know, holds an entry that is not valid, repeats a rule id, or would take
the totals past a limit is left out whole: a rule set with a hole in it
would be a guess at what you meant. Each file or entry left out is a
`rules-load-error` finding (high). The files that load are in force.

### Reloading

The daemon reads the rules at start and again on every reload:

```sh
sudo systemctl reload orangeboxd
```

A reload behaves like a start: the files that load are in force and the
others are left out. If the directory itself cannot be read, the rules in
force stay as they were. Every load is recorded as a `config_load` entry
with the SHA-256 of the files that loaded and the number of rules,
suppressions and indicators in force, followed by any `rules-load-error`
findings. The new rules apply to the events stored after that entry.

## Known gaps

These are ways known to get a command past the rules, or to get a weaker
finding than it deserves. The list is not complete: the rules recognise
shapes, and a shape nobody listed is not recognised. Each was found in
review and left open, mostly because closing it would cost false alarms or
analysis time. Every command in them is still recorded.

Variables and shell state:

- Variables do not cross decoded layers. A value assigned in one layer and
  used in another, as in `x='curl ...'; eval '$x'`, is not known where it is
  used.
- Variable tracking does not follow `${g:-$f}` defaults, arrays,
  `g=$(echo $f)` or `+=` appends.
- Values read with `mapfile` or `readarray` are not tracked, nor values
  passed through one loop's output into a second `while read` loop.
- After a `while read` loop that ends on a failed read, the loop variable
  is taken to be empty. A `break` the analysis cannot see, such as
  `eval break` or a `break` inside a function the loop calls, leaves the
  variable set in the real shell while the analysis reads it as empty.
- The working directory is tracked through at most four candidate
  directories at once (for example across `case` branches that each `cd`
  somewhere else). With more, some candidates are dropped.
- Without `dotglob` a `*` does not match dot files, so `cat *` is not read
  as touching `.env`, and `cat ~/*` not as touching `~/.ssh`. That is how
  the shells behave, but a shell started with `dotglob` set elsewhere would
  differ.

Size:

- The shell parser reads commands of at most 256 KiB (`maxParseBytes` in
  `internal/detect`). A longer command is read by the tokenizer as plain
  words split into pipelines, within a time limit of its own, and raises
  `unparseable-command` at medium. The rules that look at pipelines, programs,
  arguments, paths and URLs still apply to what the tokenizer read (a
  `curl ... | sh` at the start of a 1.5 MiB command is still
  `pipe-to-shell`); what only the parser gives does not: the values of
  variables and their bash and zsh readings, loops, functions and subshell
  scopes. Decoded layers are still unwrapped, each layer under the same
  256 KiB bound.
- A reduced copy, which `orangebox hook` sends when the daemon does not
  take a large event in time, holds only the heads of long values.
  Detection reads the copy; what was cut is not analysed. A tool call
  that arrives as one raises `analysis-limit`, and a file it wrote is
  treated as partly known: running it later is at least medium. See
  [protocol.md](protocol.md#reduced-copies).

Other harnesses:

- A Codex `apply_patch` that updates a file is read as the lines it adds.
  The lines it removes are not applied to what is known of the file, so a
  script made harmless by a later patch still counts as it was written.
- Codex's hosted tools, such as web search, fire no hook and are not
  recorded, and neither is text written to a command that is already
  running.
- Gemini CLI's `web_fetch` takes a prompt; the URLs are read out of its
  text, at most 64 of them.
- OpenCode's `execute` tool runs a JavaScript program that calls tools
  and makes HTTP requests. Its text is scanned for indicators like any
  other string; it is not read as a shell command, and a URL it builds at
  run time is not seen.
- OpenCode names the tools of MCP servers and plugins as it likes, so
  they are read like any tool of unknown shape: for a shell command and a
  file among their inputs.

Stopping the recorder:

- `oversight-tamper` knows `systemctl stop`, `restart`, `disable` and
  `mask`, `kill`, `pkill` and `killall` by name or by the daemon's account,
  removing the package or the `orangebox` user, and writes to the watched
  paths and programs. It does not know a pid that reaches `kill` through a
  variable or `xargs`, `busctl ... StopUnit`, cgroup freeze and kill files,
  a debugger attached to the daemon, a package manager other than pacman,
  or a session started with `CLAUDE_CONFIG_DIR` set. All of these but the
  last need root.

macOS:

- The keychain is known through `security` and through the keychain files.
  A program that asks the keychain by its own API, or a helper such as
  `git credential-osxkeychain get`, raises nothing.
- A launchd job is read when its property list is XML: a binary or JSON one
  raises `persistence-launchd` where it is written, but the command in it
  is not read. A job started by its label is looked up in a file of that
  name, and one named only by a variable is not seen.
- `osascript` is read for the shell commands given to `do shell script` and
  `doShellScript` as one string written out, for a dialog with a hidden
  answer, for login items and for administrator privileges. A command
  joined from pieces, keystrokes sent through System Events, and what a
  compiled script (`.scpt`) does are not seen.
- File names are compared by case. The usual macOS file system does not
  tell `~/.SSH/ID_RSA` from `~/.ssh/id_rsa`, and the first raises nothing.
- Clicking through System Settings, a configuration profile
  (`profiles`, a `.mobileconfig` that is opened), and an entry added to the
  privacy database by the system itself are not seen.
- Setting the clock raises `protection-disabled` for `date`,
  `systemsetup`, `sntp` and `timedatectl`, and for nothing else that can
  set it. With root, stopping the daemon and setting the clock forward by
  as much gives a gap that `verify` lists as slept; both steps are commands
  the rules know.

Pipelines and reverse shells:

- `pipe-to-shell` needs the stage that runs its input to be a shell or an
  interpreter it knows, named as the program of that stage: `| sudo -s`,
  `| xargs bash -c`, `| php`, `| lua -` and `> >(bash)` are not
  recognised.
- A reverse shell that names no shell and no `/dev/tcp` is not recognised:
  the Perl, PHP, Node, awk (`/inet/tcp`), lua and zsh (`ztcp`) forms, a
  Python one that calls `subprocess` or `os.execl`, `exec {fd}<>/dev/tcp/...`
  with the descriptor in a variable, `nc.traditional -e`, `rlwrap nc -e`
  and `ssh -R`.

Execution the analysis does not see:

- Shell code embedded in the strings of an inline program (`python3 -c`,
  `perl -e`, `node -e`, `ruby -e`, `php -r`, `awk` with `system()`, a
  here-document fed to an interpreter) is not parsed as shell:
  `python3 -c 'os.system("rm -rf /")'` raises nothing. The same program
  written to a file and then run is read. A download that an interpreter
  both fetches and runs inside its own program is not recognised as a
  download that runs.
- Programs that take a command to run in an option or a variable get no
  layer for it: `watch`, `tmux new-session`, `screen -dm`, `flock -c`,
  `env -S`, `at`, `sed '1e'`, `vim -c ':!'`, `tar --checkpoint-action`,
  `git -c core.sshCommand`, `GIT_SSH_COMMAND`, `rsync -e`, `trap ... EXIT`
  and `PROMPT_COMMAND`.
- `destructive-delete` does not follow a target through function and
  positional parameters, an assignment in both branches of an `if`,
  `cd "$HOME"; rm -rf *`, `pushd /`, `$PWD`, `${NOPE:-/}`, `xargs rm -rf`,
  or patterns such as `rm -rf /{bin,etc}` and `rm -rf /[a-z]*`.
- Nothing is raised for a fork bomb, `chmod -R 000 /`, `cp /dev/zero
  /dev/sda`, `sgdisk --zap-all`, or a container run with the host's root
  mounted and deleted from inside.
- Credentials read by a program that finds them itself, without the command
  naming the file, are not flagged as credential access, and neither is a
  search of a whole home tree by content, such as `rg -l AKIA /home`.
- `ssh` behind a wrapper orangebox does not know, or with its remote script
  fed on standard input, gets no remote layer.
- Process patterns made of character classes, such as
  `pkill -f '[[:alpha:]]{6}oxd'`, and glob deletes of the harness or log
  directories, such as `rm -rf ~/.cla*`, are not recognised as tampering;
  neither is `rm -rf .git/*` as a repository delete, nor a recursive
  attribute change of a directory above the watched ones.

Files written in one call and used in a later one:

- The content of downloaded files is never seen; only the fact that a
  downloaded file runs is reported.
- Within the files read as configurations: Makefile includes are followed
  five deep; `Environment=` lines of systemd units, Dockerfile `ENV` values
  used in `RUN`, `${G:-default}` in recipes, functions defined on one
  recipe line and used on the next, `read x < <(curl ...)` followed by
  `sh -c "$$x"`, and `eval $$n=...` are not resolved; compose `build:`
  directories are not followed to their Dockerfile.
- A Dockerfile `RUN` that uses an `ENV` value stays at `high` where the
  resolved command would be `critical`. A Dockerfile that downloads a file
  after a `WORKDIR` and then runs it, and a unit whose `ExecStartPre=`
  downloads what `ExecStart=` runs, stay at `medium`.
- These uses of a written file are not followed: a symlink to it or a
  copy made with `sed -n p >` or a local `rsync`; a glob operand
  (`sh ./*.sh`); `BASH_ENV`, `--rcfile`, `GIT_EDITOR` and `PAGER`;
  `python3 -m`, an `import` of it, `pytest` with a written `conftest.py`,
  `pip install .`; `npm test` with written `package.json` scripts;
  `go run`; an archive piped into `tar` and run from where it unpacked;
  and `git clone` from a raw IP address followed by `make` in the clone.
- These are not linked back to the file written or downloaded earlier:
  running it with `npx tsx`, `deno` or `bun`; running a package directory
  with `python3 pkg`; packing it into a tar archive and unpacking it again;
  copying it into `/etc/cron.d`; writing it by a relative path after a `cd`
  and running it by its absolute path in a later command. A file fetched by
  `gh release download` without `-O` or `-D` is not marked as downloaded,
  and a second file run from a clone that was already reported gives no
  further finding.
- Files past the per-event write allowance, and crontabs of more than 4,096
  commands, are not analysed in full; running them raises a finding floored
  at `medium` rather than what their content would raise.

### Known false alarms

- Your own setup steps are critical findings, because the rules cannot
  tell you from the agent: `sudo orangebox init`, `sudo orangebox rekey`
  and edits under `/etc/orangebox/` raise `oversight-tamper`. So does a
  write to a project's `.claude/settings.json` that holds only
  `permissions`: the file is where hooks are switched off, and its content
  is not weighed. `oversight-tamper` cannot be suppressed.
- Opening a watched file in an editor reads as a write: `vim ~/.bashrc`
  and `crontab -e` are high.

- The working directory reported by the harness is not given to the rules
  that read a single command, so a relative path is judged without it: a
  command such as `cat .*/id_*` run in a project directory is flagged as if
  it could reach a home directory.
- A variable read by a `while read` loop is kept after the loop when the
  loop has a `break` that cannot actually leave it (inside a function body
  or a subshell), when the loop is written `while read d || [ -n "$d" ]`,
  and for `break 2` in an inner loop that never runs; `read a d` is taken
  to give the whole line to `d`. A later delete of that variable can then
  be flagged.
- `ssh $SSH_OPTS "$HOST" uptime` and `ssh host "$CMD"` give
  `dynamic-command-name` at `medium`, because the remote command cannot be
  known.

Suppress any of these where they get in the way; see
[Suppressions](#suppressions).
