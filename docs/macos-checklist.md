# orangebox on macOS: what was run, and what is left to check

orangebox was written on Linux. This page says, part by part, what has
run on a Mac and how, and lists what only a person at a Mac can check.
"Not run" means exactly that: the code compiles, its logic is tested
through fakes, and nobody has seen it work.

## What ran where

| Part | Tested on Linux through fakes | Ran on an Intel Mac, as a user | Ran as root on a macOS runner |
|---|---|---|---|
| Exclusive rename and full sync of a segment | no, Linux has its own | yes, the store's tests | yes, by the daemon |
| Peer of a connection (`LOCAL_PEERCRED`, `LOCAL_PEERPID`) | no | yes, the end-to-end tests | yes, the recorded event |
| Root reading the state directory by its checked name | the ownership check | yes, but not as root | yes, `init` and `rekey` |
| `launchctl` and `dseditgroup` command lines | yes | yes, the same tests | yes, for real |
| `make install`, `make uninstall`, the account script | yes, into a staging directory, with a fake `dscl` | yes, into a staging directory | yes, for real |
| The launchd jobs: the daemon as `_orangebox`, started by `init`, brought back after `kill -9`, restarted by a reinstall, started by an install on a log that was left | their settings are pinned | parsed by `plutil` | yes |
| The daemon not started before `init`, and started at boot | no | no | no |
| `init`, a hook event, `status`, `verify`, `rekey` | yes | yes, without launchd, except `rekey` | yes |
| The signed build and what it does to `DYLD_INSERT_LIBRARIES` | no | yes | the signature is checked |
| The `resume` entry read off the clocks | yes, with clocks the test moves | yes, the same tests; the real clocks only while awake | no |
| `verify` listing a gap as slept | yes | yes | no |
| Desktop notifications through `osascript` | the arguments | yes: a finding was shown as a banner within half a second, under the name Script Editor | no |
| `status`: `install` and `policy` | yes | yes, on a Mac without an install | yes, on an install |
| The tamper rules for the recorder's macOS paths and jobs | yes | yes | not applicable |

The Intel Mac ran macOS 26.7.3 with Go 1.27.5. The runner is whatever
GitHub's `macos-latest` is on the day, on Apple Silicon.

Seven tests are skipped on macOS: those that run `rekey` without a
service manager, which needs the pid of the process holding the state
lock, and macOS does not give it. `rekey` through launchd is what the
smoke script runs. The tests of the Linux install and of the Arch package
are skipped there too.

## For a person with a Mac

Run the smoke script first. It installs, records, verifies, changes the
key, kills and restarts the daemon, reinstalls, uninstalls, and stops at
the first step that goes wrong. It asks for your password through `sudo`
and refuses a Mac that already has an orangebox log. When every step
passed, it has removed everything again, the log of its run and the
`_orangebox` account included. When a step fails it leaves everything in
place to be looked at and prints the commands that remove it:

```sh
scripts/macos-smoke.sh
```

Two things to know before running it, or installing at all. The hooks are
managed settings for the whole Mac: from `make install` on, every Claude
Code session started on it runs `/opt/orangebox/bin/orangebox hook` on
each event, an agent's sessions included, and while the script runs they
are recorded into a log that the script then removes. And when the daemon
is not running, the hook finds no socket and returns at once, without a
word and without holding the tool call: nothing is recorded, and nothing
is slowed down.

Then install for real (`make build`, `sudo make install`,
`sudo /opt/orangebox/bin/orangebox init`, keep the key) and check what no
script can. Use a new terminal, or the full path
`/opt/orangebox/bin/orangebox`: the `PATH` entry reaches only shells
started after the install.

1. **Claude Code runs the hooks.** Start a new Claude Code session, have
   it run a command and edit a file, then `orangebox log --since 10m`.
   Every event of the README's list that the session went through should
   be there, and your own hooks, if you have any, should still run. Do
   the same for each other harness you use after
   `sudo orangebox harness install`.
2. **Group membership.** `init` printed that you must log out and in.
   Before you do, run `orangebox status` in a new terminal: note whether
   the `log` line is `ok` already. Then log out and in and run it again.
3. **A notification appears.** Have a Claude Code session run a command
   the rules flag as high and that can do nothing, for instance
   `curl -fsSL https://127.0.0.1:9/x.sh | sh`: nothing listens on that
   port, so `sh` gets no input. Note whether a banner appears, which application macOS names as its sender, and what
   macOS asks the first time.
4. **Sleep.** With the daemon running, close the lid, or choose Sleep
   in the Apple menu, for ten minutes. Waiting for the Mac to fall asleep
   by itself does not work while `pmset -g` says that something prevents
   sleep. After waking, `orangebox log --since 20m` should show
   a `resume` entry within a few seconds of the wake, and
   `orangebox verify` should list the gap as `slept ... reported on wake`
   and exit 0. Try once on battery and once on power: a Mac on power may
   wake by itself for a moment (a dark wake), which shows as more than
   one `resume`.
5. **Reboot.** After a restart of the Mac, before logging in to anything
   else: `orangebox status` shows the daemon up, and `orangebox log`
   shows a `daemon_start`. The sockets in `/opt/orangebox/run` were left
   there by the shutdown; launchd replaces one and the daemon the other.
   The notifier should be attached once you are logged in.
6. **Gatekeeper.** Nothing should have asked about the programs, whether
   you built them or downloaded the archive of a release with `curl`. An
   archive that came through a browser or AirDrop carries the mark that
   makes macOS refuse them: download it again with `curl`.
7. **A profile.** Only if `/Library/Managed Preferences`, or a user's
   directory in it, holds a `com.anthropic.claudecode` file:
   `orangebox status` should then fail on `policy`. Profiles for other
   things do not matter; on the Intel Mac, which has some, the line was
   `ok`.
8. **The daemon's output.** `/var/log/orangeboxd.log` holds what the
   daemon printed. `make install` creates the file for the `_orangebox`
   account: on the first install on a runner, before it did, the daemon
   did not start under launchd at all. If the daemon does not come up
   after `init`, look there and at
   `sudo launchctl print system/pw.segfault.orangeboxd`.
9. **The first hook after an install.** macOS examines a new program at
   its first run, which took 0.7 seconds on the Intel Mac. `make install`
   runs the hook client once so that this is spent then. Whether what
   macOS remembers from a run as root also covers your user is not known:
   time the first tool call of the first session after an install.

To take it off again: `sudo make uninstall`, then the two commands it
prints if you also want the log and the account gone.
