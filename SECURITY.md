# Security policy

orangebox is a security tool, so a way around it is worth a private report.

## Reporting

Use "Report a vulnerability" under the Security tab of this repository. It
opens a private conversation with the maintainers. Please do not open a
public issue for something that lets an entry be changed, removed or kept
out of the log without it showing.

Say what the actor has (an agent without root, with root, another local
user), what you ran, and what `orangebox verify` said afterwards.

## What counts

[docs/threat-model.md](docs/threat-model.md) says what each actor can and
cannot do, and which limits are accepted. A report that breaks a "cannot",
or a crash or hang of the daemon that an agent without root can cause and
the threat model does not list, is a vulnerability.

A command the detection rules miss is not: the command is still recorded,
and rules can always be written around. Those reports are welcome as public
issues; the ones already known are in [docs/rules.md](docs/rules.md).

## Versions

Fixes are made on `main` and in the next release. There are no older
branches that receive them.
