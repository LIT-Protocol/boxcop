# Security policy

BoxCop is security software that runs with elevated trust on your Mac. Reports
of ways to bypass it, crash it, or turn it against its user are the most useful
contributions the project can get.

## Reporting a vulnerability

Please report privately through GitHub:
**[Report a vulnerability](https://github.com/LIT-Protocol/boxcop/security/advisories/new)**
(Security tab → Advisories → Report a vulnerability). Do not open a public issue
for an unfixed vulnerability.

Include what you can: the BoxCop version and build profile, the macOS version,
steps or a proof of concept, and what an attacker gains. Use inert fixtures, not
live malware.

We aim to acknowledge a report within 3 working days and to tell you what we
plan to do within 10. We will credit you in the advisory and release notes
unless you ask us not to. There is no bug bounty.

## What counts

In scope:

- Bypassing a layer **within its documented coverage**: a listed package release
  that installs through the install gate, a contained install script reaching a
  host that is not approved, a listed host that outbound control should have
  matched, a protected credential file read by a covered agent.
- Anything that lets another local user or an unprivileged process control
  BoxCop, read its journals, or switch a protection off.
- Flaws in feed or update verification: accepting an unsigned, rolled-back or
  tampered feed or update.
- Any connection or data flow that is not listed in
  [docs/network-egress.md](docs/network-egress.md).
- Memory safety, injection, path traversal, privilege escalation, and ways to
  make BoxCop break the machine it protects.
- Weaknesses in the feed publisher or the release pipeline in `.github/`.

Not vulnerabilities, but welcome as ordinary issues:

- Limits that the [README](README.md) and the layer docs already state, such as
  package managers that are not routed or exact-host matching in outbound
  control. Proposals and pull requests that remove a limit are very welcome.
- A malicious package or domain that is missing from the upstream intelligence.
  Use the "Wrong block or missed threat" issue form.

## Supported versions

Only the latest release receives fixes. BoxCop updates itself from signed
releases, and builds from source should track `main`.

## Audits

The most recent review of the code, with what was fixed and what remains open,
is in [docs/security-audit.md](docs/security-audit.md).
