# BoxCop

[![CI](https://github.com/LIT-Protocol/boxcop/actions/workflows/ci.yml/badge.svg)](https://github.com/LIT-Protocol/boxcop/actions/workflows/ci.yml)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)

**A small, local, open-source guard for Macs that run AI coding agents and
install packages all day.**

Coding agents run `npm install` on your behalf, with your credentials in reach,
faster than you can read what they install. Supply-chain attacks are built for
exactly that: a compromised release, a postinstall script, and your tokens are
gone before the install finishes.

BoxCop puts cheap, deterministic checks at those points. It refuses npm and PyPI
releases known to be malicious, sandboxes npm install scripts so they cannot
reach hosts they have no reason to reach, blocks connections to known threat
domains, and tells you which installed software has known problems.

- **Local.** No account, no cloud service, no telemetry. It does not upload your
  code or anything else. [Every connection it can make is listed](docs/network-egress.md),
  and CI fails if that list stops being true.
- **Light.** The engine is one 7.8 MB Rust binary that idles at about 9 MiB of
  memory. The whole app is a 10 MB download.
- **Quiet.** It is designed to stay out of your way. A blocked package fails in
  your terminal with an error that says why, and ranges resolve to the newest
  clean version. If BoxCop bothers you, that is a bug:
  [open an issue or send a pull request](CONTRIBUTING.md).
- **Free software.** GPL-3.0-or-later, built in the open as a public good.
  Contributions are welcome.

**Status: macOS beta, Apple silicon, macOS 14 or later.** Coverage is incomplete
and depends on which protections you turn on. The table below says what each
layer does not do; please read it before relying on BoxCop.

## Install

Download `BoxCop-<version>-arm64.dmg` from the
[latest release](https://github.com/LIT-Protocol/boxcop/releases/latest), open
it, and drag BoxCop to Applications. Releases are Developer ID signed and
notarized; `SHA256SUMS` is attached to each release.

Setup is one screen with a switch per layer. [Getting started](docs/getting-started.md)
covers first launch, how to test each protection, status checks and removal.
The lines BoxCop adds to `~/.npmrc` are marked and removed again when you turn a layer off.

Prefer not to run a binary you did not build? [Build from source](#build-from-source).

## What it does, and what it does not

| Risk | Layer | Built today | Current limits |
| --- | --- | --- | --- |
| An agent installs something malicious: a compromised npm or PyPI release, a fake skill | **1. Install gate** | A local registry proxy refuses npm and PyPI releases listed in a signed feed built hourly from Datadog, OpenSSF and GitHub intelligence. Both tiers are refused: confirmed malware, and releases reported as malware but not yet confirmed. A blocked version fails in the terminal with an error that names BoxCop, while ranges and tags resolve to the highest clean version. Routing for npm and pnpm is opt-in. A separate command-line scanner checks skill and instruction files on demand. | It only knows what the feed knows: a brand-new attack is not blocked until it is reported. The reported tier includes research and borderline packages, so a legitimate release can be refused; you can allow one exact release of that tier from its event. Confirmed malware cannot be allowed. No minimum release age. No pip or uv routing in the app. No MCP server or extension checks. Skill checks are narrow patterns. |
| Allowed code behaves badly when it runs: an install script sends credentials out | **2. Containment** | npm dependency install scripts run in a sandbox. Their only network path is a local proxy that allows only hosts on its allowlist, and checks the TLS server name against the approved host. Writes to shell and npm configuration are denied. Blocks are reported with the package and the agent that started the install. The same mechanism can run a single command contained from the command line. | Automatic only for npm install scripts. Agent-written scripts, downloaded binaries, MCP servers, pnpm, Yarn and Python installers are not contained automatically. A contained script can still write files that run later, such as git hooks. Built on `sandbox-exec`, which Apple has deprecated. |
| Data leaves through any app: a connection to a malware host | **3. Outbound control** | A network system extension records every app's new connections with process and signing identity, and blocks hostnames on a bundled threat list. The record stays on your Mac, encrypted. | Reputation only, and exact hostnames only: subdomains of a listed domain and connections by IP address are not matched. No per-app rules. No payload or secret inspection. The list updates only with app releases. Needs the signed build. |
| The machine is already weak: outdated runtimes and apps | **4. Machine health** | An inventory of apps, Homebrew, Python, npm and runtimes, matched against reviewed findings. Guided updates for a few Homebrew formulae and Pillow. | Findings are hand-reviewed, not general CVE coverage. No Electron or Chromium runtime checks. No scan for plaintext secrets. |

Credential protection, built on Endpoint Security, is implemented as an opt-in
beta in the combined system extension: it denies covered agents read access to
credential files such as SSH keys and cloud tokens. It requires a refreshed
provisioning profile and signed VM acceptance before release, and it currently
sees file opens only; see [coverage and setup](docs/credential-protection.md).

Agent hooks and local AI triage are disabled in this build. On upgrade, BoxCop
removes its registrations from Claude Code, Codex and Cursor.

More detail: [protection layers](docs/layers.md), [roadmap](docs/roadmap.md).

## It does not phone home

A security tool that sees your installs and your network connections has to be
able to prove where that information goes. In BoxCop it goes nowhere.

- No telemetry, analytics, crash reporting or account exists in the code.
- With every protection off, the engine makes no connections at all. CI runs it
  inside a macOS sandbox that denies all outbound network and requires it to
  work.
- With protections on, it talks to the package registries you were already
  using, and downloads a signed malware feed from this repository. The feed is
  matched locally, so nobody learns which packages you install from the lookup.
- Release builds check GitHub for updates. Updates are signature-checked and
  never installed without your click. Builds from source do not check.
- The network extension makes no connections of its own.

The full list, with what is sent and how to verify it yourself, is in
[What BoxCop sends over the network](docs/network-egress.md). A test fails the
build if networking code appears anywhere that is not on the audited list.

## Footprint

Measured on Apple silicon with the release engine; your numbers will vary.

| | |
| --- | --- |
| Engine binary | 7.8 MB |
| Download (DMG) | 9.8 MB |
| Engine memory, idle | 8.8 MiB resident |
| Status request over the app protocol | 8 µs median, 13 µs p99 |
| Engine cold start to answer | 15–20 ms |
| Runtime dependencies | None. No Python, Node or JVM. |

The engine is Rust. The app and system extension are Swift. Nothing runs in the
cloud.

## Security

BoxCop was reviewed end to end before this announcement. The
[audit](docs/security-audit.md) lists what was found and fixed, and, just as
important, **what is still open**. Some of those are real weaknesses, and we
would rather you read them here than discover them.

Found a way around BoxCop? Please [report it privately](SECURITY.md).

## Build from source

Requires macOS 14 or later, Xcode Command Line Tools, Rust (`cargo`), and
Python 3.12 (for packaging).

```sh
git clone https://github.com/LIT-Protocol/boxcop.git
cd boxcop
python3.12 desktop/macos/scripts/build_app.py --profile limited-development --output /tmp/boxcop-dev
```

The development build is ad-hoc signed and has the install gate, containment and
machine health. Outbound control and credential protection are left out because
macOS only loads those extensions from a Developer ID signed app with
Apple-approved entitlements. The development build has no update feed.

BoxCop ships with the verification key and URL for its package malware feed.
Turn on **Install gate** in Protections to use it. See the
[feed configuration and publisher guide](docs/package-registry-firewall.md).

For a signed, notarized build with your own certificates and provisioning
profiles, see the [release guide](docs/releasing.md), then run `./build.sh`.

Use a dedicated [macOS VM](docs/vm-lab.md) to test changes to network
extensions, package routing, or agent hooks.

## Contributing

Bug reports, false-positive reports, documentation, reproducible protection
tests and code are all welcome. [CONTRIBUTING.md](CONTRIBUTING.md) has setup,
the checks CI runs, good first areas, and the few rules that keep BoxCop
trustworthy. Pull requests from forks get the full CI run; no secrets needed.

```sh
cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
swift test --package-path desktop/macos
.venv/bin/python -m pytest -q tests
```

## Repository guide

| Directory | Contents |
| --- | --- |
| `engine/` | Rust protection engine (`boxcop-engine`): install gate, containment, inventory |
| `desktop/macos/` | Swift app, network and Endpoint Security extension, build scripts, Swift tests |
| `tools/` | Rust CLI tools: feed publisher, skill scanner, and inventory |
| `tests/` | Packaging, script and network-egress tests, and VM acceptance tools |
| `docs/` | Protection, setup, build, release and audit documents |
| `website/` | Product website |
| `brand/` | Icons and artwork |

## License

BoxCop is free software, licensed under the
[GNU General Public License, version 3 or later](LICENSE). See [NOTICE](NOTICE)
for attribution and third-party components.

Bundled data keeps its own license: the threat domain list used by outbound
control is the HaGeZi Threat Intelligence Feeds list (GPL-3.0), shipped
unmodified with its license in `desktop/macos/Resources/ThreatDomains/`. The
package malware intelligence and Sparkle each carry their own license, listed in
[NOTICE](NOTICE).

Built by [Lit Protocol](https://litprotocol.com).
