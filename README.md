# BoxCop

Local protection for Macs that run AI coding agents.

BoxCop checks package installs, contains npm install scripts, blocks connections
to known threat domains, and checks installed software for known issues. It runs
on your Mac without an account.

**Status: macOS beta.** Coverage is incomplete and depends on which protections
you enable. BoxCop shows the state of each layer; see the limits below before
relying on it.

## What it does

| Risk | Layer | Built today | Current limits |
| --- | --- | --- | --- |
| An agent installs something malicious: a compromised npm or PyPI release, a fake skill | **1. Install gate** | A local registry proxy refuses npm and PyPI releases listed in a signed feed built from Datadog, OpenSSF and GitHub intelligence. Both tiers are refused: confirmed malware, and releases reported as malware but not yet confirmed. A blocked version fails in the terminal with an error that names BoxCop, while ranges and tags resolve to the highest clean version. Routing for npm and pnpm is opt-in. A separate command-line scanner checks skill and instruction files on demand. | The reported tier includes research and borderline packages, so a legitimate release can be refused; you can allow one exact release of that tier from its event. Confirmed malware cannot be allowed. No minimum release age. No pip or uv routing in the app. No MCP server or extension checks. Skill checks are narrow patterns. |
| Allowed code behaves badly when it runs: an install script sends credentials out | **2. Containment** | npm dependency install scripts run in a sandbox. Their only network path is a local proxy that allows only hosts on its allowlist. Writes to shell and npm configuration are denied. Blocks are reported with the package and the agent that started the install. The same mechanism can run a single command contained from the command line. | Automatic only for npm install scripts. Agent-written scripts, downloaded binaries, MCP servers, pnpm, Yarn and Python installers are not contained automatically. Built on `sandbox-exec`, which Apple has deprecated. |
| Data leaves through any app: a connection to a malware host | **3. Outbound control** | A network system extension records every app's new connections with process and signing identity, and blocks hostnames on a bundled threat list. | Reputation only. No per-app rules. No payload or secret inspection. The list updates only with app releases. Needs the signed build. |
| The machine is already weak: outdated runtimes and apps | **4. Machine health** | An inventory of apps, Homebrew, Python, npm and runtimes, matched against reviewed findings. Guided updates for a few Homebrew formulae and Pillow. | Findings are hand-reviewed, not general CVE coverage. No Electron or Chromium runtime checks. No scan for plaintext secrets. |

Agent hooks and local AI triage are disabled in this build. On upgrade, BoxCop
removes its registrations from Claude Code, Codex and Cursor.

See [protection layers](docs/layers.md) for implementation details and the
[roadmap](docs/roadmap.md) for planned work.

Endpoint Security credential protection is implemented as an opt-in beta in the
combined system extension. It requires a refreshed provisioning profile and
signed VM acceptance before release; see [coverage and setup](docs/credential-protection.md).

## Build from source

Requires macOS 14 or later, Xcode Command Line Tools, Rust (`cargo`), and Python 3.12 (for DMG packaging).

```sh
git clone https://github.com/LIT-Protocol/boxcop.git
cd boxcop
python3.12 desktop/macos/scripts/build_app.py --profile limited-development --output /tmp/boxcop-dev
```

The development build is ad-hoc signed and excludes outbound control. That layer
requires a Developer ID signed app and provisioned network extension.

BoxCop ships with the verification key and URL for its hourly package malware
feed. Turn on **Install gate** in Protections to use it. See the
[feed configuration and publisher guide](docs/package-registry-firewall.md).

For a signed, notarized distribution build, configure the certificates and
provisioning profiles in the [release guide](docs/releasing.md), then run:

```sh
./build.sh
```

Read [getting started](docs/getting-started.md) for first launch, protection tests,
status checks, and removal. Use a dedicated [macOS VM](docs/vm-lab.md) to test
changes to network extensions, package routing, or agent hooks.

## Contributing

Contributions are welcome: bug reports, documentation, reproducible protection
tests, and code improvements all help. See [CONTRIBUTING.md](CONTRIBUTING.md)
for setup, checks, and pull request guidance. For larger changes, open an issue
first to discuss scope and the protection boundary.

```sh
cargo test --workspace
swift test --package-path desktop/macos
.venv/bin/python -m pytest -q tests
```

## Repository guide

| Directory | Contents |
| --- | --- |
| `engine/` | Rust protection engine (`boxcop-engine`) and local triage |
| `desktop/macos/` | Swift app, network extension, build scripts, and Swift tests |
| `tools/` | Rust CLI tools: feed publisher, skill scanner, and inventory |
| `tests/` | Packaging/script Python tests and VM acceptance tools |
| `docs/` | Protection, setup, build, and release guides |
| `website/` | Product website |
| `brand/` | Icons and artwork |

## License

BoxCop code is licensed under [Apache-2.0](LICENSE). See [NOTICE](NOTICE)
for attribution and third-party components.

Bundled data and software keep their own licenses. In particular, the threat
domain list used by outbound control is the HaGeZi Threat Intelligence Feeds list,
licensed under GPL-3.0. It ships as a separate data file with its own license and
notice in `desktop/macos/Resources/ThreatDomains/`, and is not part of the
Apache-2.0 licensed code. The package malware intelligence and Sparkle each carry their own license, listed in [NOTICE](NOTICE).
