# BoxCop

[![CI](https://github.com/LIT-Protocol/boxcop/actions/workflows/ci.yml/badge.svg)](https://github.com/LIT-Protocol/boxcop/actions/workflows/ci.yml)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)

BoxCop is a free, open-source macOS app (Apple Silicon, macOS 14+, beta) that puts deterministic local guardrails around AI coding agents and daily package installs.

[![Download BoxCop for macOS (Apple Silicon DMG)](docs/images/download-macos.svg)](https://github.com/LIT-Protocol/boxcop/releases/latest/download/BoxCop-arm64.dmg)

Coding agents run `npm install`, postinstall scripts, and shell commands with your user permissions and credentials in reach, faster than you can review what they pull down. BoxCop puts fast, auditable checks at four main local boundaries — package downloads, install scripts, outbound connections, and local software inventory — plus optional checks for installed agent skills and an Endpoint Security credential-read guard. It runs a single ~8 MB synchronous Rust engine behind a native SwiftUI app and macOS system extension — no account, no cloud service, no custom root CA / TLS interception, and no telemetry.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/app-events-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="docs/images/app-events-light.png">
    <img alt="BoxCop Events view showing blocked malicious package installs, contained postinstall network attempts, outbound threat-list blocks, and machine health findings" src="docs/images/app-events-light.png" width="840">
  </picture>
</p>

## Install and verify in 30 seconds

Install with [Homebrew](https://github.com/LIT-Protocol/homebrew-tap):

```sh
brew install --cask lit-protocol/tap/boxcop
```

Or download `BoxCop-arm64.dmg` above / grab the versioned DMG from the [latest release](https://github.com/LIT-Protocol/boxcop/releases/latest) (Developer ID signed and notarized; `SHA256SUMS` and `build-evidence.json` attached) and drag BoxCop to `/Applications`.

First launch gives you a single screen with an opt-in switch per layer. Any lines BoxCop adds to `~/.npmrc` are clearly marked and removed cleanly when you turn a layer off. See [docs/getting-started.md](docs/getting-started.md) for setup, CLI status checks (`BoxCop --status`), and uninstall steps, or jump to [Build from source](#build-from-source) if you prefer compiling it yourself.

Once **Install gate** is on, verify it immediately without touching real malware:

```sh
npm install boxcop-test-malware
```

`boxcop-test-malware` is a built-in synthetic test rule that always fails with `BOXCOP_KNOWN_MALWARE` (nothing is downloaded, nothing hits npmjs.org) and shows up in the Events view.

## 40-second live demo

Recorded on macOS with signed BoxCop 1.1.1 (SIP enabled): blocking `npm install boxcop-test-malware`, sandboxing a hostile `postinstall` script without a root CA, and denying `~/.aws/credentials` reads + outbound exfil via `boxcop-engine --contain`.

<p align="center">
  <a href="https://boxcop.litprotocol.com/#demo">
    <img alt="Watch 40-second live BoxCop macOS demo showing Install gate, postinstall Containment, and CLI --contain blocking malware, ~/.zshrc persistence, and ~/.aws/credentials reads" src="docs/images/demo-video-preview.jpg" width="840">
  </a>
</p>

## Architecture

BoxCop runs entirely on your Mac across three local privilege boundaries, with zero cloud backend and no MITM root certificate:

```text
  AI Agents / Terminal / Package Managers
    │
    ├── npm / pnpm / pip ──────────► ephemeral 127.0.0.1 proxy     Install gate (Rust)
    │                                  └─ Ed25519-signed malware feed,
    │                                     marks blocked releases deprecated/yanked
    │
    ├── npm postinstall scripts ───► sandbox-exec + ephemeral proxy Containment (Rust)
    │   (or `boxcop-engine --contain`) └─ Denies direct net + default-deny writes;
    │                                     verifies TLS ClientHello SNI + HTTP Host
    │
    ├── All outbound sockets ──────► NEFilterDataProvider (root sysext, Swift)
    │                                  └─ Drops listed threat hosts before payload;
    │                                     AES-256-GCM encrypted local journal
    │
    └── Agent credential access ───► Endpoint Security AUTH_* (opt-in beta, Swift)
        (off by default, experimental) └─ Denies SSH/AWS/gcloud/registry reads for
                                          signed Claude / Codex / Cursor & descendants

  BoxCop.app (SwiftUI) ◄── stdin/stdout NDJSON pipe ──► boxcop-engine (~8 MB Rust)
                       ◄── Unix socket (audit-token) ─► BoxCopNetworkFilter (sysext)
```

No custom root CA is installed into macOS or your toolchains, so TLS certificate pinning stays intact. See [docs/threat-model.md](docs/threat-model.md) for trust boundaries, failure modes, and what is explicitly out of scope.

## What BoxCop covers

### 1. Install gate (npm, pnpm, PyPI)

A local read-only registry proxy checks package requests against an Ed25519-signed malware feed from Datadog, OpenSSF/OSV, and GitHub advisories. The publisher runs on a 10-minute schedule. While the install gate is on, BoxCop checks for updates every 5 minutes. The proxy uses an ephemeral `127.0.0.1` port discovered over an owner-only Unix socket with [HMAC-SHA256 identity verification](docs/local-service-discovery.md).

- Refuses both confirmed malware (`BOXCOP_KNOWN_MALWARE`) and unconfirmed reports (`BOXCOP_REPORTED_MALWARE`) with HTTP 403.
- Blocked versions are marked deprecated (npm/pnpm) or yanked (PyPI) in metadata rather than silently stripped, so version ranges and `latest` resolve to the newest clean version while pinning a blocked version fails loudly with a BoxCop error naming the release.
- Unconfirmed (`BOXCOP_REPORTED_MALWARE`) blocks can be overridden one exact version at a time from the Events view; confirmed malware cannot.
- Automatically configures and updates `~/.npmrc` for `npm` and `pnpm`. `pip` (`--index-url`) and `uv` (`--default-index`) can opt in per command using `boxcop-engine --registry-url --format pypi` without modifying user or project config; see the [pip and uv walkthrough](docs/package-registry-firewall.md#using-pip-and-uv-with-the-local-index).
- Optional, off-by-default **Minimum release age (npm)** cooldown blocks newly published npm versions (and versions missing a valid registry publish time) with `BOXCOP_RELEASE_TOO_NEW` while letting ranges resolve to older eligible versions.

*Limits:* Minimum release age is opt-in and covers npm only (PyPI remains feed-based only). Direct URLs, git dependencies, private registries, and existing package caches bypass the proxy. Details in [docs/package-registry-firewall.md](docs/package-registry-firewall.md).

### 2. Install-script containment (npm + CLI)

Routes npm dependency lifecycle scripts (`preinstall`, `install`, `postinstall`, `prepare`) inside `node_modules` through a `script-shell` wrapper that runs them under macOS `sandbox-exec`.

- Denies all direct network access for the script and any child/detached processes it spawns, forcing outbound traffic through an ephemeral loopback allowlist proxy (bound on `127.0.0.1` with `:0`, discovered over an owner-only Unix socket with HMAC-SHA256 identity verification and mandatory per-run tokens; see [docs/local-service-discovery.md](docs/local-service-discovery.md)) that verifies TLS SNI on `CONNECT` tunnels (rejecting ECH and port-80 `CONNECT`) and rewrites HTTP `Host` headers.
- Uses a default-deny write allowlist (only the active package directory, npm cache, an isolated per-run `TMPDIR`, and standard `/dev/*` devices are writable) with a trailing deny on `~/.npmrc`, `~/.gitconfig`, `~/.cargo/config.toml`, `~/.cargo/config`, all read-denied credentials, shell startup files, `~/.ssh`, coding-agent configs, `~/Library/LaunchAgents`, and BoxCop's state folders (including resolved symlink targets, `CARGO_HOME` overrides, and pinned writable ancestors), and denies `lsopen` and Apple Events to prevent launching unsandboxed apps.
- Denies install scripts reads of `~/.ssh`, `~/.aws`, `~/.gnupg`, cloud CLI configs, `~/.netrc`, `~/.pypirc`, `~/.docker/config.json`, `~/.cargo/credentials.toml`, `~/.cargo/credentials` (plus `CARGO_HOME` overrides), `~/.npmrc`, the project `.npmrc` and Keychains, removes secret-named environment variables (`NPM_TOKEN`, `GITHUB_TOKEN`, `CARGO_REGISTRY_TOKEN`, `*_API_KEY` and similar), and gives nested npm a token-free copy of the npm configuration that keeps BoxCop's registry routing.
- Logs refused destinations with the package name and the coding agent in the process ancestry, with one-click per-package host allowlisting when a legitimate native build needs a download host.
- Apply the same sandbox to any one-off command via CLI (`--contain` blocks the same credential reads and removes the same environment variables):

```sh
ENGINE=/Applications/BoxCop.app/Contents/Resources/engine/boxcop-engine
$ENGINE --contain --allow-host registry.npmjs.org -- npm ci
$ENGINE --contain -- ./untrusted-script.sh   # no network at all
```

*Limits:* Automatic containment applies to npm install scripts at install time only, still allows reads of files other than the listed credential locations, relies on Apple's deprecated `sandbox-exec`, and restricts writes to the package directory, npm cache, per-run `TMPDIR` and, for Puppeteer, Cypress, Prisma and Electron, that package's own download cache (which can affect other scripts writing outside their folder or to `~/Library/Caches/`). Details in [docs/install-script-protection.md](docs/install-script-protection.md).

### 3. Outbound control *(signed release builds)*

A macOS Network Extension (`NEFilterDataProvider`) that sees new outgoing connections from every process on the machine before payload transfer.

- Blocks hostnames (and their subdomains) matching a bundled snapshot of [HaGeZi Threat Intelligence Feeds](https://github.com/hagezi/dns-blocklists#tifmini), plus optional custom user block rules supporting exact hosts (`example.test`) and explicit subdomain wildcards (`*.example.test`, covering subdomains only and not the bare domain).
- Records connection metadata (process path, ancestry, code-signing identity, destination) locally in a bounded, AES-256-GCM encrypted journal (key stored in the macOS Keychain).

*Limits:* The bundled threat list matches by hostname only, so a connection made by IP address is not matched; direct-IP blocking, per-app rules, and TLS/payload inspection are not supported. The bundled threat list updates with app releases. Details in [docs/outgoing-connections.md](docs/outgoing-connections.md).

### 4. Machine health

Read-only background scan of `/Applications`, Homebrew, Python, npm, and common runtime version managers (`nvm`, `pyenv`, `uv`, `rbenv`, `asdf`, `mise`), matched against a hand-reviewed set of security advisories.

- Never executes inspected binaries or interpreters; traverses directories descriptor-relatively with `O_NOFOLLOW`.
- Includes guided updates (preview, approve, apply, rescan) for selected Homebrew formulae and Pillow, plus CLI output formatted for scripts or coding agents (`BoxCop --software-inventory --format findings|agent`).

*Limits:* Curated advisory set rather than general OSV/CVE matching; does not inspect embedded Electron/Chromium runtimes or scan for plaintext secrets on disk. Details in [docs/software-exposure.md](docs/software-exposure.md).

### Skill protection *(off by default)*

Turn on **Skill protection** to check installed agent skills in your home folder and projects you select. BoxCop checks `SKILL.md` and bundled helpers locally. Only a file matching a confirmed malware hash triggers automatic quarantine. Suspicious instructions and reported sources go to **Health** for quiet review. You can inspect, dismiss, quarantine and restore there.

Checks happen after installation. An agent can load a skill before BoxCop sees it. Each pass shares up to 256 MiB across as many as 4,096 skills, visiting different folders in turn and checking instructions and scripts first. Health shows any coverage gaps. See [Skill protection](docs/skill-security.md) for supported folders, recovery, limits and the separate offline `boxcop-skill-scan` command.

### Experimental (off by default): Credential protection *(signed release builds)*

Built into the same system extension via Apple's Endpoint Security framework (`AUTH_OPEN`, `AUTH_CLONE`, `AUTH_RENAME`, `AUTH_LINK`, `AUTH_COPYFILE`, and `AUTH_EXCHANGEDATA`), and off by default under **Protections** (not shown in onboarding, Overview, Events, or `BoxCop --status`).

- Denies read opens and copy/clone/link/rename/exchange operations on SSH private keys (any file directly in `~/.ssh` other than the configuration, host lists, authorized keys and `.pub` files), `~/.aws/credentials`, AWS SSO caches, Google Cloud, Azure, GitHub CLI, Kubernetes, Docker, Cargo (`~/.cargo/credentials.toml`, `~/.cargo/credentials`), Git and GnuPG credentials, `~/.pypirc`, and `~/.netrc` for four hardcoded signed binaries (Claude Desktop, Claude Code, Codex CLI, and Cursor) and their tracked descendants (matched by kernel-verified Team ID + signing identifier and tracked across `fork`/`exec`/`exit` via full audit tokens).
- Requires Full Disk Access for **BoxCop Network Filter** and an agent restart.

*Limits & current status:* Early opt-in beta with open gaps in [docs/credential-protection.md](docs/credential-protection.md) and [docs/security-audit.md](docs/security-audit.md): covers `AUTH_OPEN`, `AUTH_CLONE`, `AUTH_RENAME` (source and existing destination), `AUTH_LINK`, `AUTH_COPYFILE`, and `AUTH_EXCHANGEDATA` (does not intercept environment variables, Keychain/`ssh-agent` APIs, or inherited file descriptors); does not recognize npm/Homebrew-installed CLIs or other agents; uses a serial ES callback (kernel-level self-muting, read-only system `AUTH_OPEN` target-path muting, and dynamic non-agent file-event muting with `AUTH_EXEC` unmuting are unit-tested and awaiting signed VM acceptance); temporary 5-minute exceptions are keyed to the blocked process incarnation so retried short-lived commands (`git`, `ssh`) block again; denials appear only as the last 5 in-memory lines on the Protections card; `~/.npmrc` is left readable so agent-run npm keeps BoxCop's routing; agents cannot use their own `gh`, `docker`, `kubectl`, `az` or `gcloud` logins unless you allow the block; and live VM acceptance has only been run against a synthetic Cursor probe (most recently in December 2026 for open, clone, link and rename; not for copyfile, exchangedata, or kernel muting, and not across live interactive sessions for all four agents).

See [docs/layers.md](docs/layers.md) for a fuller breakdown of how all layers fit together and how BoxCop credits open-source reference tools (LuLu, Santa, sandbox-runtime, nono, OSV-Scanner, SkillSpector).

## Why one app instead of separate tools?

Great standalone tools exist for pieces of this (LuLu / Little Snitch for outbound firewalls, `sandbox-exec` / `nono` for sandboxing, Socket / Safe Chain for packages, OSV-Scanner for vulnerabilities). BoxCop combines the common local guardrails into one native Mac app so that:

- **Layers share context:** Events correlate process ancestry with package installs, install scripts, and outbound flows in one place.
- **No root CA / TLS MITM:** No custom CA pushed into Keychain, Node, Python, Git, or browsers.
- **Tiny native footprint:** One ~8 MB synchronous Rust engine (no Node, Electron, Python, or JVM runtime).
- **100% local & GPL-3.0:** No account, cloud lookups, or per-seat enrollment required to protect your own machine.

## Network access and privacy

BoxCop has no accounts, analytics, telemetry, or crash reporting. The package and skill lists are downloaded whole and matched locally. The feed requests reveal no package or skill names.

The complete list of connections BoxCop can make is documented in [docs/network-egress.md](docs/network-egress.md) and enforced in CI by [tests/test_network_egress.py](tests/test_network_egress.py):

- **All protections off:** zero outbound connections. CI runs `boxcop-engine` inside a macOS `sandbox-exec` profile that denies all non-loopback networking (verified with a failing `nc` probe) and asserts that startup, self-test, and status RPCs pass.
- **Install gate on:** polls the signed feed from GitHub (`package-feed-v2` branch) every 5 minutes and proxies package requests to npm/PyPI.
- **Containment on:** relays traffic only to allowlisted hosts for contained processes.
- With **Skill protection** on, BoxCop fetches a signed list from the same GitHub branch at startup or resume and roughly every 15 minutes. File changes and manual checks stay offline.
- **Signed release builds:** hourly Ed25519-signed Sparkle update check against GitHub Releases (`SUEnableSystemProfiling = false`, never auto-installs). Source builds have no update feed.
- **System extension:** makes zero outbound connections; talks only to the local app over a Unix socket authenticated by audit token.

CI fails if any new networking call site, HTTP client crate, Swift networking API, or undocumented hostname appears outside the audited list.

## Footprint

Measured on Apple Silicon with the release Rust engine (`boxcop-engine`, synchronous Rust with `ureq` — no async runtime, Node, Python, or JVM):

| Metric | Value |
| --- | --- |
| Engine binary | 7.8 MB |
| Release DMG | 9.8 MB |
| Idle engine memory | 8.8 MiB RSS |
| Status RPC over app protocol | 8 µs median, 13 µs p99 |
| Engine cold start to answer | 15–20 ms |

## Threat model, security audit, and suggested contributions

Before launch we wrote up the [threat model](docs/threat-model.md) and ran a full source review documenting both the fixes and the remaining open issues in [docs/security-audit.md](docs/security-audit.md) (see also [docs/roadmap.md](docs/roadmap.md)). Good areas for PRs:

- **Broader automatic containment:** Extend install-script containment beyond npm to pnpm, Yarn, Bun, and Python installers, and add automatic containment for MCP servers and agent-written scripts.
- **Install gate improvements:** Extend opt-in minimum release age to PyPI, add first-class app routing for `pip`/`uv`/Yarn/Bun/Cargo, and two-source corroboration or top-package safeguards so a single bad upstream record cannot break widely used packages.
- **Stronger Endpoint Security coverage:** Complete signed VM acceptance for `AUTH_COPYFILE`, `AUTH_EXCHANGEDATA`, kernel-level ES muting / `AUTH_EXEC` unmuting, and the newly added Cargo credential fixtures; improve temporary exceptions so retried short-lived commands (`git`, `ssh`) do not immediately re-block.
- **Richer outbound control:** Per-app rules keyed to code-signing identity, out-of-band threat-list updates between app releases, and restricting connection-history reads (which include process arguments) to the signed app.
- **Expanded machine health:** General OSV vulnerability matching alongside reviewed advisories, embedded Electron/Chromium/Tauri runtime checks, and a local plaintext-secret scanner.
- **Local hardening & publisher integrity:** Hash-chain unsigned publisher cache state on the `package-feed-v2` branch against the last signed feed, and optionally add per-connection authentication (Unix socket or local bridge) for `npm`/`pnpm`/`pip`/`uv` traffic beyond the ephemeral UDS + HMAC discovery implemented in [docs/local-service-discovery.md](docs/local-service-discovery.md).
- **Bug reports & false blocks:** Reproducible tests with inert fixtures for any false positive, workflow friction, or missed threat.

Found a security vulnerability or bypass within a layer's documented coverage? Please report it privately via [SECURITY.md](SECURITY.md).

## Build from source

Requires macOS 14+, Xcode Command Line Tools, Rust (`cargo`), and Python 3.12 (for app/DMG packaging). The Rust engine and CLI tools also build and test on Linux.

```sh
git clone https://github.com/LIT-Protocol/boxcop.git
cd boxcop
python3.12 desktop/macos/scripts/build_app.py --profile limited-development --output /tmp/boxcop-dev
```

The `limited-development` build is ad-hoc signed and includes the install gate (with the official feed URL and pinned verification key), containment, skill protection and machine health. Outbound control and credential protection are omitted because macOS requires Developer ID signing and Apple-approved entitlements to load system extensions. To produce a signed, notarized build with your own certificates and provisioning profiles, see [docs/releasing.md](docs/releasing.md) and run `./build.sh`.

For testing changes to system extensions or `~/.npmrc` routing safely, see the disposable VM setup in [docs/vm-lab.md](docs/vm-lab.md).

### Running checks

Pull requests from forks run the full CI suite with no secrets required (see [CONTRIBUTING.md](CONTRIBUTING.md)):

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
swift test --package-path desktop/macos
cargo build --locked --bin boxcop-engine && .venv/bin/python -m pytest -q tests
```

## Repository layout

| Directory | Contents |
| --- | --- |
| `engine/` | Rust protection engine (`boxcop-engine`): install gate, containment, inventory |
| `desktop/macos/` | Swift app, Network + Endpoint Security system extension, build scripts, Swift tests |
| `tools/` | Rust CLIs: feed publisher, skill scanner (`boxcop-skill-scan`), inventory |
| `tests/` | Packaging, script, network-egress, and VM acceptance tests |
| `docs/` | Threat model, architecture, setup, release, network egress, and security audit docs |
| `website/` | Static product website (HTML + CSS only, zero JS/trackers) |
| `brand/` | Icons and artwork |

## License and sustainability

Licensed under [GPL-3.0-or-later](LICENSE) with no contributor license agreement (you keep your copyright). See [NOTICE](NOTICE) for third-party attribution. Bundled data and dependencies keep their own licenses: the HaGeZi Threat Intelligence Feeds list (GPL-3.0, in `desktop/macos/Resources/ThreatDomains/`), package malware intelligence sources, reviewed skill indicators, and Sparkle (all listed in [NOTICE](NOTICE)).

Built by [Lit Protocol](https://litprotocol.com) as free, open-source software for individuals — no account, no cloud, no telemetry, and no token or crypto component. If enough developers and teams adopt BoxCop, we plan to offer an optional paid team layer (shared policies and lightweight security posture for high-trust teams, not invasive MDM) while keeping the individual Mac app free and GPL-3.0.
