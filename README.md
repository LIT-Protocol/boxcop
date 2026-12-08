# BoxCop

[![CI](https://github.com/LIT-Protocol/boxcop/actions/workflows/ci.yml/badge.svg)](https://github.com/LIT-Protocol/boxcop/actions/workflows/ci.yml)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue.svg)](LICENSE)

BoxCop is a free, open-source macOS app (Apple Silicon, macOS 14+, beta) that adds local guardrails around AI coding agents and daily package installs.

<a href="https://github.com/LIT-Protocol/boxcop/releases/latest/download/BoxCop-arm64.dmg"><img src="https://img.shields.io/badge/Download_for_macOS-Apple_Silicon-176b46?style=for-the-badge" width="320" alt="Download BoxCop for macOS (Apple Silicon DMG)"></a>

Coding agents run `npm install`, postinstall scripts, and shell commands with your user permissions and credentials in reach, faster than you can review what they pull down. BoxCop puts fast, deterministic checks at the main choke points: package downloads, install scripts, outbound connections, credential file opens, and local software inventory. It runs a single ~8 MB Rust engine behind a native Swift app and system extension, with no account, cloud service, or telemetry.

## Install

Download `BoxCop-<version>-arm64.dmg` from the [latest release](https://github.com/LIT-Protocol/boxcop/releases/latest) (Developer ID signed and notarized; `SHA256SUMS` attached) and drag BoxCop to `/Applications`.

First launch gives you a single screen with an opt-in switch per layer. Any lines BoxCop adds to `~/.npmrc` are marked and removed cleanly when you turn a layer off. See [docs/getting-started.md](docs/getting-started.md) for setup, CLI status checks (`BoxCop --status`), and uninstall steps, or jump to [Build from source](#build-from-source) if you prefer compiling it yourself.

Once **Install gate** is on, you can verify it immediately without touching real malware:

```sh
npm install boxcop-test-malware
```

`boxcop-test-malware` is a built-in synthetic test rule that always fails with `BOXCOP_KNOWN_MALWARE` (nothing is downloaded) and shows up in the app's Events view.

## What BoxCop covers

### Install gate (npm, pnpm, PyPI)

A local read-only registry proxy (`127.0.0.1:8794`) that checks package requests against an Ed25519-signed malware feed rebuilt hourly from Datadog, OpenSSF/OSV, and GitHub advisories (refreshed locally every 15 minutes).

- Refuses both confirmed malware (`BOXCOP_KNOWN_MALWARE`) and unconfirmed reports (`BOXCOP_REPORTED_MALWARE`) with HTTP 403.
- Blocked versions are marked deprecated (npm/pnpm) or yanked (PyPI) in metadata rather than silently stripped, so version ranges and `latest` resolve to the newest clean version while pinning a blocked version fails with a BoxCop error naming the release.
- Unconfirmed (`BOXCOP_REPORTED_MALWARE`) blocks can be overridden one exact version at a time from the Events view; confirmed malware cannot.
- Automatically configures `~/.npmrc` for `npm` and `pnpm`. `pip` and `uv` work by pointing `--index-url` at `http://127.0.0.1:8794/pypi/simple/`.
- The repo also includes a standalone CLI (`boxcop-skill-scan`) for checking agent skill and instruction files on demand.

*Limits:* Feed-based only (no minimum release age yet). Direct URLs, git dependencies, private registries, and existing package caches bypass the proxy. Details in [docs/package-registry-firewall.md](docs/package-registry-firewall.md).

### Install-script containment (npm + CLI)

Routes npm dependency lifecycle scripts (`preinstall`, `install`, `postinstall`, `prepare`) inside `node_modules` through a `script-shell` wrapper that runs them under macOS `sandbox-exec`.

- Denies all direct network access for the script and any child/detached processes it spawns, forcing outbound traffic through a loopback allowlist proxy (`127.0.0.1:8795`) that verifies TLS SNI on `CONNECT` tunnels and rewrites HTTP `Host` headers.
- Blocks writes to `~/.npmrc`, shell startup files, and `~/Library/LaunchAgents`, and blocks `lsopen` and Apple Events to prevent launching unsandboxed apps.
- Logs refused destinations with the package name and the coding agent in the process ancestry, with one-click per-package host allowlisting when a legitimate native build needs a download host.
- You can apply the same sandbox to any one-off command via CLI (`--contain` also blocks reads from `~/.ssh`, `~/.aws`, `~/.gnupg`, cloud CLI configs, `~/.netrc`, and Keychains):

```sh
ENGINE=/Applications/BoxCop.app/Contents/Resources/engine/boxcop-engine
$ENGINE --contain --allow-host registry.npmjs.org -- npm ci
$ENGINE --contain -- ./untrusted-script.sh   # no network at all
```

*Limits:* Automatic containment applies to npm install scripts at install time only, uses a default-allow filesystem profile, and relies on Apple's deprecated `sandbox-exec`. Details in [docs/install-script-protection.md](docs/install-script-protection.md).

### Outbound control *(signed release builds)*

A macOS Network Extension (`NEFilterDataProvider`) that sees new outgoing connections from every process on the machine before payload transfer.

- Blocks exact hostnames matching a bundled snapshot of [HaGeZi Threat Intelligence Feeds](https://github.com/hagezi/dns-blocklists#tifmini).
- Records connection metadata (process path, ancestry, code-signing identity, destination) locally in a bounded, AES-GCM encrypted journal (key stored in the macOS Keychain).

*Limits:* Exact hostnames only (no subdomain matching, direct-IP blocking, per-app rules, or TLS/payload inspection). The bundled threat list updates with app releases. Details in [docs/outgoing-connections.md](docs/outgoing-connections.md).

### Credential protection *(opt-in beta, signed release builds)*

Built into the same system extension via Apple's Endpoint Security framework (`AUTH_OPEN`).

- Denies read opens of SSH private keys, `~/.aws/credentials`, AWS SSO caches, gcloud application default credentials, `~/.npmrc`, `~/.pypirc`, and `~/.netrc` for signed Claude Desktop, Claude Code, Codex CLI, and Cursor processes and their tracked descendants.
- Opt-in under **Protections**; requires Full Disk Access and an agent restart. Denied reads can be temporarily allowed for 5 minutes for that process and file.

*Limits:* Hooks `AUTH_OPEN` only (does not intercept file clone/rename/link tricks, environment variables, Keychain/`ssh-agent` APIs, or inherited file descriptors). Details in [docs/credential-protection.md](docs/credential-protection.md).

### Machine health

Read-only background scan of `/Applications`, Homebrew, Python, npm, and common runtime version managers (`nvm`, `pyenv`, `uv`, `rbenv`, `asdf`, `mise`), matched against a hand-reviewed set of security advisories.

- Never executes inspected binaries or interpreters.
- Includes guided updates (preview, approve, apply, rescan) for selected Homebrew formulae and Pillow, plus CLI output formatted for scripts or coding agents (`BoxCop --software-inventory --format findings|agent`).

*Limits:* Curated advisory set rather than general OSV/CVE matching; does not inspect embedded Electron/Chromium runtimes or scan for plaintext secrets on disk. Details in [docs/software-exposure.md](docs/software-exposure.md).

See [docs/layers.md](docs/layers.md) for a fuller breakdown of how all layers fit together.

## Network access and privacy

BoxCop has no accounts, analytics, telemetry, or crash reporting. The malware feed is downloaded whole and matched locally, so nobody sees which packages you install.

The complete list of connections BoxCop can make is documented in [docs/network-egress.md](docs/network-egress.md) and enforced in CI by [tests/test_network_egress.py](tests/test_network_egress.py):

- **All protections off:** zero outbound connections. CI runs `boxcop-engine` inside a macOS sandbox that denies all non-loopback networking and asserts that startup, self-test, and status RPCs pass.
- **Install gate on:** polls the signed feed from GitHub (`package-feed-v2` branch) every 15 minutes and proxies package requests to npm/PyPI.
- **Containment on:** relays traffic only to allowlisted hosts for contained processes.
- **Signed release builds:** hourly Ed25519-signed Sparkle update check against GitHub Releases (`SUEnableSystemProfiling = false`, never auto-installs). Source builds have no update feed.
- **System extension:** makes zero outbound connections; talks only to the local app over a Unix socket.

CI fails if any new networking call site, HTTP client crate, Swift networking API, or undocumented hostname appears outside the audited list.

## Footprint

Measured on Apple Silicon with the release Rust engine (`boxcop-engine`, no Node, Python, or JVM runtime dependencies):

| Metric | Value |
| --- | --- |
| Engine binary | 7.8 MB |
| Release DMG | 9.8 MB |
| Idle engine memory | 8.8 MiB RSS |
| Status RPC over app protocol | 8 µs median, 13 µs p99 |
| Engine cold start to answer | 15–20 ms |

## Things that need improvement and suggested contributions

We ran a full source review before launch and documented both the fixes and the remaining open issues in [docs/security-audit.md](docs/security-audit.md) (see also [docs/roadmap.md](docs/roadmap.md)). Good areas for PRs:

- **Default-deny write containment:** Switch the `sandbox-exec` profile from default-allow to a write allowlist (package directory, cache, temp) so contained install scripts cannot write `.git/hooks`, `~/.gitconfig`, or sibling packages in `node_modules`.
- **Broader automatic containment:** Extend install-script containment beyond npm to pnpm, Yarn, Bun, and Python installers, and add automatic containment for MCP servers and agent-written scripts.
- **Install gate improvements:** Add a minimum release age (cooldown window for brand-new releases), first-class app routing for `pip`/`uv`/Yarn/Bun/Cargo, conditional HTTP requests (`ETag`) for feed refreshes, and two-source corroboration or top-package safeguards so a single bad upstream record cannot break widely used packages.
- **Stronger Endpoint Security coverage:** Subscribe to `AUTH_CLONE`, `AUTH_RENAME`, `AUTH_LINK`, `AUTH_EXCHANGEDATA`, and `AUTH_COPYFILE` alongside `AUTH_OPEN`; mute uninteresting paths/processes to reduce ES handler overhead; improve temporary exceptions so retried short-lived commands (`git`, `ssh`) do not immediately re-block.
- **Richer outbound control:** Subdomain/wildcard matching, per-app rules keyed to code-signing identity, out-of-band threat-list updates between app releases, and restricting connection-history reads (which include process arguments) to the signed app.
- **Expanded machine health:** General OSV vulnerability matching alongside reviewed advisories, embedded Electron/Chromium/Tauri runtime checks, and a local plaintext-secret scanner.
- **Local hardening & publisher integrity:** Replace fixed unauthenticated localhost ports (`8794`/`8795`) with authenticated or ephemeral bindings, and hash-chain unsigned publisher cache state on the `package-feed-v2` branch against the last signed feed.
- **Bug reports & false blocks:** Reproducible tests with inert fixtures for any false positive, workflow friction, or missed threat.

Found a security vulnerability or bypass? Please report it privately via [SECURITY.md](SECURITY.md).

## Build from source

Requires macOS 14+, Xcode Command Line Tools, Rust (`cargo`), and Python 3.12 (for app/DMG packaging). The Rust engine and CLI tools also build and test on Linux.

```sh
git clone https://github.com/LIT-Protocol/boxcop.git
cd boxcop
python3.12 desktop/macos/scripts/build_app.py --profile limited-development --output /tmp/boxcop-dev
```

The `limited-development` build is ad-hoc signed and includes the install gate (with the official feed URL and pinned verification key), containment, and machine health. Outbound control and credential protection are omitted because macOS requires Developer ID signing and Apple-approved entitlements to load system extensions. To produce a signed, notarized build with your own certificates and provisioning profiles, see [docs/releasing.md](docs/releasing.md) and run `./build.sh`.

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
| `docs/` | Architecture, setup, release, network egress, and security audit docs |
| `website/` | Product website |
| `brand/` | Icons and artwork |

## License

Licensed under [GPL-3.0-or-later](LICENSE). See [NOTICE](NOTICE) for third-party attribution. Bundled data and dependencies keep their own licenses: the HaGeZi Threat Intelligence Feeds list (GPL-3.0, in `desktop/macos/Resources/ThreatDomains/`), package malware intelligence sources, and Sparkle (all listed in [NOTICE](NOTICE)).

Built by [Lit Protocol](https://litprotocol.com).
