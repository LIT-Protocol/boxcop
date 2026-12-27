# Threat model

BoxCop reduces the blast radius of running AI coding agents and daily package
installs on a developer's Mac. It is **defense in depth**, not a hard VM
boundary and not a substitute for OS security, least-privilege credentials, or
code review.

This document states what BoxCop defends against, where each trust boundary
sits, how each layer fails, and what is explicitly out of scope. For a code-level
list of known issues and open bypasses, see [security-audit.md](security-audit.md).

## Adversary model

BoxCop is designed around the practical threats a developer hits when letting
coding agents install packages and run commands locally:

1. **Compromised or typosquatted packages** (npm, pnpm, PyPI): an agent or
   developer installs a known-malicious release or a newly reported malicious
   package.
2. **Hostile dependency install scripts** (`preinstall`, `install`,
   `postinstall`, `prepare`): a package that is not yet on any malware feed runs
   a lifecycle script that tries to phone home, exfiltrate environment/files, or
   plant persistence in shell profiles, `~/.npmrc`, or `LaunchAgents`.
3. **Outbound C2 / malware delivery**: any process on the Mac — an agent, a
   dependency, a helper script, or an unrelated app — opens a connection to a
   known threat-intelligence hostname.
4. **Opportunistic credential harvesting by agents and child processes**: a
   prompt-injected agent or a subprocess it spawns tries to read SSH private
   keys, `~/.aws/credentials`, AWS SSO caches, Google Cloud, Azure, GitHub CLI,
   Kubernetes, Docker, Cargo (`~/.cargo/credentials.toml`, `~/.cargo/credentials`),
   Git and GnuPG credentials, `~/.pypirc`, or `~/.netrc`.
5. **Known-vulnerable local runtimes and tools**: outdated Homebrew packages,
   apps, or runtimes sitting on the developer's machine.
6. **Malicious agent skills** can bundle hostile scripts or instructions in
   otherwise useful-looking folders. Installation can bypass a package registry.

## Trust boundaries and privilege separation

BoxCop runs across three privilege levels:

```text
+-------------------------------------------------------------------------+
| Root System Extension (BoxCopNetworkFilter, Developer ID signed)        |
|  - NEFilterDataProvider: inspects outbound flows before payload         |
|  - Endpoint Security (AUTH_*): blocks credential reads/copies/links     |
|  - AES-256-GCM journal (System Keychain key)                            |
|  - Unix control socket (/var/run/local.boxcop.network.sock)             |
|    - Control mutations require signed BoxCop app audit token            |
|  - Zero outbound network connections                                    |
+------------------------------------+------------------------------------+
                                     | Local Unix socket (audit-token auth)
+------------------------------------v------------------------------------+
| User GUI App (BoxCop.app, SwiftUI, unprivileged user)                   |
|  - Renders state, events, and explicit user approvals/exceptions        |
|  - Never exposes an HTTP API; communicates with engine over stdin/stdout|
|  - Optional Sparkle updater (signed releases only, Ed25519 verified)    |
+------------------------------------+------------------------------------+
                                     | Stdin/stdout NDJSON pipe (no TCP)
+------------------------------------v------------------------------------+
| Local Rust Engine (boxcop-engine, unprivileged user, ~8 MB binary)      |
|  - Registry proxy (ephemeral 127.0.0.1): UDS + HMAC, Ed25519 feed       |
|  - Containment proxy (ephemeral 127.0.0.1): UDS + HMAC + SNI/Host       |
|  - sandbox-exec wrapper: denies direct net + default-deny write allowlist|
|  - Optional skill checks and same-volume quarantine as the user         |
|  - Read-only software inventory (never executes inspected binaries)     |
+-------------------------------------------------------------------------+
```

### Why no root CA or TLS MITM?

BoxCop deliberately does **not** install a custom root CA certificate into the
macOS trust store or intercept TLS traffic. Installing a local MITM CA breaks
certificate pinning across developer toolchains, creates a high-value local
attack surface, and requires mutating every runtime's CA bundle. Instead:

- The install gate speaks standard HTTPS upstream to npm/PyPI and receives
  plaintext localhost requests from the package manager.
- Containment verifies the unencrypted TLS `ClientHello` SNI extension on
  `CONNECT` tunnels (and rejects ECH and port-80 `CONNECT`) without decrypting
  application bytes.
- Outbound control inspects kernel flow metadata in `NEFilterDataProvider`
  before payload transfer.

### Bundle identifier note

Signed builds retain the bundle identifiers `local.sentinel.endpoint` and
`local.sentinel.endpoint.network-filter` from the app's earlier internal name.
Apple's Developer ID provisioning profiles and approved Endpoint Security
entitlement are bound to those identifiers, and keeping them preserves smooth
upgrades for existing installations.

## Failure modes per layer

| Layer | Enforcement boundary | When BoxCop app is quit | When config/data fails |
| --- | --- | --- | --- |
| **Install gate** | `~/.npmrc` -> ephemeral `127.0.0.1` proxy (UDS + HMAC verified) | **Fails closed unless port is reused**: routed `npm`/`pnpm` installs keep targeting the last port in `~/.npmrc` and fail unless another local process binds that stale port; `--registry-url` exits `1`. | Stale feed (>24 h) keeps enforcing and warns; bad signatures are rejected. |
| **Containment** | `script-shell` -> `sandbox-exec` + ephemeral `127.0.0.1` proxy (UDS + HMAC verified) | **Fails closed (network)**: newly started scripts run sandboxed with all network denied. | Unreachable/untrusted `control.sock` or failed HMAC check leaves `PROXY_PORT` and `REGISTRY_PORT` empty and denies all network access. |
| **Outbound control** | `NEFilterDataProvider` (root sysext) | **Keeps enforcing**: runs independently of the GUI app. | Missing/corrupt threat list or preference file **fails open** to logging-only and reports `Needs setup`. |
| **Credential protection** *(opt-in beta)* | Endpoint Security `AUTH_OPEN` + copy/link/rename events (root sysext) | **Keeps enforcing**: runs independently of the GUI app. | Unresolved paths / unknown scope **fail open** to avoid wedging the OS; gaps and failures surface as `degraded`. |
| **[Skill protection](skill-security.md)** *(opt-in)* | User-level filesystem checks after installation. Only confirmed file hashes authorize automatic quarantine. | Monitoring stops. Quarantined files stay in place. | Last verified or bundled indicators remain available. Unreadable files and failed moves leave gaps. An agent may use a skill before a scan, or retain loaded code afterward. |
| **Machine health** | Read-only filesystem metadata scan | Stops scheduled scans until reopened. | Unreadable roots mark coverage incomplete rather than claiming "safe". |

## Explicitly out of scope

BoxCop does **not** claim to stop:

1. **A compromised root user or kernel exploit.** Root can unload system
   extensions, modify system files, and read System Keychain keys.
2. **A hostile process with your UID actively tampering with user-level config.**
   Install gate and containment rely on `~/.npmrc` and user-level `sandbox-exec`
   wrappers. An uncontained process running as your user can pass
   `--registry=https://registry.npmjs.org`, edit `~/.npmrc`, or run `--ignore-scripts`
   in reverse. (By contrast, the system extension's threat-blocking and
   credential-protection toggles require the Developer ID signed BoxCop app via
   `LOCAL_PEERTOKEN` audit-token validation, so an arbitrary same-UID script
   cannot switch them off over the control socket.)
3. **Unrouted package installs and post-install runtime execution.** Direct URLs,
   git dependencies, private registries, already-cached packages, and code a
   package executes *after* install (when your app imports it) are not gated by
   the install gate or automatic npm containment. Use `boxcop-engine --contain`
   for untrusted one-off commands.
4. **Zero-day malicious packages not yet in any feed.** Until minimum release age
   (cooldown) is implemented, a brand-new malicious package passes the install
   gate, though its npm install scripts are still contained by Layer 2.
5. **Credential access outside file-transfer ES events.** Credential protection
   subscribes to `AUTH_OPEN`, `AUTH_CLONE`, `AUTH_RENAME` (source and existing
   destination), `AUTH_LINK`, `AUTH_COPYFILE`, and `AUTH_EXCHANGEDATA` (with
   `open`, `clone`, `link`, and `rename` verified on a signed VM in December
   2026; `copyfile`, `exchangedata`, and Cargo credential fixtures are
   unit-tested and awaiting signed VM acceptance). It does not intercept already-open inherited file descriptors,
   environment variables (`AWS_SECRET_ACCESS_KEY`, `GITHUB_TOKEN`), `ssh-agent`
   sockets, or macOS Keychain APIs. See [credential-protection.md](credential-protection.md).
6. **Payload/secret inspection and IP-only / subdomain C2.** Outbound control
   matches hostnames from HaGeZi TIF Mini (a listed domain and its subdomains) only. Direct-IP connections,
   unlisted subdomains, encrypted DNS/VPN tunnels, and exfiltration over allowed
   hosts (such as `github.com` or `api.anthropic.com`) are not blocked.
7. **Prompt injection inside agent context.** BoxCop enforces deterministic OS
   and network boundaries around agents; it does not inspect LLM prompts or
   guarantee an agent won't take destructive actions within your project folder.
8. **Multi-user Macs with untrusted local users.** Both the containment proxy
   and the registry proxy (install gate) now use ephemeral loopback ports
   discovered over owner-only Unix sockets (`LOCAL_PEERCRED`/`SO_PEERCRED`) and
   verified via domain-separated, port-bound per-start HMAC-SHA256
   challenge-responses, preventing spoofed status probes and pre-binding a fixed
   port before first start. The containment proxy also requires mandatory
   per-run `Proxy-Authorization` tokens on all hosts. Because `HTTP_PROXY` and
   package-manager clients speak plaintext TCP without per-connection server
   authentication (and `npm`/`pnpm`/`pip`/`uv` never perform the HMAC handshake),
   a port-reuse window remains (a) for the full lifetime of an already-started
   script (including detached descendants) or package-manager invocation after
   any engine stop, crash, or restart, and (b) for **newly started** `npm`/`pnpm`
   installs throughout registry-proxy downtime (quit, crash, failed startup,
   uninstall without disabling, or pre-enable login gap) because the managed
   `~/.npmrc` block deliberately retains the last port `P` to avoid silently
   falling back to the public registry. Registry package requests (and loopback
   TCP `/status`) also remain unauthenticated and share counters, logs, and
   slots (see [local-service-discovery.md](local-service-discovery.md)).

## Supply-chain integrity of BoxCop itself

- **Package malware feed:** Ed25519-signed canonical JSON with pinned public key
  and strictly increasing sequence numbers (anti-rollback). Key rotation is
  explicit and pinned in the app bundle.
- **App updates:** Sparkle 2 over HTTPS with Ed25519 signature verification
  before extraction (`SURequireSignedFeed = true`, `SUEnableSystemProfiling = false`,
  no silent auto-install). Source builds have no update feed.
- **Zero-telemetry enforcement:** Verified on every PR by
  [tests/test_network_egress.py](../tests/test_network_egress.py) — both static
  audits across all Rust/Swift source files and `Cargo.lock`/`Package.swift`,
  and a runtime `sandbox-exec` test denying all non-loopback networking.
- **Dependencies:** `cargo deny check` runs on every PR for RustSec advisories,
  GPL-compatible licenses, and crates.io-only sources.

## Reporting bypasses

A bypass **within** a layer's documented coverage is a security vulnerability;
please report it privately via [SECURITY.md](../SECURITY.md). Closing a
documented limit (for example, adding `AUTH_CLONE`/`AUTH_RENAME` or default-deny
write sandboxing) is very welcome as an issue or pull request — see
[CONTRIBUTING.md](../CONTRIBUTING.md).
