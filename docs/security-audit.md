# Security and functionality audit, December 2026

This is a source review of the whole repository, done before the project was
announced publicly. It was carried out by the maintainers with AI-assisted
review, not by an independent firm. It covers the Rust engine and tools (about
25,000 lines), the Swift app and system extension (about 8,000 lines), the build
and release scripts, and the GitHub workflows.

Findings are listed with what was done about them. Open findings are real and
are listed so that nobody has to rediscover them. Pull requests are welcome; see
[CONTRIBUTING.md](../CONTRIBUTING.md). To report something new, see
[SECURITY.md](../SECURITY.md).

## Does it phone home?

No. The review read every call site that can open a socket or start a
downloader, in Rust and in Swift.

- There is no telemetry, analytics, crash reporting or account, and no code path
  that uploads user files, source code, commands, package contents, inventory
  or connection history.
- The engine's only HTTP client is `ureq`. The Swift app and the system
  extension contain no `URLSession` or `NWConnection` use. The only third-party
  Swift dependency is Sparkle, with system profiling off.
- The system extension opens no connections. It talks to the app over a local
  Unix socket and writes to an encrypted local journal.
- Every connection BoxCop can make is listed, with trigger and contents, in
  [network-egress.md](network-egress.md). CI enforces that list and runs the
  engine with all outbound network denied by the macOS sandbox.

## Fixed in this audit

Each fix has a regression test unless noted.

### Containment

| Severity | Finding | Fix |
| --- | --- | --- |
| High | A contained process could run `open Some.app`; LaunchServices started the app outside the sandbox with full network access. Reproduced. | Both sandbox profiles deny `lsopen` and sending Apple Events. |
| High | The proxy approved a `CONNECT` by hostname and then relayed opaque bytes, so a script could reach any site sharing a CDN edge with an approved host by sending a different TLS server name. Reproduced against a public CDN. | The proxy reads the TLS ClientHello and closes the tunnel unless its server name equals the approved host. Encrypted Client Hello and `CONNECT` to port 80 are refused. |
| Medium | Plain HTTP requests were approved by URL host but forwarded with the client's own `Host` header. Reproduced. | `Host` is rewritten to the approved authority. |
| Medium | Deny rules named `~/.zshrc`, `~/.ssh` and similar literally, but the sandbox matches resolved paths, so a symlinked dotfile was writable. Reproduced. | Each protected path is also denied in its resolved form. |
| Low | Listeners started a thread per connection with no limit and spun on `accept` errors. | 128-connection cap per listener, back-off on errors, write timeouts. |

### Install gate and feed matching

| Severity | Finding | Fix |
| --- | --- | --- |
| High | An advisory range such as `>= 0`, the form GitHub malware advisories use, did not match prerelease versions, so `1.0.0-rc.1` of a fully listed package was served. | Comparator ranges are also evaluated by SemVer precedence. |
| Medium | A version string BoxCop could not parse was treated as unknown even when the feed listed every version of the package. | Unparseable versions still match whole-package records. |
| Medium | One legacy file (`.egg`, `.exe`, `.tar.bz2`) in a PyPI index made the whole project fail with 502. This affected setuptools, numpy and requests. | Files whose release cannot be identified are left out instead. |
| Low | An unfollowed HTTP redirect was treated as a successful response and could be parsed as feed or artifact content. | Anything other than 200 is an upstream error. |

### Feed publisher

| Severity | Finding | Fix |
| --- | --- | --- |
| High | The human-review gate counted only confirmed-malware records. A spike or collapse in the "reported" tier, which also refuses installs, was published without approval. | The same thresholds apply to both tiers. |
| Medium | State files from the feed branch were decompressed without a bound. | 32 MiB per part, 256 parts. |
| Medium | One malformed package name in the Datadog manifest stopped all publishing. | The entry is skipped and counted; a manifest with no valid entry is still an error. |
| Low | The OSV export size cap trusted sizes declared in ZIP headers; a review digest was joined into a path unchecked. Neither was reachable. | Caps count bytes actually read; the digest must be 64 hex characters. |

### App and system extension

| Severity | Finding | Fix |
| --- | --- | --- |
| High | Any process running as the Mac's owner could switch threat blocking off with one message to the extension's control socket. The check was the peer's user ID only. | Switching a protection now requires the signed BoxCop app, verified from the peer's audit token. Covered by a unit test of the rule, not yet by a test against a live extension. |
| Medium | A torn record in the encrypted connection journal, from a crash or full disk, made history unreadable and kept the control socket and credential protection from starting. | A torn tail is skipped and the next write starts a new file. |
| Medium | The threat-list refresh could have accepted a list that blocks the hosts BoxCop needs to repair itself. | Update, feed and registry hosts can never be listed. |
| Medium | The app bundle shipped without license texts. | The build embeds BoxCop's, Sparkle's and the threat list's licenses and stops if one is missing. |
| Low | Exported connection history was world-readable. Sparkle profiling was off only by default. | Export is 0600. `SUEnableSystemProfiling` is explicitly false. |

### Updates and dependencies

| Severity | Finding | Fix |
| --- | --- | --- |
| Medium | `cargo audit` reported advisories in `libsqlite3-sys` (bundled SQLite) and `curve25519-dalek`. | Upgraded `rusqlite` to 0.43 and `ed25519-dalek` to 3.0. `cargo deny` now runs in CI. |
| Low | The Pillow wheel URL from pip's report was only loosely checked before the approved hash was appended. | The URL must be a plain `files.pythonhosted.org` wheel path. |
| Low | Removing an agent hook rewrote the agent's config even when the backup could not be written. | Removal stops and leaves the config untouched. |

## Open findings

These are not fixed. Most are design limits that need more than a patch.

### High

- **Credential protection copy/link coverage is awaiting live VM acceptance.**
  The Endpoint Security client now subscribes to `AUTH_CLONE`, `AUTH_RENAME`
  (both source and `existing_file` to cover `RENAME_SWAP`), `AUTH_LINK`,
  `AUTH_COPYFILE`, and `AUTH_EXCHANGEDATA` alongside `AUTH_OPEN`, plus
  protected ancestor directories on those whole-entry operations. Covered by
  synthetic-fixture unit tests (`swift test`); clone, link and rename were also
  verified on a live signed VM in December 2026, copyfile and exchangedata were not. Asking an untracked process outside the agent's tree to read a credential,
  or reading via inherited FDs/env vars/Keychain, remains outside this boundary.
- **The bundled threat list matches by hostname only.** A listed domain covers
  its subdomains, as the source list intends, but
  flows that macOS reports without a hostname (connections by IP address, some
  raw-socket clients) are never matched. This is documented behaviour, and it is
  a real limit.
- **One upstream record can block a popular package for everyone.** Up to 100
  new records per hour pass the publisher's review gate, and a confirmed-malware
  record cannot be overridden locally. Needs a protected-names list or
  two-source corroboration.

### Medium

- **The containment sandbox allows reads and shared npm-cache writes.**
  Both the npm install-script profile and `boxcop-engine --contain` now use
  default-deny `(deny file-write*)` with a write allowlist (package directory or
  working directory, npm cache, isolated per-run temp directory, and standard
  `/dev/*` devices, plus trailing persistence denies), blocking writes to
  `.git/hooks`, sibling packages in `node_modules`, and `~/.gitconfig`. Automatic
  install-script containment still allows file reads (unlike `--contain`, which
  denies credential reads) and keeps the shared npm cache writable (excluding
  `<cache>/_npx`, though `_cacache` remains writable and can affect later
  installs without a lockfile).
- **Feed integrity also depends on the `package-feed-v2` branch.** The publisher's
  cached state on that branch is unsigned and is folded into the next signed
  feed. Anyone who can push the branch can add block records. Needs a hash check
  against the previous signed feed, and branch protection.
- **Connection history is readable by any process of the owner.** It includes
  process arguments, which can contain tokens. Reads should require the signed
  app, or arguments should be redacted.
- **Outbound control fails open** if the threat list cannot be loaded or the
  preference file is unreadable. If the extension's local service fails to
  start, credential protection does not start either.
- **"Allow for five minutes"** on a credential block is keyed to the blocked
  process, so a retried `git` or `ssh`, being a new process, is blocked again.
- **Local-service port-reuse window and plaintext loopback registry traffic.**
  Both the containment proxy and the registry proxy (install gate) now bind
  ephemeral loopback ports (bound with `127.0.0.1:0`), are discovered via
  owner-only `control.sock` sockets (`0600` in verified `0700` directories with
  `LOCAL_PEERCRED` / `SO_PEERCRED` UID checks and exclusive `control.lock`
  `flock` locks), and prove their per-start identities with domain-separated,
  port-bound HMAC-SHA256 challenge-responses (`boxcop-script-proxy-v1` and
  `boxcop-registry-proxy-v1`). The containment proxy requires a valid per-run
  token (stored as a keyed HMAC tag and constant-time checked) for every host
  including `DEFAULT_HOSTS`. Status probes for the registry proxy read
  `{port, proof, status}` atomically in one `GET /status` request over
  `control.sock` and verify that proof against TCP `/_boxcop/identity`, and
  `boxcop-engine --registry-url` discovers/verifies the active URL for `pip`,
  `uv`, and the containment wrapper's `REGISTRY_PORT` parameter. Residual
  limits: (1) a port-reuse window remains for the lifetime of an already-started
  script or package-manager invocation after any engine stop, crash, or restart;
  (2) for the registry proxy specifically, `PackageRuntime::close()` deliberately
  keeps the managed `~/.npmrc` block naming the last port (to avoid silently
  falling back to the public registry), so **newly started** `npm`/`pnpm`
  invocations during downtime (quit, crash, failed startup, uninstall without
  disabling) also target that stale port until BoxCop restarts and rewrites
  `~/.npmrc` or routing is disabled — failing closed unless another local
  process binds the stale port; (3) `npm`/`pnpm`/`pip`/`uv` never run the HMAC
  handshake — their package requests (and loopback TCP `/status`) remain
  unauthenticated plaintext loopback TCP (read-only public queries, no
  credentials forwarded or embedded in `~/.npmrc`, though ordinary requests
  affect counters, logs, and slots). See
  [local-service-discovery.md](local-service-discovery.md).
- **The Endpoint Security handler is serial and its kernel muting awaits live VM validation.**
  The ES client now self-mutes the extension, target-mutes audited
  firmlink-free Sealed System Volume subtrees and `/dev/` for `AUTH_OPEN`
  (filtering `/usr/share/firmlinks` and reconciling against refreshed indexed
  paths), inspects macOS's default `AUTH_EXEC` mute set, and dynamically mutes
  eligible unscoped non-agent processes for the six `AUTH_*` file events
  (synchronously unmuting muted PIDs in `AUTH_EXEC`, retaining failed unmutes
  for retry, draining pre-existing descendants and sequence-gap reconciliations
  in bounded post-response batches, and retiring replaced pre-exec tracker
  tokens). `AUTH_EXEC`, lifecycle events, and each new non-agent process's
  first file event still pass through the serial callback; unit tests verify
  the state machine, and signed VM validation across exec/setuid/default-muted
  callers and deadline stress is still pending.

### Low

- Update checks are on by default in release builds, hourly.
- Versions longer than 128 characters cannot appear in exact feed records.
- The CI signing script passes keychain and notary passwords as process
  arguments on the runner.
- The release workflow tests and signs in one job, installs Python test
  dependencies without hash pinning, and uses the runner's Rust toolchain.
- The signed-app check accepts any build with BoxCop's identifier from the same
  Apple team, including older builds.
- License texts for the Rust crates linked into the engine are not yet embedded
  in the app bundle.
- `chrono` is flagged unmaintained (RUSTSEC-2026-0543); no vulnerability.
- The install gate refetches full package metadata for every tarball (feed refreshes now use `ETag` / `If-None-Match` conditional requests).
- Hook removal rewrites the agent config with sorted keys, after an exact backup.

## Checked and found sound

- Feed signatures: Ed25519 over canonical JSON, pinned public key, strictly
  increasing sequence, HTTPS only, no redirects, size limits.
- Updates: Sparkle with HTTPS feed, Ed25519 signature required, no silent
  install, no profiling.
- Guided updates: argument arrays, never a shell; cleared environment and fixed
  `PATH`; Homebrew formula allowlist; pip pinned to PyPI with a required hash;
  the plan is re-derived and fingerprint-checked before it is applied.
- Data at rest: journals are AES-GCM with keys in the keychain; files are 0600
  in 0700 directories; the engine refuses a data directory that is not private.
- Engine launch: the path comes from the app bundle, the environment is
  stripped, and overrides are ignored inside a signed app.
- Entitlements: system-extension install, content-filter provider and Endpoint
  Security client only. No sandbox exceptions, no `get-task-allow`, hardened
  runtime on.
- Workflows: every action pinned by commit, `pull_request` rather than
  `pull_request_target`, read-only token and no secrets in CI, no expression
  interpolation inside `run` blocks.
- No panic was found that file or network input can reach.

## Results at the time of the audit

- `cargo test --workspace`: 63 passed, 0 failed. `cargo clippy -D warnings`: clean.
- `cargo deny check`: advisories, bans, licenses and sources ok.
- `swift test`: 147 passed, 0 failed.
- `pytest tests`: 167 passed, 3 skipped.
- Release engine on Apple silicon: 7.8 MB binary, 8.8 MiB resident memory when
  idle, 8 µs median for a status request over the app protocol, about 15–20 ms
  for a one-shot status command.
