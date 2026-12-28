# Protection layers

The app ships four main layers — install gate, containment, outbound control,
and machine health — plus optional skill protection and an experimental
credential protection toggle in signed builds. Agent action checks and smart
triage are retained in source for future work. Each section says what the layer
does, where it is implemented, what it does not do, and which existing tools we
use as a reference.

BoxCop does not bundle or depend on any reference tool. Each protection is our own
implementation. The reference tools show what people want, set the bar we compare
against, and are where new protections tend to appear first.

## Porting rule

BoxCop is licensed under GPL-3.0-or-later, so what it takes from other projects
has to be compatible with that.

- **Permissively licensed tools** (Apache-2.0 or MIT: sandbox-runtime, nono,
  Pipelock core, SkillSpector, agent-scan, OSV-Scanner, Gitleaks, Santa): rules and
  logic may be adapted, with attribution.
- **GPL-3.0 tools** (LuLu): code may be adapted with attribution, keeping the
  GPL notice.
- **AGPL or source-available tools** (Safe Chain is AGPL, Achilles and Socket
  Firewall Free are PolyForm): reimplement the behaviour from their
  documentation and observed results. Their terms are not compatible with ours,
  so none of their source may be translated into BoxCop.
- **Credit the source** of each ported protection in these docs. It is fair to the
  upstream authors and tells users where a rule came from.

Licenses and activity of the reference tools were checked on GitHub in November
2026.

## 1. Install gate

**What it does.** Blocks npm and PyPI releases that are listed as malicious, at the
moment a package manager asks for them.

**How.** A read-only registry proxy on an ephemeral `127.0.0.1` port (discovered
over an owner-only Unix socket with HMAC-SHA256 identity verification; see
[local-service-discovery.md](local-service-discovery.md)) sits between the package
manager and the public registry. The list is a signed snapshot built from Datadog,
OpenSSF and GitHub malware intelligence, verified with a public key pinned in the
app, and checked for updates every 5 minutes. It has two tiers, and the proxy refuses both:

- **Confirmed malware.** Refused with HTTP 403 and the code `BOXCOP_KNOWN_MALWARE`.
- **Reported as malware, not yet confirmed.** Refused with HTTP 403 and the code
  `BOXCOP_REPORTED_MALWARE`. You can allow one exact release of this tier from its
  event with **Allow this release**, and remove the exception under Protections.
  Confirmed malware cannot be allowed.

A blocked version stays in the version list, marked deprecated (npm, pnpm) or
yanked (PyPI) with a BoxCop message, and its download answers 403. A range or a
tag therefore resolves to the highest clean version, and an exact request for the
blocked version fails with an error that names BoxCop. The package named `boxcop-test-malware` is always
blocked so the gate can be tested without real malware. Routing npm and pnpm
through the proxy is opt-in and reversible.

| | |
| --- | --- |
| Registry proxy | `engine/src/package_proxy.rs`, `engine/src/package_runtime.rs` |
| Feed format, signatures, version matching | `engine/src/package_intelligence.rs`, `engine/src/package_channel.rs` |
| npm and pnpm routing | `engine/src/package_routing.rs`, `engine/src/package_service.rs` |
| Feed publisher | `tools/src/package_feed.rs`, `tools/src/package_publisher.rs` |
| Docs | [package-registry-firewall.md](package-registry-firewall.md) |

**Limits.** The reported tier includes research and borderline packages, so a
legitimate release can be refused until you allow it. Minimum release age is
opt-in (off by default) and covers npm only, so PyPI and default npm installs
allow a new malicious release until a source lists it. The app routes npm and pnpm only; pip and uv work when pointed at
the proxy by hand. Private registries, direct URLs, git dependencies and existing
caches bypass the proxy. No MCP server or editor extension checks.

**Reference tools.**
[Aikido Safe Chain](https://github.com/AikidoSec/safe-chain) (AGPL) and
[Socket Firewall Free](https://github.com/SocketDev/sfw-free) (PolyForm) for
package blocking: reimplement from documented behaviour. Next to bring over:
minimum release age (Safe Chain hides releases under 48 hours old) and pip, uv,
yarn, bun and cargo coverage.

## 2. Containment

**What it does.** Runs code with limits instead of trusting it. Today that means
npm dependency install scripts: a contained script, and everything it starts, can
connect only to allowed destinations.

**How.** npm's `script-shell` setting points at a BoxCop wrapper. The wrapper
re-executes dependency install scripts under `sandbox-exec` with a profile that
denies all network access except BoxCop's loopback listeners, and denies all
filesystem writes except an allowlist (the active package directory, npm cache,
an isolated per-run `TMPDIR`, and standard `/dev/*` devices) with a trailing deny
on shell startup files, `~/.npmrc`, `~/.gitconfig`, `~/.ssh`, agent configs,
LaunchAgents, and BoxCop's state folders. Scripts cannot read credential folders
(`~/.ssh`, `~/.aws`, cloud CLI configs, Keychains) or `~/.npmrc`, and run without
secret-named environment variables. An ephemeral loopback proxy
(bound on `127.0.0.1` with `:0`, discovered over an owner-only Unix socket and verified via a
port-bound HMAC-SHA256 challenge-response; see
[local-service-discovery.md](local-service-discovery.md)) requires a valid
per-run token for every request and allows a destination only if it is on the
built-in list or
allowed by the user for that package. Refused connections are recorded with the
package name and the agent that started the install. The engine's `--contain`
mode applies the same sandbox and proxy to one command given on the command line.

| | |
| --- | --- |
| Wrapper, sandbox profile, allowlist proxy | `engine/src/package_scripts.rs` |
| Contained single command | `engine/src/containment.rs` |
| Docs | [install-script-protection.md](install-script-protection.md) |

**Limits.** Automatic containment covers npm install scripts only. It restricts
outbound connections and enforces a default-deny write allowlist; a contained
script can still read files, shares the npm cache, and can misuse a host that is allowed. It applies at install time, so code
a package leaves behind runs normally later. `sandbox-exec` is deprecated by
Apple. Not yet exercised in a signed, installed build at scale.

**Reference tools.**
[Anthropic sandbox-runtime](https://github.com/anthropics/sandbox-runtime) and
[nono](https://github.com/nolabs-ai/nono) (permissive) for running a command or
MCP server with restricted network and files. Next: wrapping any command or MCP
server automatically, read restrictions on credential folders for install scripts,
and keeping API keys outside the sandbox.
[Pipelock](https://github.com/pipelab-org/pipelock) (core is permissive) for
scanning agent traffic. Our allowlist proxy decides by hostname only. Next: secret
detection in outbound requests from contained processes, and MCP traffic checks.

## 3. Outbound control

**What it does.** Records every app's new outgoing connections and blocks
connections to hostnames on a threat list, before any payload is sent.

**How.** A NetworkExtension content filter, packaged as a system extension, sees
new flows from every process. It matches the hostname against a bundled snapshot
of the HaGeZi Threat Intelligence Feeds list, records the flow with process path,
signing identity and ancestry, and blocks on a match. History is encrypted and
bounded.

| | |
| --- | --- |
| Filter provider and threat matching | `desktop/macos/Sources/BoxCopNetworkFilter/` |
| Shared models, journal, summaries | `desktop/macos/Sources/BoxCopCore/Network*.swift` |
| Bundled list and its manifest | `desktop/macos/Resources/ThreatDomains/` |
| List refresh | `desktop/macos/scripts/refresh_threat_domains.py` |
| Extension packaging | `desktop/macos/scripts/protected_bundle.py` |
| Docs | [outgoing-connections.md](outgoing-connections.md) |

**Limits.** Destination reputation only: hostnames on one list (a listed domain covers its subdomains). No per-app
rules, no payload or secret inspection, no TLS inspection. Direct-IP connections,
unlisted subdomains, VPN tunnels and encrypted DNS can evade it. The list changes
only when the app is updated. Requires the Developer ID signed build and the
user's approval in System Settings.

**Reference tools.** [LuLu](https://github.com/objective-see/LuLu) (GPL-3.0) and
Little Snitch for per-app outbound firewalls: reimplement from documented
behaviour. The fields we record follow the process and destination metadata LuLu
documents. Next: per-app rules keyed to signing identity.

## 4. Machine health

**What it does.** Finds installed software with a reviewed security finding and
helps fix some of it.

**How.** A read-only scan of applications, Homebrew, Python, npm and language
runtimes reads metadata (never running anything it inspects) and matches versions
against a reviewed set of advisories. For a few Homebrew formulae and for Pillow,
BoxCop prepares an update, shows the plan, applies it after approval and rescans.

| | |
| --- | --- |
| Inventory | `engine/src/software_inventory.rs`, `engine/src/inventory_metadata.rs`, `engine/src/deployment_metadata.rs`, `tools/src/bin/supply_inventory.rs` |
| Reviewed advisories | `engine/src/exposure_advisories.rs`, `engine/src/feed_advisories.rs`, `engine/src/november_advisories.rs`, `engine/src/remaining_advisories.rs` |
| Guided updates | `engine/src/software_remediation.rs`, `engine/src/remediation_console.rs` |
| Feed review workflow | `scripts/security_feed_review.py`, `update_from_feed.sh` |
| Docs | [software-exposure.md](software-exposure.md), [software-remediation.md](software-remediation.md), [security-feed-review.md](security-feed-review.md) |

**Limits.** Findings are hand-reviewed, so coverage is a short list and not
general CVE matching. A version match is not proof of exploitability, and "no
match" does not mean safe. No Electron or Chromium runtime detection inside apps.
No scan for plaintext secrets on disk.

**Reference tools.** [Achilles](https://github.com/crabnebula-dev/achilles)
(PolyForm: reimplement) and [OSV-Scanner](https://github.com/google/osv-scanner)
(permissive) for finding vulnerable installed software. Next: Electron, Chromium
and Tauri runtime detection, hardening checks, and matching against OSV, EUVD and
NVD. [Gitleaks](https://github.com/gitleaks/gitleaks) (permissive) for finding
secrets in files. Not built here. Next: a "plaintext secrets on this Mac" check
whose patterns are shared with outbound secret detection.

## Skill protection (off by default)

BoxCop checks installed skill folders in the home directory and selected
projects while the app runs. File change events prompt local checks. Confirmed
whole-file hash matches trigger reversible quarantine. Source hints and text
patterns appear quietly in Health for review. An agent can load a new skill
before the check finishes.

The Rust implementation lives in `engine/src/skill_protection/` and
`engine/src/skill_feed.rs`. The app and standalone scanner share original
text checks in `engine/src/skill_security.rs`, informed by the threat categories
in [NVIDIA SkillSpector](https://github.com/NVIDIA/SkillSpector).
See [Skill protection](skill-security.md) for scope, exclusions and recovery.

## Experimental (off by default): Credential protection

**What it does.** Optionally blocks four recognized signed AI coding agent
binaries (Claude Desktop, Claude Code, Codex CLI, and Cursor) and their tracked
descendants from reading, copying, cloning, linking, renaming, or exchanging common local credential files.

**How.** Built into the same Developer ID signed system extension using Apple's
Endpoint Security framework (`AUTH_OPEN`, `AUTH_CLONE`, `AUTH_RENAME`,
`AUTH_LINK`, `AUTH_COPYFILE`, and `AUTH_EXCHANGEDATA`). Agent identity is
matched against kernel-supplied Team ID and signing identifier (never paths or
process names), and tracked across `fork`/`exec`/`exit` via full audit tokens.
A metadata-only file-identity index catches existing symlinks and hard links by
device and inode without doing I/O inside the authorization callback. Denied
reads can be temporarily allowed for 5 minutes for that exact process
incarnation and file.

| | |
| --- | --- |
| ES client and file-identity index | `desktop/macos/Sources/BoxCopEndpointSecurity/` |
| Policy, tracker, exceptions | `desktop/macos/Sources/BoxCopCore/Credential*.swift` |
| Extension integration and peer auth | `desktop/macos/Sources/BoxCopNetworkFilter/CredentialProtection.swift` |
| Docs | [credential-protection.md](credential-protection.md) |

**Limits.** Off by default under Protections (not in onboarding, Overview,
Events, or `BoxCop --status`); requires the signed release build, Full Disk
Access for **BoxCop Network Filter**, and an agent restart. Does not intercept
environment variables, Keychain or `ssh-agent` APIs, or inherited file
descriptors. Uses
a serial ES callback (kernel-level self-muting, read-only system `AUTH_OPEN`
target-path muting, and dynamic non-agent file-event muting with `AUTH_EXEC`
unmuting are unit-tested and awaiting signed VM acceptance), temporary 5-minute
exceptions do not carry across retried short-lived commands (`git`, `ssh`),
`~/.npmrc` is left readable so agent-run npm keeps BoxCop's routing, and signed VM
acceptance has only been run against a synthetic Cursor probe (most recently in
December 2026, without the copyfile and exchangedata events; not live interactive
sessions across all four agents). See [credential-protection.md](credential-protection.md),
[security-audit.md](security-audit.md), and [threat-model.md](threat-model.md).

**Reference tools.**
[Santa](https://github.com/northpolesec/santa) (permissive) for Endpoint
Security architecture and execution/file controls.

## Disabled / experimental layers retained in source

### Agent action checks (disabled)

Cooperative pre-action hooks for Claude Code, Codex, and Cursor (`engine/src/host_agents.rs`,
`engine/src/commands.rs`, `engine/src/classify.rs`, [host-agent-protection.md](host-agent-protection.md)).
Disabled in current builds while BoxCop focuses on deterministic install,
containment, and outbound gates (alongside the opt-in Endpoint Security
credential-protection beta); retained in source for legacy hook cleanup and
potential future prompt/tool context.

### Smart triage (disabled)

**What it does.** Uses a local model to review linked activity and explain events
in plain language, so a person who cannot read a script still gets a useful
answer.

**Previous implementation.** The app shipped a statically linked llama.cpp server. On first use it
downloads a pinned, checksum-verified Qwen 4B model (2.7 GB), but only when the
disk has room for the model plus 4 GB. Exactly one model runtime runs, on loopback
with an authentication token, and it uses about 3 GB of memory while running. The
model is given the engine's events (install gate, containment, agent checks)
alongside network history, as bounded, untrusted data. Only schema-valid output
whose citations point at supplied events is accepted, so an explanation attaches
to the event it cites in the Events list. The triage card under Protections can
remove the downloaded model.

| | |
| --- | --- |
| Model runtime management | `engine/src/local_inference.rs` |
| Linked-activity review | `engine/src/workflow_judgment.rs`, `engine/src/workflow_context.rs` |
| Runtime build | `desktop/macos/scripts/bundle_inference.py` |
| Docs | [workflow-judgment.md](workflow-judgment.md), [workflow-context.md](workflow-context.md) |

**The rule.** The model may tighten protection, never loosen it. Its output is
advisory text. It cannot allow an action, lift a block or change a policy; only
the user can. The model reads attacker-controlled text, so nothing it says is
allowed to grant access.

**Limits.** It does not yet decide which protections apply to what. A small local
model can miss risk or overstate it. It needs about 3 GB of free memory and has
not yet been accepted in the VM lab. Without the model, nothing else changes: the
deterministic layers decide on their own.

## Keeping up

Review the reference set on a regular schedule, the way `update_from_feed.sh`
reviews security feeds, and open an issue for each new protection worth bringing
over.
