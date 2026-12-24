# Network activity and threat-domain blocking

This is BoxCop's outbound control layer. It needs the Developer ID signed build;
the limited-development build has no network extension. History is stored with
[application-level encryption](journal-encryption.md).

The signed build observes new outgoing network flows across this Mac. There
is no enrollment list: apps installed after setup, command-line tools, helpers and
system processes are included when macOS delivers their flows to the extension.
**New flows to listed threat hostnames are blocked before payload transfer. Other
flows are logged and allowed.** This is destination reputation, not payload
inspection or a guarantee that allowed downloads are safe.

## Setup

1. Install the signed, notarized BoxCop build in `/Applications`.
2. In the app, turn on outbound control. macOS asks you to allow the system
   extension in System Settings, and then to allow the network filter.
3. The app shows whether the filter is active, the date of the threat list and
   recent activity. `BoxCop --status` reports the same state.

No app picker or per-app prompts are needed. The app checks the installed
extension version, the filter settings and the observation service, and reports
the layer as "Needs setup", with the missing step, when any of them is missing.
In a limited-development build the layer is "Unavailable".

If the local control service fails to start during an upgrade, the extension
retries after one second, doubling the delay up to one minute. Only the initial
launch can choose a history owner. Retries require the saved owner.

If the filter is enabled but the app cannot reach it, choose **Fix**. BoxCop
asks the installed extension to retry sooner and checks for a live response.
This keeps the filter enabled. If the extension still does not answer, restart
the Mac and reopen BoxCop.

A hostname match is evaluated synchronously from an immutable in-memory list,
independently of process inspection and log writes. Unknown process identity, a
full logging queue or an unwritable journal cannot bypass a domain block or cause
an unrelated flow to be blocked.

## Threat list and limits

The signed extension bundles [HaGeZi Threat Intelligence Feeds Mini](https://github.com/hagezi/dns-blocklists#tifmini),
a list of malware, phishing and other threat destinations. The unmodified data,
GPL-3.0 license, attribution and pinned source/hash manifest are in
`desktop/macos/Resources/ThreatDomains`, copied into the signed extension's
`Contents/Resources/ThreatDomains`. Runtime verifies the SHA-256 and entry count.
No reputation queries or automatic feed requests leave this Mac.

The list is a snapshot that ships with each app release. The app shows the
number of hosts and the upstream publication date. Old snapshots keep working
but do not know about newer threats. The release workflow runs
`desktop/macos/scripts/refresh_threat_domains.py`, which pins the newest upstream
commit, validates the list with the runtime's host rules and rewrites the snapshot
and manifest before building; a list older than two days, malformed, or less than
half the previous size fails the release. So does a list that names a host BoxCop
needs to update or repair itself (update, feed, registry and model hosts) or any
parent domain of one, such as `githubusercontent.com` or `npmjs.org`, since an
entry covers its subdomains. Each release attaches the shipped
`threat-domains-manifest.json`. Run the same script locally to commit a refreshed
snapshot. Retrieval time must not be substituted for publication time. This is not a continuously updated threat service.

Matching checks both URL host and remote hostname supplied by macOS, lowercases
ASCII names, and removes one DNS trailing dot. The bundled list is HaGeZi's
`wildcard/…-onlydomains` format, in which each entry stands for that domain and
all of its subdomains. BoxCop matches it that way: a hostname is blocked when it,
or any parent domain of at least two labels, is listed. If `listed.example` is
listed, `listed.example` and `cdn.listed.example` are blocked, but
`notlisted.example` and `listed.example.other.test` are not (matching is by whole
DNS labels, never by substring), and a bare top-level domain is never looked up.
The blocked event records the listed entry that matched. Before December 2026
only exact hostnames matched, so subdomains of listed domains passed. A listed
entry that is itself a public suffix (the registry part of the Public Suffix
List, for example `firm.in`) matches only that exact name, because the names
under it belong to unrelated owners; the refresh records these in the
manifest's `exactOnly` (`5g.in`, `6g.in` and `firm.in` in the December 2026
snapshot). Hosting platforms from the list's private section are not treated
this way: a listed domain that hosts many unrelated tenants blocks all of them;
in the December 2026 snapshot the only such shared-hosting domain spotted was
`glitch.me`. There are
no shared-IP or "strange-looking name" rules. Punycode labels work; raw Unicode,
malformed names and IP literals are not domain matches. No reverse DNS is used.
Direct-IP flows, missing/spoofed hostname metadata, proxies/VPN tunnels, encrypted DNS,
established connections and traffic outside this extension's visibility can evade
this layer. It does not inspect TLS, scan downloads or distinguish individual
safe/unsafe paths on a listed host.

### Custom outbound block rules

Alongside the separate bundled threat list, you can add custom block rules under
**Protections → Outbound control**. Rules are saved in the private
`user-rules.txt` file (root-owned, mode `0600`) and edits over the control socket
require the signed BoxCop app.

- **Exact host rules** (`example.test`) match only that exact hostname,
  preserving exact-host semantics. (Unlike bundled threat-list entries, they do
  not cover subdomains.)
- **Explicit wildcard rules** (`*.example.test`) match direct and nested
  subdomains at DNS label boundaries (`api.example.test`, `a.b.example.test`).
  **Wildcards do not cover the bare domain** (`example.test`) and never match
  unrelated hostnames ending in similar text (`notexample.test`,
  `bad-example.test`). Add both `example.test` and `*.example.test` if you want
  to block the bare domain as well as its subdomains.
- Both the rule editor and the filter share `NetworkHostRule.parse`, rejecting
  malformed patterns (URLs, ports, IP addresses, non-ASCII text, bare `*` /
  `*.com`, mid-host `*`, or empty labels) with an actionable error message.
- Custom rules use the same on/off switch as threat blocking, so pausing BoxCop
  switches outbound control to observe-only mode until resumed.

Threat blocking defaults on when this extension runs. The authenticated local
control socket lets root or the configuring user switch to logging-only mode;
that preference persists in the private `threat-blocking.txt` file. This is a user
control, not tamper resistance against malicious code running as that user or root.
A corrupt/missing bundled list is reported and falls back to logging-only; a
corrupt preference is reported with blocking off until reset. For a false
positive, the "Block known malware hosts" switch under Protections turns blocking
off while connections are still recorded. There are no per-domain exceptions yet.

The reserved hostname `malware-test.boxcop.test` is an explicit harmless test rule,
labeled separately from threat intelligence. It does not resolve publicly. Native
tests temporarily map it and an actual listed hostname to a controlled receiver,
using a scoped synthetic DNS server, then verify zero delivered requests with
blocking on and successful requests with blocking off. `/etc/hosts` mappings
were observed to lack hostname metadata and bypass domain matching in the VM.
Test mappings are removed afterward; no live malicious host or payload is contacted.

## Recorded data

Each event has a UUID, timestamp, outgoing direction and `observed_allowed`,
`blocked_threat_domain` or `blocked_user_rule` decision. Blocked records include
the matched hostname, list source/revision (plus the matching rule pattern for
custom rules) and reason.
Exported timestamps currently use Foundation seconds since 2001-01-01 UTC.
It describes a newly attempted flow, not a confirmed connection or transfer.

| Data | Source and limits |
| --- | --- |
| PID, effective UID, process incarnation | Kernel flow audit token; unknown tokens still produce an event |
| Executable path and name | Code identity and a live process snapshot, when available |
| Signing status, identifier, team, code hash, flags and certificate subjects | Security framework, best effort; a valid signature is not a safety judgment |
| Arguments and ancestor PID/path chain | Live snapshot checked against the audit token before/after; unavailable for exited or inaccessible processes |
| Responsible app identity | macOS source-app audit token, separate from the process that opened the socket |
| Remote and local address/port | Socket endpoints; includes TCP/UDP, IPv4/IPv6 and loopback flows delivered by macOS |
| Hostname and its source | Prefer flow URL host, then macOS remote hostname; absent when neither is supplied |
| URL, transport, socket family/type/protocol | Flow metadata, when available |

This follows the process/destination metadata used by
[LuLu's flow provider](https://github.com/objective-see/LuLu/blob/master/LuLu/Extension/FilterDataProvider.m)
and [process inspection](https://github.com/objective-see/LuLu/blob/master/LuLu/Extension/Process.m).
We retain both the observed endpoint and any hostname, including hostname
provenance. We do not infer a verified domain from reverse DNS. An IP-only flow
stays IP-only. Ancestry is a snapshot taken when the flow was observed.

Fields are bounded: URLs 2,048 characters, arguments 4,096 bytes/64 entries,
ancestry 16 generations, process path 4,096 characters. Environment variables and
payloads are not collected. Arguments and URLs can contain sensitive information.
No network telemetry leaves the Mac.

## History, export and health

The extension stores owner-only encrypted record files under
`/Library/Application Support/BoxCopNetwork.noindex/`: `connections.jsonl` and
`connections.previous.jsonl`, each at most 4 MiB. Rotation discards the oldest
file. Blocked flows are also recorded separately in `blocked-connections.jsonl`
(encrypted with the same `network` key, bounded to the newest 200 blocked flows
and 4 MiB of retained ciphertext, compacted atomically at twice the limit) so
ordinary allowed traffic and raw-journal rotation do not evict them from Events
or across restarts. History survives app closure and extension restart. If
`blocked-connections.jsonl` cannot be loaded or saved, threat blocking and the
extension keep running, an unreadable file is left untouched, unsaved blocks
stay in memory for the session and are retried on the next block, and the app
reports the error under Protections without counting it against raw
connection-journal write failures. On startup, any blocked flows still present
in the retained connection journal and missing from `blocked-connections.jsonl` are merged back in. This is a bounded local history,
not a tamper-proof audit trail or a guarantee of crash durability.

If the raw connection journal cannot be opened or replayed, the extension
continues serving controls and recent events without appending to that journal.
Protections shows a warning and disables export. If the Keychain is unavailable,
the writer retries when a connection arrives after one minute. Once access
returns, it reports the gap and resumes recording. Unreadable records stay in
place for recovery. The separate blocked-event history and daily summaries can
still be saved. Directory ownership, permissions
and the configuring user are always checked before the control service starts.

Under Protections, outbound control lists today's connections by app, with the
number of hosts and attempts for each. Blocked attempts appear in Events with the
app, the process, its signing identity and the reason. Unknown attribution and
missing hostnames stay explicit. Counts describe attempted flows, not established
connections or transferred bytes.

Daily app/process/destination summaries are stored separately in the private
`network-summary.json` encrypted checkpoint, so raw-log rotation does not erase statistics.
Collection begins when the updated extension starts; older raw events are not
backfilled. Summaries survive restart and retain seven calendar days, capped at
4,000 rows and a conservative 12 MiB encoded-size budget. Capacity omissions are
reported cumulatively since summary collection began. Checkpoints are atomic,
owner-only, and saved in batches every five seconds; an abrupt restart may lose
the latest counters. Failed checkpoints and incomplete observation are reported
in the app. No payloads or byte totals are collected.

**Export history** writes all retained raw records to a JSON file you choose.
Root and the user who initially enabled observation can
read history through the authenticated local socket; other local users cannot.
The provider observes all UIDs, including system processes, rather than filtering
collection to that owner.

Bounded queues decouple observation from process inspection and disk writes
(256 in-flight slots for allowed flows and 64 separate slots for blocked flows,
so bursts of allowed traffic do not drop blocked records).
The app reports dropped records and write failures for the current provider
session. Unknown attribution remains visible. Overflow drops log entries,
never changes the threat verdict. Disabling the filter stops collection and
blocking; removing the
extension retains history. Existing sockets, cloud agents, unsupported flow types
and traffic macOS does not deliver are coverage limits.

## Signing and provisioning

The app identifier is `local.sentinel.endpoint` and the extension identifier is
`local.sentinel.endpoint.network-filter`. These are unchanged from the app BoxCop
was ported from, because the Developer ID provisioning profiles are bound to
them. Both need the `content-filter-provider-systemextension` capability; the app
also needs `com.apple.developer.system-extension.install`, and the shared
system extension profile also includes `com.apple.developer.endpoint-security.client`
for the opt-in credential protection beta (see [credential-protection.md](credential-protection.md)).

`./build.sh` validates both profiles, embeds the extension with the bundled threat
list, signs, notarizes and staples. See [releasing.md](releasing.md). The app and
the extension both carry an `NSSystemExtensionUsageDescription`.

## Validation

`swift test --package-path desktop/macos` covers hostname and parent-domain matching, metadata
provenance, unknown identities, journal persistence, rotation, size bounds, file
permissions and symlink rejection. `tests/test_threat_domain_refresh.py` covers
the list refresh, and `tests/test_protected_bundle.py` covers extension packaging
and profile validation.

Whether the extension loads, blocks a listed hostname and leaves other traffic
alone can only be checked with a signed build on a Mac. That check is run in the
[lab VM](vm-lab.md) using the reserved test hostname and a local receiver, so no
real malicious host is contacted.

Not yet established: high-volume performance, sleep and wake, coexistence with
VPNs and other filters, every supported macOS version, multiple login sessions,
abrupt termination, and uninstall followed by reinstall.
