# What BoxCop sends over the network

BoxCop has no account, no telemetry, no analytics and no crash reporting. It
never uploads your code, files, commands, package contents, inventory or
connection history. Everything it records stays in local files on your Mac.

This page lists every connection BoxCop can make, what triggers it, and what is
sent. You do not have to take it on trust: the list is enforced by tests, and
you can check it yourself with the steps at the end.

## A fresh install makes no connections

Until you turn a protection on, the engine opens no outbound connection at all.
CI proves this on every change: the engine runs its self-test and a status round
trip over the app protocol inside a macOS sandbox that denies every
non-loopback connection, and must succeed
([`tests/test_network_egress.py`](../tests/test_network_egress.py)).

The one exception is the update check in signed release builds, described below.

## Every connection the app can make

| Destination | When | What is sent |
| --- | --- | --- |
| `raw.githubusercontent.com` (the signed package malware feed, `LIT-Protocol/boxcop`, branch `package-feed-v2`) | When the install gate starts, then every 5 minutes while it is on. | An HTTPS `GET` with `User-Agent: BoxCop-Package-Intelligence/1`, plus `If-None-Match` with the server's last `ETag` when revalidating an existing cached snapshot. No body, no identifier, no cookies. The whole feed is downloaded and matched locally, so the request does not reveal which packages you use. |
| `raw.githubusercontent.com/LIT-Protocol/boxcop/package-feed-v2/skills.json` | Only with **Skill protection** on, when it starts or resumes and about every 15 minutes. This works independently of Install gate. | HTTPS `GET` for the complete signed list, with `User-Agent: BoxCop-Package-Intelligence/1`. No request body, identifier, cookies, names, hashes, paths or lockfile contents. A custom build uses the same filename next to its configured `policy.json`. |
| `registry.npmjs.org`, `pypi.org`, `files.pythonhosted.org` | Only while **Install gate** is on, and only when your package manager asks the local proxy for a package. | The same `GET` your package manager would have sent, for the same package name. BoxCop does not forward your headers, tokens or cookies, and sends nothing to anyone else about the request. |
| Hosts on the containment allowlist (`registry.npmjs.org`, `nodejs.org`, a few per-package download hosts, and any host you approve) | Only while **Containment** is on, when an npm install script or a `--contain` command connects. | The contained program's own traffic, relayed. BoxCop adds nothing to it. Anything not on the allowlist is refused and never leaves the machine. |
| Loopback only: `script-protection/control.sock`, `package-protection/control.sock` (Unix sockets), and `http://127.0.0.1:<ephemeral>/_boxcop/identity` | Only while **Containment** or **Install gate** is on: before a wrapped npm lifecycle script enters `sandbox-exec` (via `curl -q` and `boxcop-engine --registry-url`), and during `--protection-status`, `--package-setup status`, or `--registry-url`. | Over `script-protection/control.sock`, the wrapper sends package metadata and a fresh 128-bit random hex nonce (`POST /run`); `--protection-status` sends only the nonce (`GET /probe`). Over `package-protection/control.sock`, clients send only the nonce (`GET /probe` or `GET /status`, which returns `{port, proof, status}` in one response before the client verifies the TCP identity proof). Over `127.0.0.1:<ephemeral>/_boxcop/identity`, only an HTTP `GET` with `Host: 127.0.0.1:<ephemeral>` and `X-BoxCop-Challenge: <nonce>` is sent — no token, no package metadata, and nothing leaves the machine. |
| The update feed (`github.com/LIT-Protocol/boxcop/releases/latest/download/appcast.xml`) | Signed release builds only: at launch and then hourly, unless you turn off automatic checks in Settings. Builds from source have no update feed and never check. | An HTTPS `GET` from [Sparkle](https://sparkle-project.org) with a user agent naming the BoxCop and Sparkle versions. System profiling is off (`SUEnableSystemProfiling = false`). Updates are verified with an Ed25519 signature and are not installed without your click. |
| Homebrew's and PyPI's own servers | Only when you click **Preview** or **Apply** on a guided update in Machine health. | Whatever `brew` and `pip` send for the named formula or for Pillow. BoxCop sets `HOMEBREW_NO_ANALYTICS=1`. |
| Your browser | Only when you click an advisory link. | BoxCop opens the URL; your browser does the rest. |

Skill folder changes, **Check skills**, reviewing a finding, quarantine and
restore are local operations. BoxCop never visits URLs from skill files or
their lockfiles. See [Skill protection](skill-security.md) for the offline
fallback and the limits of post-install checks.

The network system extension makes **no** connections. It decides on flows that
other apps open, and writes what it saw to an encrypted journal on disk
(AES-GCM, key in the keychain). The only thing it talks to is the BoxCop app,
over a local Unix socket.

Agent hooks and local AI triage are disabled in this build. The triage code that
remains in the repository would download one model file from `huggingface.co`
and then run inference on `127.0.0.1` only; it is not reachable from the app.

The service operators (GitHub, npm, PyPI) see what any HTTPS client shows them:
your IP address and the time of the request.

## Connections that are not made on your Mac

GitHub Actions schedules the feed publisher in `tools/` every 10 minutes.
It reads public malware data from
`raw.githubusercontent.com` (Datadog), `storage.googleapis.com` and
`api.osv.dev` (OpenSSF/OSV) and `api.github.com` (GitHub advisories), signs the
result, and pushes it to the `package-feed-v2` branch. Feed records also carry
source links to `github.com` and `osv.dev`; the app never fetches them.

The same publisher signs the reviewed, checked-in skill indicators separately
as `skills.json` on that branch. It publishes new reviewed revisions and renews
the signed time after six hours independently of package approval. It reads
those indicators from the source tree and never downloads the listed skills.

A separate GitHub Actions workflow checks both signed snapshots on
`raw.githubusercontent.com` every 10 minutes. The package snapshot must be
at most one hour old and the skill list at most twelve hours old. If either
check fails, the workflow opens a GitHub issue through `api.github.com` and
notifies the maintainer. It closes the issue on recovery. The issue contains
public workflow and repository links. No client data is involved.

## How this is kept true

`tests/test_network_egress.py` runs in CI on every pull request and fails when:

- code that can open a connection appears in a source file that is not on the
  audited list in that test,
- an audited file names a host that is not documented on this page,
- a second HTTP client, an async network stack or a telemetry SDK is added to
  `Cargo.lock`, or the Swift package gains a dependency other than Sparkle,
- the checked-in `Info.plist` gains an update feed or enables profiling,
- the engine cannot start, self-test, answer status and check an installed
  skill with outbound network denied.

A pull request that adds a connection therefore has to change that test and
this page, in plain view of reviewers.

## Check it yourself

- **Read the code.** The engine's only HTTP client is `ureq`, called from
  `engine/src/package_transport.rs` and `engine/src/package_proxy.rs`. The Swift
  app has no `URLSession` or `NWConnection` use; search for them.
- **Watch it.** With BoxCop running, `nettop -p $(pgrep -x boxcop-engine)` or
  `lsof -i -a -p $(pgrep -x boxcop-engine)` shows its sockets. Little Snitch or
  LuLu will show the same thing. With Outbound control on, BoxCop's own
  connection history lists BoxCop's processes like any other app.
- **Block it.** Deny BoxCop all network access in your firewall. Containment,
  outbound blocking, credential protection and machine health keep working; the
  install gate keeps enforcing its last verified feed and, after 24 hours,
  reports it as stale rather than pretending to be current.
- **Build it.** `build_app.py --profile limited-development` produces an app with
  no update feed and no network extension. See the [README](../README.md).

Found a connection that is not on this page? That is a bug. Please report it as
described in [SECURITY.md](../SECURITY.md).
