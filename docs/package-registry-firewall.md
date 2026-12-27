# Install gate: the registry firewall

BoxCop blocks npm and PyPI releases that are listed as malicious, at the moment a
package manager asks for them. It does this with a local registry proxy and a
signed list of malicious releases. Releases the list marks as confirmed malware
and releases it marks as reported but not yet confirmed are both refused.

Routing is **opt-in**. BoxCop does not change package manager settings until you
turn the install gate on in the app, and turning it off restores them.

The proxy runs inside BoxCop's engine, so it is up while the app is running.
Quitting BoxCop stops the proxy but leaves the routing in place, so routed
installs fail until BoxCop is running again or routing is turned off. That is
deliberate: the gate does not silently step aside. No launchd job is installed,
and no TLS interception is involved.

The registry firewall decides which releases may be downloaded. The proxy
binds an ephemeral loopback port discovered over an owner-only Unix socket with
HMAC-SHA256 identity verification (see
[local-service-discovery.md](local-service-discovery.md)). What an allowed
package's install scripts may connect to is covered by
[install script protection](install-script-protection.md).

## What is blocked

The signed list has two tiers. The proxy refuses both with HTTP 403.

| Tier | Meaning | Error code | Can you allow it? |
| --- | --- | --- | --- |
| Confirmed malware | A source asserts the release is malicious and the feed marks it to block. | `BOXCOP_KNOWN_MALWARE` | No |
| Reported as malware, not yet confirmed | A source has reported the release, and nobody has confirmed the report. | `BOXCOP_REPORTED_MALWARE` | Yes, one exact release at a time |
| Newer than minimum release age *(opt-in, npm only)* | The release is inside your configured cooldown window or lacks a valid registry publish timestamp. | `BOXCOP_RELEASE_TOO_NEW` | Use an older release, wait for the cooldown, or turn the setting off |

Most of the feed is in the second tier, and most of that tier comes from OpenSSF.
OpenSSF's records include security research packages and borderline reports, so
blocking the tier means BoxCop will sometimes refuse a release that is not
malware. We accept that trade-off because serving a reported release is worse
than making a person look at it once. The exception exists for that case.

**Allowing a reported release.** Open the block in Events and choose **Allow this
release**. The exception covers one ecosystem, package name and exact version. It
takes effect at once, without a restart, and the same install then succeeds.
Exceptions are listed under Protections, where each can be removed; the release is
blocked again from the next request. Confirmed malware and the test package below
cannot be allowed, and an exception stops working if the feed later confirms the
release.

### Minimum release age for npm (opt-in)

A newly published malicious npm release can reach developers before any malware
feed lists it. Under **Protections → Install gate**, you can opt into a
**Minimum release age (npm)** cooldown (for example, 24 hours, 3 days, or 7
days). The setting is **off by default** and persists privately in
`~/Library/Application Support/BoxCop/package-protection/release-age.json`,
taking effect immediately without restarting the proxy.

When enabled:

- BoxCop fetches full npm registry metadata (`Accept: application/json`) to read
  the packument's `"time"` table for both metadata and tarball requests. When
  the setting is off, BoxCop keeps requesting npm's compact install metadata.
- **Cutoff rule:** A release is eligible once `now - published_at >= min_age`
  (a release **exactly at the cutoff** is allowed; anything strictly newer is
  blocked with `BOXCOP_RELEASE_TOO_NEW`).
- **Ranges and tags:** Releases inside the cooldown stay in metadata marked
  deprecated with `/refused/BOXCOP_RELEASE_TOO_NEW/...` tarball links, and
  `dist-tags` such as `latest` move back to the newest eligible older release.
  Semver ranges (such as `^1.0.0`) install the highest eligible older release,
  while an exact pin inside the cooldown fails with HTTP 403
  `BOXCOP_RELEASE_TOO_NEW` showing both the publish time and the time the
  release becomes eligible. Direct tarball URLs (including lockfiles) are
  re-verified against full metadata and also return HTTP 403 inside the
  cooldown.
- **Missing or invalid publish times:** BoxCop fails closed and refuses
  releases whose `"time"` entry is missing or unparseable while minimum release
  age is enabled (rather than silently bypassing the cooldown). Other versions
  of the same package with valid older publish times remain installable.
- **Signed-feed precedence:** Confirmed (`BOXCOP_KNOWN_MALWARE`) and reported
  (`BOXCOP_REPORTED_MALWARE`) malware blocks always take precedence over
  minimum release age, even for brand-new releases.
- **Settings file failures:** A missing settings file means off. A file that
  is not a private (`0600`) regular file owned by you, is a symlink, or does not
  parse is ignored, so the setting reads as off and the app shows **Off**. A
  transient read error keeps the last setting that was read rather than turning
  the cooldown off.
- `/status` reports `"release_age_policy": null` when off, or the active npm
  cooldown settings when on. PyPI is not affected by this setting.

### How a block looks in the terminal

A blocked version stays in the version list the proxy serves. It is marked
deprecated (npm and pnpm) or yanked (PyPI) with a BoxCop message, and its download
link points back at the proxy, which answers 403 with the BoxCop error code.

| Request | Result |
| --- | --- |
| A range such as `^1.2.0`, or no version | The highest clean version in the range is installed. npm and pnpm prefer versions that are not deprecated, and pip skips yanked files. |
| A tag such as `latest` that pointed at a blocked version | The tag points at the highest clean version instead. |
| The exact blocked version, such as `pkg@1.2.3` or `pkg==1.2.3` | The install fails. The error names BoxCop and carries `BOXCOP_KNOWN_MALWARE` or `BOXCOP_REPORTED_MALWARE`. |
| A package whose every version is blocked | The whole request is refused with the same 403. |

Each refused download is recorded as a block in Events with the package, the
version and the tier. The HTTP 403 status text and JSON message identify the
release and suggest updating the dependency or its parent to an unaffected
release. If none is available, remove or replace the dependency.

Package requests that fail because the proxy is busy, the upstream registry is
unavailable, or the response exceeds a limit or fails validation appear as
warnings under Events → All. Retries of the same failure update a single recent
entry. A missing package returns HTTP 404.

## Test it

With the install gate on, run:

```sh
npm install boxcop-test-malware
```

The install fails with the same response as a real listed package, and the block
appears in the app's Events list. The package named `boxcop-test-malware` is
always blocked, in npm and PyPI and at any version, with the code
`BOXCOP_KNOWN_MALWARE`. It needs no feed entry, it cannot be allowed, and the
request never reaches the public registry.

## Where the list comes from

BoxCop builds include the official feed URL and Ed25519 verification key. The
**Publish package malware feed** workflow runs every 10 minutes to refresh the
npm and PyPI snapshot on the `package-feed-v2` branch. Clients read `policy.json`
from that branch.

The publisher holds the initial baseline and unusually large changes for review.
Inspect the pending digest and `candidates/<digest>/review.json` on the feed
branch, then run the workflow manually on main with that exact `approve_digest`.
The last approved snapshot stays available while a candidate awaits review.
The `feed-signing` environment secret `BOXCOP_FEED_SIGNING_KEY_BASE64` holds
the raw 32-byte signing key encoded in base64.

The **Check published package malware feed** workflow runs separately every
10 minutes, offset by 5 minutes from the publisher. It tries first-time setup
in a temporary directory using the official URL and verification key. It also
verifies the separately signed [skill list](skill-security.md). If either
verification fails, the package snapshot is more than an hour old or the
skill list is more than twelve hours old, the check
fails and opens one GitHub issue assigned to the maintainer. Further failures
leave that issue open. A successful check closes it. A publisher run can
succeed while a change awaits review, so check the signed timestamp even
when all publisher runs are green.

The alert can only run when GitHub Actions is available. Scheduling delays,
upstream reporting, review and caching all affect when clients see a change.
The one-hour alert leaves the client's 24-hour stale threshold unchanged.

To run the same check locally, pass a trusted build's `channel.json` to
`cargo run --release --locked --bin boxcop-package-feed -- check /path/to/channel.json --skills`.
Omit `--skills` to check only the package snapshot.
The command needs only the public key and feed URL in that file. It leaves
the installed policy and package routing untouched.

To build for a custom publisher, set these before running either build script.

```sh
export BOXCOP_PACKAGE_FEED_URL=https://YOUR-FEED-HOST/policy.json
export BOXCOP_PACKAGE_FEED_PUBLIC_KEY_BASE64=YOUR_BASE64_ED25519_PUBLIC_KEY
export BOXCOP_PACKAGE_FEED_MINIMUM_SEQUENCE=1
```

## Rotating the feed signing key

Each Mac remembers the feed key it first verified and refuses any other. A build
can replace that key only by naming the old one: its channel lists
`retired_public_keys`. When the install gate starts and finds a remembered key
on that list, it downloads the feed, verifies it with the build's key, and only
then replaces the stored list and the remembered key. Until that succeeds
nothing on disk changes, and the gate stays off rather than run on a list it
cannot verify. A remembered key that the build does not name is still refused,
and so is an older build that meets a newer key.

The new feed may restart its sequence; `minimum_sequence` still applies to it.
Rotation rests on the build itself, which is signed and notarized, so it also
works when the old key is lost. It does not need the old key to sign anything.

To rotate the official feed:

1. Generate a keypair with `boxcop-package-feed keygen` and store the private
   key as `BOXCOP_FEED_SIGNING_KEY_BASE64` in the `feed-signing` environment.
2. Move the old public key from `desktop/macos/Resources/package-feed-public-key.txt`
   to a new line in `package-feed-retired-keys.txt`, and put the new one in its place.
3. Point the workflow and `DEFAULT_PACKAGE_FEED_URL` at a new feed branch. The
   publisher verifies its own previous state with the pinned key, so it cannot
   continue on a branch signed with the old one.
4. Merge, run the feed workflow, approve the initial baseline, and release.

Builds made before the rotation keep their last verified list and report it as
stale until they update. For a custom feed, list the keys being replaced in
`BOXCOP_PACKAGE_FEED_RETIRED_PUBLIC_KEYS_BASE64`, separated by spaces.

Distribute the custom verification key through a trusted build channel.

The payload schema is `boxcop.package-policy.v1` and compressed signatures use
`boxcop.package-policy.zlib.v1` followed by a NUL byte. Older publisher formats
are incompatible; publish a new snapshot with this repository's tools.

## What is implemented

- Publisher ingestion of Datadog npm/PyPI manifests, OpenSSF MAL records through
  OSV bulk exports (or a local OSV directory), and GitHub's malware API.
- GitHub pagination, inclusive update cursors, withdrawals, and optional full
  reconciliation. A failed source fetch aborts publication and cursor advancement.
- npm SemVer and Python PEP 440 matching, ecosystem-specific package names,
  exact-version compromises, explicit package-wide malicious-intent rules,
  provenance, source licensing, and retained report identifiers.
- Ed25519-signed full replacement snapshots with an independently provisioned
  public key, atomic installation, sequence rollback checks, and last-good state.
- Read-only public npm and PyPI proxy: mark blocked releases in metadata as
  deprecated or yanked, point their download links at a local 403, move tags to
  the highest clean version, and check authenticated artifact links again before
  downloading and streaming.
- Local exceptions for exact releases of the reported tier, kept in a private,
  validated, bounded file and applied without a restart.
- Local `/status` reports policy availability, source fetch metadata, stale state,
  failed refreshes, and blocked-request count. Access logs do not retain package
  names or credentials. Only blocked responses contain the applicable report IDs.

Unknown packages and new versions are allowed. Ordinary CVEs are not ingested as
malware.

Which tier a record lands in is decided by the publisher. Datadog records and
GitHub malware records that are not mirrors of OpenSSF are published as confirmed
malware, based on their own selectors. OpenSSF includes research and borderline
reports, so its records are published in the reported tier unless a publisher has
reviewed the MAL ID and listed it (see `--reviewed-ids` below). GitHub records
with OpenSSF aliases or references stay in the reported tier too: mirroring does
not count as independent corroboration. A record whose selector is not supported
goes to the reported tier and never becomes an inferred package-wide ban. The
client refuses both tiers; the tier decides the error code and whether a local
exception is possible.

Datadog `null` entries explicitly designate malicious-intent package names and
block all versions while that source assertion remains active. Version lists block
only listed versions. Full replacement updates remove deleted Datadog/OpenSSF
assertions, process withdrawals, and preserve any still-active independent report.

## Publishing a feed

This section is for whoever publishes a feed. Using BoxCop does not require it.

Use Rust (`cargo`) to build and run the publisher tools. Run this on the publisher, not on
every endpoint. Full initial GitHub ingestion can exceed unauthenticated rate
limits; supply a GitHub API token through `GITHUB_TOKEN`, never a command argument.
Only GitHub API requests receive it; dependency names from installs are never sent
to an intelligence provider.

```sh
cargo run --release --bin boxcop-package-feed -- keygen \
  --private-key .context/package-publisher/private.key \
  --public-key .context/package-publisher/public.key

cargo run --release --bin boxcop-package-feed -- build \
  --private-key .context/package-publisher/private.key \
  --state-dir .context/package-publisher/state \
  --output .context/package-publisher/policy.json \
  --sequence 1
```

The keygen command creates raw Ed25519 key files with mode 0600 and refuses to
overwrite them. Keep the private key in protected publisher storage; do not commit
or ship it. The example is suitable for development. Production needs a managed
signing key, durable publisher state, and a pinned public key distributed through a
trusted release/provisioning path. Never accept a public key from the feed URL.

Each successful build must increase `--sequence`. Preserve the previous output
file and state directory across runs; serialize publisher jobs. The output carries
the full policy, license texts, attribution, and source metadata. Host that signed
file on an HTTPS endpoint when deploying. The official publisher uses GitHub.

Optional flags:

- `--openssf-dir PATH`: read a local directory of `MAL-*.json` OSV metadata instead
  of OSV bulk exports. No repository scripts or package samples are executed.
- `--reviewed-ids FILE`: JSON list of MAL IDs a publisher has reviewed. Those
  records are published as confirmed malware instead of reported.
- `--full-github-refresh`: reconcile the API from scratch, including records
  deleted upstream. Run periodically (for example weekly); ordinary updates use
  the cursor and process withdrawals. A mirror can still lag the original source.

Schedule ingestion according to upstream quotas and incident-response needs.
For self-hosted feeds, `boxcop-package-publisher serve` waits 10 minutes between
cycles by default. Set `BOXCOP_FEED_INTERVAL_SECONDS` to override that delay.

The client polls the published snapshot every 5 minutes. After
verifying and installing an update, it saves the server's `ETag` beside the
cached policy and sends `If-None-Match` on subsequent requests for the same URL,
falling back to an unconditional download whenever the local cache or `ETag` is
absent. That polling interval is not a malware-detection latency guarantee.

## The local proxy

While the install gate is on, the proxy listens on an ephemeral loopback port
on `127.0.0.1` (discovered over `package-protection/control.sock` and verified
with an HMAC-SHA256 challenge-response on `/_boxcop/identity`; see
[local-service-discovery.md](local-service-discovery.md)). The listener binds
only to `127.0.0.1` and requires that literal `Host: 127.0.0.1:<port>` header.
Browser-origin requests, credentials, cookies, write requests, arbitrary proxy
destinations and redirects are rejected.

The app updates `~/.npmrc` automatically for npm and pnpm on each start. You
can also discover the verified URL with `boxcop-engine --registry-url` and
route a single install by hand:

```sh
ENGINE="/Applications/BoxCop.app/Contents/Resources/engine/boxcop-engine"
reg="$("$ENGINE" --registry-url --format npm)" &&
  npm install --registry="$reg" --no-audit PACKAGE
reg="$("$ENGINE" --registry-url --format pnpm)" &&
  pnpm add --registry="$reg" PACKAGE
index="$("$ENGINE" --registry-url --format pypi)" &&
  python -m pip install --index-url "$index" PACKAGE
index="$("$ENGINE" --registry-url --format pypi)" &&
  uv pip install --default-index "$index" PACKAGE
```

npm, pnpm, pip and uv pip are covered by automated tests that run the real
clients. npm and pnpm also have cold frozen-install, lockfile-portability, and
private-scoped-registry tests. The shared `/npm/` route recognizes pnpm's user
agent; `/pnpm/` explicitly selects pnpm metadata. Yarn, Bun, Rust, Go, Maven,
NuGet and other ecosystems are not covered. npm audit is a separate service, and
this read-only proxy does not implement its POST endpoints.

### Private registries and publishing

BoxCop only routes the user-level default `registry=` in `~/.npmrc`, rejects
requests carrying `Authorization` or `Cookie` headers (HTTP 400), and rejects
write requests (HTTP 501).

- **Separate-host scoped registries** (GitHub Packages, Artifactory, Verdaccio,
  AWS CodeArtifact, GitLab, etc.): configure `@scope:registry=` and a
  host-scoped token (`//registry.example/:_authToken=...`) in project or user
  `.npmrc`. Scoped packages go directly to the private host with their token;
  public packages still go through BoxCop. Avoid `replace-registry-host=always`,
  which causes npm to rewrite private tarball URLs back to the default proxy
  without credentials (BoxCop refuses to enable routing if `~/.npmrc` sets it).
- **Project-level mirror or virtual registry:** a `registry=` line in project
  `.npmrc` overrides user `~/.npmrc`. Installs keep working directly against
  that registry, bypassing BoxCop for that project.
- **Private scoped packages hosted on `registry.npmjs.org`:** the proxy never
  forwards credentials, so unauthenticated requests to public `registry.npmjs.org`
  return HTTP 404. In pnpm, setting `@scope:registry=https://registry.npmjs.org/`
  with `//registry.npmjs.org/:_authToken=...` routes that scope directly. In npm,
  the default `replace-registry-host=npmjs` still rewrites `registry.npmjs.org`
  tarball URLs back to the default proxy even when `@scope:registry` is set;
  bypass BoxCop for those projects with `registry=https://registry.npmjs.org/`
  in project `.npmrc` or `--registry=https://registry.npmjs.org/`.
- **Publishing and auth commands:** `npm publish`, `npm login`, and `npm whoami`
  against the default registry require `--registry=https://registry.npmjs.org/`
  or `publishConfig.registry`.

## Using pip and uv with the local index

Before BoxCop adds persistent routing for Python tools, you can test and use the
local `/pypi/simple/` index one command at a time. Passing the index on the
command line leaves user configuration (`~/.config/pip/pip.conf`,
`~/.config/uv/uv.toml`) and project files (`pyproject.toml`, `uv.lock`)
untouched.

The walkthrough also tells each tool to ignore existing configuration for the
duration of the command: `pip --isolated` skips `PIP_*` environment variables
and user config, and `uv pip --no-config` skips `uv.toml` and `pyproject.toml`.
Without this, an `extra-index-url` in your config would quietly add
`https://pypi.org/simple/` back as a second index, and packages could be fetched
without passing through BoxCop. `--no-config` does not ignore environment
variables, so also check that `UV_INDEX`, `UV_EXTRA_INDEX_URL` and
`UV_INDEX_URL` are unset (`env | grep '^UV_'`) before running the `uv` steps.

First confirm BoxCop is running with **Install gate** turned on, resolve the
verified proxy URL (it exits non-zero if the proxy is stopped or cannot be
verified), and note the current `blocked_requests` count:

```sh
ENGINE="/Applications/BoxCop.app/Contents/Resources/engine/boxcop-engine"
REGISTRY_BASE="$("$ENGINE" --registry-url)" &&
  PYPI_INDEX="$("$ENGINE" --registry-url --format pypi)" &&
  curl -fsS "$REGISTRY_BASE/status"
```

Create a disposable scratch directory so nothing touches your workspace or
existing virtual environments:

```sh
SMOKE_DIR="$(mktemp -d)"
```

### Walkthrough with `pip`

Create a disposable virtual environment and verify both a blocked synthetic
package and a fresh allowed install:

```sh
python3 -m venv "$SMOKE_DIR/venv-pip"

# 1. Blocked test package (must fail; never hits PyPI)
"$SMOKE_DIR/venv-pip/bin/python" -m pip install \
  --isolated --no-cache-dir \
  --index-url "$PYPI_INDEX" \
  boxcop-test-malware

# 2. Fresh allowed package (--no-cache-dir + -v proves the request hit BoxCop)
"$SMOKE_DIR/venv-pip/bin/python" -m pip install \
  --isolated --no-cache-dir -v \
  --index-url "$PYPI_INDEX" \
  six==1.16.0
```

How to confirm a fresh request reached BoxCop:

- For `boxcop-test-malware`, `pip` fails with `No matching distribution found`
  (it hides the HTTP 403 JSON body by default). Re-running
  `curl -fsS "$REGISTRY_BASE/status"` shows `blocked_requests` increased by
  1, and the `BOXCOP_KNOWN_MALWARE` block appears in BoxCop's **Events** view.
  You can also inspect the raw refusal directly with
  `curl -i "${PYPI_INDEX}boxcop-test-malware/"`.
- For `six==1.16.0`, `--no-cache-dir` bypasses local wheel caches and `-v`
  prints both `Looking in indexes: http://127.0.0.1:<port>/pypi/simple/` and
  `Downloading http://127.0.0.1:<port>/artifacts/.../six-1.16.0-py2.py3-none-any.whl`.

### Walkthrough with `uv`

Create a disposable virtual environment and run the same two checks with
`--default-index` (`uv` also still accepts `--index-url` as a deprecated alias):

```sh
uv venv "$SMOKE_DIR/venv-uv"

# 1. Blocked test package (must fail; never hits PyPI)
uv pip install \
  --no-config \
  --python "$SMOKE_DIR/venv-uv/bin/python" \
  --no-cache \
  --default-index "$PYPI_INDEX" \
  boxcop-test-malware

# 2. Fresh allowed package (--no-cache + -v proves the request hit BoxCop)
uv pip install \
  --no-config \
  --python "$SMOKE_DIR/venv-uv/bin/python" \
  --no-cache -v \
  --default-index "$PYPI_INDEX" \
  six==1.16.0
```

How to confirm a fresh request reached BoxCop:

- For `boxcop-test-malware`, `uv` exits non-zero with a hint that
  `http://127.0.0.1:<port>/pypi/simple/` returned `403 Forbidden`,
  `blocked_requests` in `/status` increases by 1, and the block appears in
  **Events**.
- For `six==1.16.0`, `--no-cache` forces a fresh network fetch and `-v` prints
  `DEBUG Sending fresh GET request for: http://127.0.0.1:<port>/pypi/simple/six/`
  followed by `DEBUG Sending fresh GET request for: http://127.0.0.1:<port>/artifacts/.../six-1.16.0-py2.py3-none-any.whl`.

### Returning to normal

Delete the disposable directory when finished:

```sh
rm -rf "$SMOKE_DIR"
```

Because the local index was only passed as a per-command flag, no user or
project configuration was modified and subsequent `pip` or `uv` commands already
use their normal default index (`https://pypi.org/simple/`). If you instead
exported `PIP_INDEX_URL` or `UV_DEFAULT_INDEX` for a shell session, run:

```sh
unset PIP_INDEX_URL UV_DEFAULT_INDEX
```

Do not use this route to generate shared `uv.lock` files yet; see
[Outages and coverage limits](#outages-and-coverage-limits) below.

### Smoke-tested tool versions

Verified on Apple Silicon macOS (`arm64`) against a running BoxCop install gate
with user and project configs untouched:

- `Python 3.12.4`
- `pip 24.0`
- `uv 0.11.6 (65950801c 2026-04-09 aarch64-apple-darwin)`

## Turning it on in the app

Turn on the install gate under Protections. Setup runs in the background through
the engine, reports progress, and can be retried after a failure. A verified
cached list is served before any network refresh. First setup downloads and
verifies a snapshot from the feed pinned in the build. Only after the local
listener has started does BoxCop add its marked, reversible block to the user
`~/.npmrc`.

Routing that was on when BoxCop quit is restored when it starts again. Turning the
gate off restores `~/.npmrc` before the proxy stops.
`BoxCop --status` reports whether the gate is configured, routed and listening.

The list and the keys for local artifact links are kept under
`~/Library/Application Support/BoxCop/package-protection/`. Keep this directory:
it holds the last accepted sequence number, which is what stops an older list
from being accepted. Blocked requests are logged there in `blocks.json` with the
package name, version and reporting sources. The releases you have allowed are
kept beside it in `exceptions.json`, which holds at most 200 entries. A file that
is not private to you or does not validate is read as no exceptions.

## Outages and coverage limits

The first start requires a valid signed snapshot. Refresh failures retain the
last verified snapshot and expose an error in `/status`; known matches still block
and unknown packages remain allowed. Snapshots older than 24 hours show `stale`.
Staleness is a feed-health indicator, not a release-age restriction. Invalid local
snapshots prevent startup. A stopped proxy causes routed installs to fail until
the service recovers or routing is removed; it never silently redirects around
protection. Already-streaming downloads cannot be revoked by a later feed update.

Only traffic actually routed through the proxy is protected. Existing package
caches, installed code, direct URLs/Git dependencies, private registries, lockfiles
pointing to upstream URLs, and project/environment overrides can bypass it.
The firewall does not scan bytes for previously unknown malware or authorize OS
execution policy. Metadata identity is supplied by the upstream HTTPS registry.

**npm/pnpm lockfiles remain portable under the tested configurations.** npm keeps
canonical public tarball URLs and reroutes downloads through its native configured
registry behavior. pnpm receives standard registry artifact paths and omits those
paths from its lockfile. The helper binds each requested tarball to live registry
metadata before applying version policy; filenames alone are not trusted.

BoxCop requests npm’s compact install metadata when the client prefers that
format and when BoxCop looks up a tarball. Clients requesting full npm metadata
also receive fields such as per-version publication times. BoxCop limits decoded
registry responses to 128 MiB for full npm metadata and 64 MiB for compact npm
and PyPI metadata. (A package with thousands of versions, such as
`@prisma/client`, has 37 MiB of compact and 66 MiB of full metadata.) Up to 16
requests are processed at once; only one of them at a time may hold a response
larger than 32 MiB, and the others that meet one wait for it.

**Python artifact URLs still depend on the local proxy.** Do not use this route to
generate shared `uv.lock` or other artifact-URL lockfiles yet. Plain pip/uv pip
installs are tested, but Python lock-writing workflows remain evaluation-only.
Existing caches and explicit non-registry URLs remain outside download enforcement.

Malformed or unsupported registry metadata returns a validation error, not a
claim that the package is malicious. Python distribution formats other than
recognized wheel/sdist filenames are not supported. PEP 658 metadata sidecars
are not advertised; clients obtain metadata from the authenticated artifact.

## Validation

```sh
cargo test -p boxcop-engine --test package_firewall --test inventory_and_advisories
cargo test -p boxcop-tools --test publisher
```

The real npm/pip tests use only locally generated inert archives and a simulated
upstream transport. They exercise allowed fresh releases, blocked direct and
transitive installs, an exact blocked version that must fail with the BoxCop code,
a range and a `latest` tag that must resolve to the highest clean version, and an
npm install-script marker that must never execute.
Other tests cover signatures, wrong keys, rollback across restart, source
withdrawals, range boundaries, ecosystem isolation, failed updates, forged artifact
links, source pagination, and enrollment. No malware samples are downloaded.
