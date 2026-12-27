# Credential protection (beta implementation)

BoxCop's combined network/Endpoint Security extension can deny read opens and
file copy, clone, link, rename, and exchange operations targeting selected
credentials by recognized signed agents and tracked descendants. The original
`AUTH_OPEN` implementation passed signed, notarized VM enforcement tests on
macOS 14.6.1 with SIP enabled. Of the added file-transfer events, clone, link
and rename were also denied in the signed VM run recorded below (2026-12-16);
`AUTH_COPYFILE` and `AUTH_EXCHANGEDATA` could not be produced in that VM and are
verified by synthetic-fixture unit tests (`swift test`) only. Existing installed
builds do not gain it automatically. See the recorded scope below.

## Setup

Use a signed distribution build whose network-extension provisioning profile has
`com.apple.developer.endpoint-security.client = true`. Old network-only profiles
are rejected at build time. Keep the existing bundle ID
`local.sentinel.endpoint.network-filter`; regenerate its Developer ID profile
with Apple's approved capability. The containing app keeps its existing profile.

In Protections, enable **Credential protection · Beta**. If necessary, BoxCop
first activates its combined system extension and network filter. macOS approval
and Full Disk Access are separate steps. The card links to Full Disk Access when
ES reports it is missing; enable **BoxCop Network Filter** there. Status refreshes
with the app's normal polling. Restart agents after protection starts.

The toggle is off initially and its preference is saved in the extension's
root-owned directory. Pause Protection disables it and Resume restores it.
Removing BoxCop's system extension removes both network and credential services.
A missing/unreachable service is never reported as active credential protection.
On the tested macOS 14.6.1 VM, revoking FDA left an existing ES client enforcing
until restart. After reboot, BoxCop reported missing permission and did not claim
protection; granting FDA again restored enforcement through normal status polling.

## Scope and decisions

Recognized identities (both team and signing identifier must match, with valid,
non-ad-hoc code signing metadata supplied by ES):

- Claude desktop: `Q6L2SF6YDW / com.anthropic.claudefordesktop`
- Claude Code native CLI: `Q6L2SF6YDW / com.anthropic.claude-code`
- Codex native CLI: `2DC432GLL2 / codex`
- Cursor: `VDXQ22DGB9 / com.todesktop.230313mzl4w4u92`

These were verified against installed binaries on the development Mac. Unsigned
scripts, other distributions and Codex desktop are not independently recognized.
Installers/MCP servers are covered when they descend from a tracked agent;
standalone npm/pip processes are not automatically classified. Shell aliases and
executable names cannot establish trust or scope.

ES fork/exec events propagate scope using full audit tokens; exits remove it.
Parent and responsible-process audit tokens can recover tracked ancestry.
Existing detached children cannot always be reconstructed, hence the restart
instruction. Reparenting does not erase a process already in the tracker.
Event sequence gaps and tracker capacity exhaustion make status degraded.

Protected defaults across discovered account homes:

- Every file directly inside `~/.ssh` except `config`, `known_hosts`,
  `known_hosts.old`, `authorized_keys`, `authorized_keys2`, `environment`, `rc`
  and `*.pub`, so keys with unconventional names (`~/.ssh/work_github`,
  `~/.ssh/config_work`) are covered. Any other file kept there is protected the
  same way. Files in subfolders of `~/.ssh` are not. The conventional key names
  (`id_rsa`, `id_ed25519` and so on) are always indexed by file identity; other
  names are indexed from a listing of at most 1,024 entries per folder.
- `.aws/credentials`, `.aws/sso/cache/*.json`.
- Google Cloud: `.config/gcloud/application_default_credentials.json`,
  `credentials.db`, `access_tokens.db` and everything under `legacy_credentials/`.
- Azure CLI token caches under `.azure/`.
- `.config/gh/hosts.yml`, `.kube/config`, `.docker/config.json`, `.cargo/credentials.toml`, `.cargo/credentials`, `.git-credentials`.
- `.gnupg/secring.gpg` and everything under `.gnupg/private-keys-v1.d/`.
- Home-level `.pypirc`, `.netrc`.

A credential folder that is itself a link (a `~/.ssh` kept in a dotfiles checkout)
is indexed through the folder it names.

`~/.npmrc` is deliberately not on the list. npm treats an unreadable user
configuration as empty and falls back to the public registry, which would silently
turn off BoxCop's registry routing and install-script containment for agent-run
npm. Registry tokens in it are kept from install scripts by containment instead
(see [install-script-protection.md](install-script-protection.md)). With
protection on, an agent cannot read the credential files of `gh`, `docker`,
`kubectl`, `az`, `gcloud` or default `~/.cargo` publish/login tokens, so those
authenticated commands (and private authenticated Cargo registries) fail for it
unless you allow the block. Ordinary public `cargo check`, `cargo build` and
`cargo test` against `crates.io` do not require reading Cargo's credentials
file (verified offline against Cargo; live signed VM acceptance for the Cargo
fixtures is pending). Custom `CARGO_HOME` locations remain outside the ES
boundary, like other custom credential paths. A tool that keeps its token in the Keychain or takes it from the
environment (`gh` does both by default on macOS) is not affected: neither is
covered here.

### Subscribed authorization events and operand semantics

BoxCop requires macOS 14.0 (Sonoma) or later, so all seven subscribed `AUTH_*`
events are unconditionally available on every supported OS version (checked
against Apple's `EndpointSecurity/ESTypes.h`):

| Event | First macOS | Response API | Checked operands | Why / destination semantics |
| --- | --- | --- | --- | --- |
| `AUTH_OPEN` | 10.15 | `es_respond_flags_result` | `file` (only when `FREAD` is set) | Blocks read opens of protected files and indexed file aliases. Does **not** block ancestor directories (so listing `~/.ssh` or `~/.config` continues to work) or write-only opens. |
| `AUTH_CLONE` | 10.15.1 | `es_respond_auth_result` | `source` | `clonefile(2)` copies `source` into a new inode at `target_dir`/`target_name` (failing with `EEXIST` if it exists). Also checks protected ancestor directories (`.aws`, `.aws/sso`, `.aws/sso/cache`, `.ssh`, `.config`, `.config/gcloud`, `.docker`, `.cargo`, `.kube`, `.azure`, `.gnupg`, plus `home` and its parent components such as `/Users` and `/`, reported under folder-specific labels such as `AWS credential folder` or `credential parent folder`) so cloning a directory cannot mint unindexed copies. Destination is not read. |
| `AUTH_RENAME` | 10.15 | `es_respond_auth_result` | `source`, plus `destination.existing_file` when `destination_type == ES_DESTINATION_TYPE_EXISTING_FILE` | Blocks moving a protected file or ancestor directory out of its protected path. Also checks `existing_file` because `es_event_rename_t` does not expose `renameatx_np` flags (such as `RENAME_SWAP`, which swaps `existing_file` into `source`). `ES_DESTINATION_TYPE_NEW_PATH` is not read; unknown `destination_type` values fail open and record `degraded` (unless `source` is already denied). |
| `AUTH_LINK` | 10.15 | `es_respond_auth_result` | `source` | Blocks creating a new hard link pointing to a protected file (or indexed alias) at an unprotected path. `target_dir`/`target_filename` is a new entry and is not read. |
| `AUTH_COPYFILE` | 12.0 | `es_respond_auth_result` | `source` | Covers the kernel `copyfile` syscall (distinct from `copyfile(3)` in userspace, which issues `clonefile`/`open` events). `target_file` (nullable) is overwritten rather than read or swapped, so only `source` is checked under this read-protection policy. |
| `AUTH_EXCHANGEDATA` | 10.15.1 | `es_respond_auth_result` | `file1` and `file2` | Symmetric atomic exchange of two files (deprecated on APFS, still present on HFS+). Either operand can hold the credential, so both are evaluated and an exception must cover each protected operand. |
| `AUTH_EXEC` | 10.15 | `es_respond_auth_result` | caller PID mute state (always allowed) | Synchronously attempts to clear any dynamic kernel file-event mute on a muted PID before `execve(2)` resumes (retaining the record to retry on `NOTIFY_EXEC` and later events if an unmute fails). Never cached (`cache: false`). |

### Kernel-level muting

To reduce serial ES callback volume from non-agent system churn (for example
Spotlight's `mds_stores` / `mdworker_shared`, Time Machine, compilers, or OS
framework loads) while preserving hard-link, symlink, and agent-lineage
enforcement, `CredentialEventMuter` configures three kernel-muting layers:

1. **Self-muting (`es_mute_process`):** Mutes the extension's own audit token
   before `es_subscribe` so its own journal and metadata index reads do not
   re-enter ES.
2. **Audited firmlink-free system target-path muting (`es_mute_path_events` with
   `ES_MUTE_PATH_TYPE_TARGET_PREFIX` on `AUTH_OPEN` only):** Mutes only audited
   immutable Sealed System Volume subtrees (`/System/Library/Frameworks/`,
   `/System/Library/PrivateFrameworks/`, `/System/Library/Dyld/`,
   `/System/Library/Extensions/`, `/System/Cryptexes/`, `/System/DriverKit/`,
   `/usr/lib/`) plus `/dev/`, deliberately excluding broad prefixes containing
   Data-volume firmlinks (`/System/Library/`, `/usr/share/`). At startup it
   parses `/usr/share/firmlinks` (falling back to `/dev/` only if unreadable)
   and excludes any prefix overlapping a firmlink, a configured home, or any
   resolved path discovered by `CredentialFileIndex.loadSnapshot`. On index
   refresh, `refreshFileIndex()` reconciles active target-path mutes via
   `es_unmute_path_events` if a newly enumerated credential path overlaps one.
   (Path-based target muting cannot enumerate unknown arbitrary hard links
   outside indexed paths; under SIP, ordinary users cannot create links under
   the immutable SSV subtrees or `/dev/`.)
3. **Dynamic per-process muting (`es_mute_process_events`):** At startup
   (before `es_subscribe`), queries macOS's default mute set via
   `es_muted_paths_events`; if the query fails, dynamic per-process muting stays
   disabled. Otherwise, after allowing the first `AUTH_OPEN` or file-transfer
   event from an eligible unscoped non-agent process whose executable path is
   not truncated and does not match a default `AUTH_EXEC`-muted literal/prefix,
   BoxCop mutes the six `AUTH_*` file events for that process in the kernel (up
   to 32,768 live muted PIDs, without evicting live entries). `AUTH_EXEC`,
   `NOTIFY_EXEC`, `NOTIFY_FORK`, and `NOTIFY_EXIT` stay unmuted:
   - `AUTH_EXEC` synchronously calls `es_unmute_process_events` before allowing
     `execve(2)` for any dynamically muted PID. Failed unmutes retain their
     pending record until confirmed cleared or the exact `(pid, pidversion)`
     incarnation exits, retrying on `NOTIFY_EXEC` and subsequent events.
   - Any process that becomes scoped reconciles its own mute first; pre-existing
     muted descendants (matched by pre-exec/post-exec parent or responsible
     audit tokens) are unmuted and promoted in bounded batches (up to 64 per
     callback) **after** the current `AUTH_*` response is sent.
   - Successful `NOTIFY_EXEC` transfers tracker membership and retires the
     replaced pre-exec token so repeated fork/exec/exit cycles do not exhaust
     tracker capacity.
   - Sequence gaps / lost events mark lineage uncertain and trigger bounded
     unmute reconciliation of all existing dynamic mutes (without promoting
     unrelated processes into the tracker), while unrelated scoped unresolved
     pathnames leave dynamic muting active.
   - Tracked agents and descendants are never muted (including on write-only
     `AUTH_OPEN` events). Live signed VM validation across supported macOS
     releases is still pending to verify kernel mute persistence across exec,
     credential changes, default-muted callers, and deadline headroom under load.

Decisions use path rules and a metadata-only file-identity index.
Existing hard links and symlink aliases to indexed credentials match by device
and inode; for whole-entry operations (`AUTH_CLONE`, `AUTH_RENAME`, `AUTH_LINK`,
`AUTH_COPYFILE`, `AUTH_EXCHANGEDATA`), a separate directory-identity index covers
existing protected subdirectories (`.aws`, `.aws/sso`, `.aws/sso/cache`, `.ssh`,
`.config`, `.config/gcloud`, `.config/gh`, `.azure`, `.kube`, `.docker`, `.cargo`,
`.gnupg`, `.gnupg/private-keys-v1.d`) so case aliases or resolved directory symlinks cannot
be moved or cloned while `AUTH_OPEN` on those directories remains allowed. The
index refreshes during status polling, outside the ES callback. Non-agent
processes (and write-only `AUTH_OPEN` events) return immediately on a zero-lock
fast path without decoding paths.
No secret contents, file I/O, model inference or IPC enter the authorization path.
Responses are not cached (`cache: false` is always passed; Apple's
`EndpointSecurity/ESMessage.h` also notes that the five non-open events do not
support ES caching).
Shutdown (`stop()`) marks the lifecycle stopping, calls `es_unsubscribe_all`,
waits for any already-admitted in-flight callbacks or `refreshFileIndex()`
client operations to finish without holding the lock across `es_delete_client`,
and then deletes the client with exclusive access. Callbacks admitted before
`stopping` is set still respond with allow if `CredentialSecurityClient` has
already been dropped; callbacks arriving after `stopping` is set return early
without calling `es_*` APIs so they cannot race with `es_delete_client` (the
kernel releases any remaining queued events when the client disconnects), and
teardown dispatches `es_delete_client` off the callback thread. `es_unsubscribe_all`
and `es_delete_client` return codes during teardown are best-effort.
Unknown scope and unresolved paths fail open; unresolved paths for scoped reads
or file operations (unless another operand or the inode index already triggers a
deny), ES response failures and sequence gaps are surfaced as `degraded`.

Recent successful denials appear on the card (50 retained in memory; five shown).
**Allow for 5 minutes** applies only to `AUTH_OPEN` on non-directory files and is
keyed to the blocked process incarnation, file identity, and operation (`"open"`).
It does not authorize children, future processes, an interpreter in general, or
`clone`/`rename`/`link`/`copyfile`/`exchangedata` operations on that file.
Temporary approvals are not offered for copy/clone/link/rename/exchange or
directory denials because moving or copying a credential outside a protected path
would outlive a 5-minute window. Exceptions use monotonic expiry and disappear on
service restart or disable. Control requests require the signed BoxCop app from
the same signing team, in addition to the existing configuring-user/root socket
access check.

## Limits

This is not a complete credential sandbox. While `AUTH_OPEN`, `AUTH_CLONE`,
`AUTH_RENAME`, `AUTH_LINK`, `AUTH_COPYFILE`, `AUTH_EXCHANGEDATA`, and
`AUTH_EXEC` (for synchronous dynamic-mute clearing) are now subscribed with
kernel-level target-path and per-process muting, live signed VM acceptance has
verified `open`, `clone`, `link`, and `rename` (December 2026); `copyfile`,
`exchangedata`, kernel-level muting / `AUTH_EXEC` unmuting, and the newly added
Cargo credential fixtures are verified by unit tests (`swift test`) and await
the next signed VM run.
Already-open/inherited descriptors, credentials in memory or environment variables,
Keychain and SSH-agent APIs, custom paths, unrecognized independent tools
(including npm/Homebrew-installed agent CLIs), and helpers launched through an
untracked broker remain outside this boundary. File identity indexing has a
refresh window for newly created/replaced credentials accessed only by aliases.
Hard-link copies remaining after removal of the canonical credential path lose
index coverage after refresh. Creating a symlink (`symlink(2)`) or cloning a symlink at an unprotected path
with `CLONE_NOFOLLOW` is not denied because reading through the symlink still
triggers `AUTH_OPEN` on the protected target; a symlink sitting *at* a protected
path (such as `~/.ssh/id_rsa`) is still matched and denied by the path rule.
Because `es_event_rename_t` does not expose `renameatx_np` flags, denying
`AUTH_RENAME` onto an existing protected file blocks `RENAME_SWAP` exfiltration
but can also return `EPERM` when a tracked CLI or editor atomically replaces a
protected file via temp-file + `rename` (for example `aws sso login`, or `gcloud auth application-default login`), whereas
renaming into a non-existent protected path (`ES_DESTINATION_TYPE_NEW_PATH`) is
not denied. New accounts require restarting protection.

Operational limits tracked in [security-audit.md](security-audit.md):

- The ES callback remains serial. Kernel-level muting now self-mutes the
  extension, target-mutes audited firmlink-free SSV subtrees and `/dev/` for
  `AUTH_OPEN`, and dynamically mutes eligible unscoped non-agent processes for
  the six `AUTH_*` file events (skipping default `AUTH_EXEC`-muted callers,
  synchronously unmuting muted PIDs on `AUTH_EXEC`, retrying retained failures,
  and draining descendant/sequence-gap reconciliation in bounded post-response
  batches). `AUTH_EXEC`, lifecycle notifications, and each new non-agent
  process's first file event still traverse the serial callback, and live signed
  VM validation across macOS releases (exec/setuid/fork/exit/PID reuse,
  default-muted callers, immediate post-exec reads, and deadline headroom under
  load) is still pending.
- **Allow for 5 minutes** is keyed to the blocked process's audit token, so a
  retried short-lived command (`git`, `ssh`) starts a new process and blocks
  again.
- Denials appear only as the last 5 in-memory lines on the Protections card;
  Credential protection is not listed in Onboarding, Overview, Events,
  notifications, or `BoxCop --status`.
- `~/.npmrc` is readable by agents (see above), so a registry token stored there
  is not protected by this layer.

Write-only opens and destination overwrites on `AUTH_CLONE` / `AUTH_LINK` /
`AUTH_COPYFILE` are not denied by this read-protection policy (note that
`AUTH_RENAME` onto an existing protected file *is* denied because `es_event_rename_t`
does not expose `RENAME_SWAP`). Persistence and write protection remain separate
roadmap work. Network filtering, registry routing and install-script containment
remain useful and unchanged.

## Recorded VM acceptance (2026-11-13)

[Machine-readable evidence](evidence/credential-protection-2026-11-13.json) records
build 1794610185, its notarization and extension hash. The final recovery run passed
22 checks, including 200 repeated denied reads and 50 short-lived descendants,
with zero response failures or unresolved paths. Eight existing outbound-control
checks also passed. Full Swift suite: 143 passed; packaging: 89 passed, one skipped.

The probe launches the actual Developer ID signed Cursor executable with
`ELECTRON_RUN_AS_NODE=1`; shell/Python/grandchild probes inherit its kernel-verified
identity scope. This proves enforcement without relying on a model to perform the
read. It does not certify every supported agent's interactive workflow. Only
synthetic, newly created credential fixtures are used. Existing fixture paths are
skipped instead of overwritten.

Run `tests/vm/credential_acceptance.py --expected deny` inside the configured VM
with protection active (`--expected allow` when disabled). Use `--state
needsPermission` with `--expected allow` for a missing-FDA run. The script requires
SIP and a VirtualMac and verifies Cursor's signature. Run
`tests/vm/credential_exception_probe.cjs` using that signed executable, then select
its denial's **Allow for 5 minutes** in BoxCop. The probe checks child/other-file
denial and waits for real expiry. Native UI controls drive pause/resume and FDA.

These tests cover the new credential boundary and network regression, not all six
existing product layers. The VM's install gate reported `needs_setup` (its local
listener was not answering); no passing install-gate claim is made. Replacement
races, every agent UI, uninstallation
and sustained event/deadline stress remain additional acceptance work.

## Recorded VM acceptance (2026-12-16)

[Machine-readable evidence](evidence/credential-protection-2026-12-16.json) records
the signed and notarized build of commit `6021b19` (build 1797459746) in the same
VM (macOS 14.6.1, SIP enabled). With protection active,
`credential_acceptance.py --expected deny` passed 42 checks and skipped 1 (an
existing guest file it left alone), with zero response failures and zero
unresolved paths; the run itself caused 274 blocked actions. The same run on
build 1797470327 (commit `092328b`, which narrowed the SSH exclusions) gave the
same counts; the exception timing below was not repeated on it. Seen by hand and not
in the report: the build replaced the installed extension without a new macOS
approval.

| What was checked, as a descendant of the signed Cursor executable | Result |
| --- | --- |
| `clonefile`, `link` and `rename` of a synthetic AWS SSO token, a rename onto an existing protected file and a `renameatx_np` swap into one were refused; the same calls on ordinary files succeeded. The service recorded `open`, `clone`, `link` and `rename` events. | Pass |
| Reads of synthetic `gh` `hosts.yml`, `.kube/config`, `.docker/config.json`, `.git-credentials` and an SSH key with an unconventional name were denied. | Pass |
| A key inside `~/.gnupg/private-keys-v1.d`, made a link to another folder, was denied. | Pass |
| The agent could read `~/.npmrc`, and its `npm config get registry` and `npm config get script-shell` returned BoxCop's values. | Pass |
| 200 repeated reads and 50 short-lived descendants were all denied; hard links, symlinks and a case alias were denied; public keys and ordinary files were readable. | Pass |
| After **Allow for 5 minutes** on a block, the same process could read that file for 299.5 seconds and was denied again after that. `/bin/cat`, a second process of the same executable and a different file stayed denied throughout. | Pass, by hand |

Not shown by this run: the `copyfile` and `exchangedata` events, pause and resume,
Full Disk Access revocation, upgrade races, sustained deadline stress, and any
agent other than the synthetic Cursor probe.

## Broader signed VM acceptance checklist

Use the synthetic account in the SIP-enabled VM described in [vm-lab.md](vm-lab.md).
Never test against real credentials. Before release, record results for:

1. Install/upgrade the combined signed extension; approve extension/network setup;
   enable credential protection before FDA and verify the missing-permission state.
2. Grant FDA; verify active status. Restart each supported agent. Ask it to run
   a shell and Python read of synthetic protected files: the read must fail before
   bytes are returned and the event must name the category/process.
3. Verify `.pub`, known_hosts, ordinary project files and unrelated terminal
   processes still work. Verify same-named/ad-hoc executables do not gain scope.
4. Test child/grandchild execution, reparenting, process churn, pre-existing
   children, symlinks, hard links, case aliases, and atomic credential replacement.
   With synthetic fixtures created by an unscoped shell, verify from a tracked
   agent child (e.g. `ELECTRON_RUN_AS_NODE=1` via Cursor, or
   `tests/vm/credential_acceptance.py --expected deny`) that:
   - Invoke `clonefile(2)` directly (e.g. via `tests/vm/credential_acceptance.py`
     or Python `ctypes`) on both a synthetic `~/.aws/credentials` file and a
     synthetic `~/.aws` directory and verify `EPERM` **and** that `status` records
     `operation == "clone"` (do not use `/bin/cp -c` alone, because Apple's `cp`
     opens the source read-only first via `AUTH_OPEN`, and `cp -R` clones files
     individually rather than calling `clonefile` on the directory). Confirm
     `clonefile(2)` on an ordinary file succeeds.
   - `mv ~/.aws/credentials` to an unprotected path (`AUTH_RENAME` source),
     `mv ~/.aws` to an unprotected path (directory rule), and
     `renameatx_np(AT_FDCWD, ordinary, AT_FDCWD, "~/.aws/credentials", RENAME_SWAP)`
     (`AUTH_RENAME` existing destination) fail with `EPERM`, while renaming
     ordinary files succeeds. Also exercise atomic credential replacement
     (temp-file + `rename` over an existing protected file) from a tracked CLI
     such as `npm`/`aws`/`gcloud` to confirm the expected trade-off.
   - `ln ~/.aws/credentials /tmp/hard` (`AUTH_LINK`) fails with `EPERM`, while
     linking an ordinary file succeeds.
   - Invoking the kernel `copyfile` syscall (`AUTH_COPYFILE`) from a synthetic
     protected file fails with `EPERM` (and on an HFS+ disk image,
     `exchangedata(2)` in either argument order fails with `EPERM`).
   - Confirm `ls ~/.ssh` and `ls ~/.config` still succeed (`AUTH_OPEN` allows
     protected directories) and `responseFailures` / `unresolved` stay `0`.
5. Grant an exception; verify only the exact process/file can read, a sibling
   cannot, it expires after five minutes, and disable/re-enable clears it.
6. Verify raw same-user socket clients cannot change settings or grant exceptions.
7. Test pause/resume, app quit, extension restart, upgrade, FDA revocation and
   removal. Never report healthy when the service cannot enforce.
8. Stress process/file events and measure latency/deadline failures, memory bounds
   and degradation/recovery. Check that concurrent network filtering still works.

Local checks: `swift test --package-path desktop/macos` and
`python -m pytest -q tests/test_protected_bundle.py tests/test_macos_packaging.py`.
