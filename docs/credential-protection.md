# Credential protection (beta implementation)

BoxCop's combined network/Endpoint Security extension can deny read opens of
selected credentials by recognized signed agents and tracked descendants, and
(since December 2026) deny those processes cloning, renaming, hard-linking,
kernel-copying or exchanging the same files. Read-open denial passed signed,
notarized VM enforcement tests on macOS 14.6.1 with SIP enabled (November 2026).
The December 2026 changes (the copy/link events, the wider credential list and
the per-executable exception) passed the same kind of run on 2026-12-16, except
the copyfile event, which could not be produced. Existing installed builds do not
gain any of this automatically. See the recorded scope below.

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

Protected defaults across discovered account homes (paths relative to each home):

- SSH private keys: every regular file directly in `.ssh/` except `config*`
  (`config`, and `config.local`-style include files), `known_hosts*`,
  `authorized_keys*` and `*.pub`. Sockets (ControlMaster) and subdirectories
  are not keys; the file type comes from the `stat` ES attaches to the event, so
  no file I/O happens in the callback. Keys stored in subdirectories of `.ssh/`
  (for example `.ssh/keys/work`) are not covered.
- AWS: `.aws/credentials`, `.aws/sso/cache/*.json`.
- Google Cloud: `.config/gcloud/application_default_credentials.json`,
  `credentials.db`, `access_tokens.db`, and everything under `legacy_credentials/`.
- Azure CLI: `.azure/msal_token_cache.json` (and `.bin`),
  `service_principal_entries.json` (and `.bin`), legacy `accessTokens.json`.
- GitHub CLI `.config/gh/hosts.yml`, `.git-credentials`, `.docker/config.json`,
  `.kube/config`.
- GnuPG secret keys: everything under `.gnupg/private-keys-v1.d/`, and legacy
  `.gnupg/secring.gpg`.
- Home-level `.pypirc`, `.netrc`.

This covers the same tools as the read-deny list of `boxcop-engine --contain`,
but file by file: `--contain` hides whole folders (`.ssh`, `.aws`, `.gnupg`,
`.config/gcloud`, `.azure`, `.kube`, `.config/gh`), while this layer leaves
non-secret files in them (`.aws/config`, `.kube/cache`, `.gnupg/pubring.kbx`,
`.ssh/known_hosts`) readable so agent-run tools keep working. Two items are
deliberately left out:

- **`~/.npmrc` is not protected.** When npm cannot read its user config it exits
  successfully and silently falls back to `registry.npmjs.org` with
  `script-shell` unset (verified with npm 11.20). BoxCop's install gate and
  install-script containment are both configured in `~/.npmrc`, so denying it
  turned those two layers off for exactly the processes this layer targets. An
  npm token stored in `~/.npmrc` is therefore readable by agents and is **not**
  covered by credential protection.
- **`~/Library/Keychains` is not protected.** In-process keychain readers such as
  `git-credential-osxkeychain` descend from agents and would break. Keychain items
  are guarded by macOS's own keychain access controls, not by this layer.

Decisions use path rules and a metadata-only file-identity index. Existing hard
links and symlink aliases to indexed credentials match by device and inode. The
index refreshes during status polling, outside the ES callback. No secret
contents, file I/O, model inference or IPC enter the authorization path.
Responses are not cached. Unknown scope and unresolved paths fail open; unresolved
paths for scoped processes, ES response failures and sequence gaps are surfaced.
The decision logic is a pure function (`CredentialAuthorizer` in BoxCopCore);
the ES callback only translates events into it and answers ES.

### Copy, move and link operations

Besides `AUTH_OPEN`, the client subscribes to `AUTH_CLONE`, `AUTH_RENAME`,
`AUTH_LINK`, `AUTH_EXCHANGEDATA` and `AUTH_COPYFILE`. All five exist since macOS
12 or earlier, so they need no availability check on the macOS 14 deployment
target. For a tracked agent/installer process:

| Event | Evaluated file(s) | Denied when |
| --- | --- | --- |
| `clonefile` (`AUTH_CLONE`) | source | source is a protected file, or a folder holding credentials |
| `rename`/`renamex_np` (`AUTH_RENAME`) | source (the moved item) | source is a protected file, or a folder holding credentials |
| `link` (`AUTH_LINK`) | source | source is a protected file |
| `copyfile(2)` syscall (`AUTH_COPYFILE`) | source | source is a protected file, or a folder holding credentials |
| `exchangedata` (`AUTH_EXCHANGEDATA`) | both files | either side is protected |

"A folder holding credentials" is a home directory, any ancestor of one (such
as `/Users`), or one of `.ssh`, `.aws`, `.aws/sso`, `.aws/sso/cache`, `.config`,
`.config/gcloud`, `.config/gcloud/legacy_credentials` (and its account folders),
`.config/gh`, `.azure`, `.kube`, `.docker`, `.gnupg`,
`.gnupg/private-keys-v1.d`. So `mv ~/.ssh /tmp/x` and `cp -c ~/.ssh/id_rsa /tmp/x`
are refused; listing `~/.ssh` and opening `known_hosts` are not. Destinations are
not evaluated: renaming or cloning something *over* a credential destroys it but
does not expose it, and write protection is separate work. Indexed hard links and
symlink aliases are matched by identity for these events too. Unscoped processes
take the same lock-free fast path as unscoped opens, and every AUTH event is
answered on every path (including while the client is being torn down), with
`es_respond_flags_result` for `AUTH_OPEN` and `es_respond_auth_result` for the
others. Denials appear in the same list as read denials ("Blocked cp from cloning
SSH private key.").

Recent successful denials appear on the card (50 retained in memory; five shown).
**Allow for 5 minutes** lets the same executable perform the same operation on
the same file identity, when run by any process in a tracked agent tree, until
five minutes pass. A retried `git`, `ssh` or `gh` is a new process and is
covered. A different program, a different file or a different operation (for
example hard-linking a file whose read was approved) is still denied, and
processes outside agent trees are never denied in the first place. The executable
is identified from kernel-supplied ES metadata, in this order:

1. valid, non-ad-hoc signature with a team ID: team ID plus signing ID (survives
   updates of the same signed product; another publisher cannot claim it);
2. valid Apple platform binary (`/usr/bin/ssh`, `/usr/bin/git`): its signing ID;
3. any other valid signature, typically ad-hoc (Homebrew bottles): the code
   directory hash, which pins the exact binary;
4. unsigned or invalid code: executable path plus the executable file's device
   and inode (weakest: whoever can rewrite that file in place inherits the
   exception).

The exception is executable-wide inside agent trees: approving a block by an
interpreter or general tool (`python3`, `node`, `cat`) lets any script that
interpreter runs for an agent do the same thing to that file for five minutes.
Check the program name before approving. Exceptions use monotonic expiry and
disappear on service restart or disable. Control requests require the signed
BoxCop app from the same signing team, in addition to the existing
configuring-user/root socket access check.

## Limits

This is not a complete credential sandbox. Already-open/inherited
descriptors, copies made by other means (APFS snapshots, backups, an untracked
process copying the file),  credentials in memory or environment variables, Keychain and
SSH-agent APIs, custom paths, unrecognized independent tools (including
npm/Homebrew-installed agent CLIs), and helpers launched through an untracked
broker remain outside this boundary. File identity indexing has a refresh window
for newly created/replaced credentials accessed only by aliases. Hard-link
copies remaining after removal of the canonical credential path lose index
coverage after refresh. New accounts require restarting protection.

Operational limits tracked in [security-audit.md](security-audit.md):

- The ES client subscribes globally to `AUTH_OPEN` and the five copy/link
  events without kernel path/process muting or response caching (unscoped
  processes and write-only opens take a zero-lock fast path, but every such
  event still traverses the serial callback). Caching an allow is unsafe here:
  ES cache keys cover the executable and file, not the process tree, so a cached
  allow for an unscoped `cat` would also let an agent-run `cat` through. Process
  muting would have to track scope changes at fork/exec without missing an
  agent's child. Target-path muting of the read-only system volume is the most
  plausible safe reduction but has not been validated, so none is applied.
- Denials appear only as the last 5 in-memory lines on the Protections card;
  Credential protection is not listed in Onboarding, Overview, Events,
  notifications, or `BoxCop --status`.
- GnuPG: if `gpg-agent` is first started from an agent's tree (for example by an
  agent-run `git commit -S`), it is a tracked descendant for its whole lifetime,
  and its reads of `private-keys-v1.d` are denied for every later signing or
  decryption, including the user's own, until it exits (`gpgconf --kill
  gpg-agent`). Agent-run key generation also fails, because gpg renames a
  temporary file inside `private-keys-v1.d`.
- Tracked agents can no longer read their own CLI logins (`gh`, `docker`,
  `kubectl`, `az`, `gcloud`, git's `store` helper). Use **Allow for 5 minutes**,
  or run those commands outside the agent.

Write-only opens are not denied by this read-protection policy. Persistence and
write protection remain separate roadmap work. Because `~/.npmrc` is no longer
denied, agent-run npm keeps BoxCop's registry routing (install gate) and
`script-shell` (install-script containment).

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
races, every agent UI, uninstallation and sustained event/deadline stress remain
additional acceptance work.

## Recorded VM acceptance (2026-12-16)

[Machine-readable evidence](evidence/credential-protection-2026-12-16.json) records
the signed and notarized build of commit `2e64c86` (build 1797458269) in the same
VM (macOS 14.6.1, SIP enabled). With protection active,
`credential_acceptance.py --expected deny` passed 45 checks and skipped 4, with
zero response failures and zero unresolved paths; the run itself caused 288 blocked
actions. Seen by hand and not in the report: the build replaced the installed
extension without a new macOS approval.

| What changed in December | What was checked, as a descendant of the signed Cursor executable | Result |
| --- | --- | --- |
| Copy and link events | `cp -c`, `mv`, `ln`, `cp`, and direct `clonefile` and `exchangedata` calls on a synthetic AWS SSO token each failed with "Operation not permitted", left the source in place and copied nothing. `mv` and `cp -cR` of the Google Cloud `legacy_credentials` folder failed the same way. `cp -c`, `mv`, `ln`, `cp` and `clonefile` on an ordinary file succeeded (`exchangedata` is unsupported for an ordinary file on this file system, so it has no control), and an unrelated process could link and rename the token. The service reported the blocks as `rename`, `link`, `clone`, `exchangedata` and `open`. | Pass |
| Wider credential list | Reads of synthetic `gh` `hosts.yml`, `.kube/config`, `.docker/config.json`, `.git-credentials` and an SSH key with an unconventional name were denied. | Pass |
| Credential folder that is a link | A key inside `~/.gnupg/private-keys-v1.d`, made a link to another folder, was denied. | Pass |
| `~/.npmrc` no longer denied | The agent could read `~/.npmrc`, and its `npm config get registry` and `npm config get script-shell` returned BoxCop's values. | Pass |
| Per-executable exception | After **Allow for 5 minutes** on a block, the same Cursor process and a second Cursor process could read that file; `/bin/cat` and a different file stayed denied; the read was allowed for 299.6 seconds and denied again after that. | Pass, by hand |
| copyfile event | The raw `copyfile` system call returns `EINVAL` for any file on this macOS and file system, so the event was never produced. | Not shown |

One defect was seen, once. On an earlier build of this branch the same day
(`e256ca7`), the first approval after install showed "The extension did not
answer." in the app although the exception took effect; a second approval was
answered normally, and so was the first approval on the build recorded here. The
extension checks the app's signature before a change and the app stops waiting
after two seconds, which is the likely cause; it was not confirmed.

Still not covered: pause and resume, Full Disk Access revocation, upgrade races,
sustained deadline stress, and any agent other than the synthetic Cursor probe.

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
5. Grant an exception; verify a new process of the same executable can read the
   same file, a different executable and a different file cannot, it expires
   after five minutes, and disable/re-enable clears it.
6. Verify raw same-user socket clients cannot change settings or grant exceptions.
7. Test pause/resume, app quit, extension restart, upgrade, FDA revocation and
   removal. Never report healthy when the service cannot enforce.
8. Stress process/file events and measure latency/deadline failures, memory bounds
   and degradation/recovery. Check that concurrent network filtering still works.

9. Copy/link events, as a tracked agent descendant against synthetic fixtures:
   `cp -c` (clonefile) of a protected file and of `~/.ssh` to `/tmp`;
   `mv ~/.ssh/<key> /tmp/x` and `mv ~/.ssh /tmp/x`; `ln ~/.ssh/<key> /tmp/x`;
   an `exchangedata`/`copyfile(2)` call from a small test binary. Each must fail
   with `EPERM`, leave the source in place, and appear on the card with the right
   verb. Repeat each with an ordinary file (must succeed) and from an unrelated
   Terminal (must succeed). Confirm zero response failures afterwards.
10. Agent-run `npm config get registry` and `npm config get script-shell` must
    show BoxCop's values with protection on.

Local checks: `swift test --package-path desktop/macos` and
`python -m pytest -q tests/test_protected_bundle.py tests/test_macos_packaging.py`.
