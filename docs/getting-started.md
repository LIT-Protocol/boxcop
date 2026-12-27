# Getting started with BoxCop

BoxCop is a Mac app that checks what AI agents install, contains what they run,
and watches what leaves your Mac. It runs locally. There is no account and
nothing is uploaded.

BoxCop is a limited beta. It needs an Apple silicon Mac running macOS 14 or
later.

## Install

Install with [Homebrew](https://github.com/LIT-Protocol/homebrew-tap):

```sh
brew install --cask lit-protocol/tap/boxcop
```

Or open `BoxCop.dmg` and drag BoxCop to Applications. Open it from `/Applications`: BoxCop
asks to be moved when it is started from anywhere else, because the network extension refers to `/Applications/BoxCop.app`.

BoxCop lives in the menu bar. Its icon shows the overall state, and **Open
BoxCop** in its menu opens the main window.

## First launch

Setup is one screen. It lists the four main layers and optional
**Skill protection**, with a switch and one sentence for each. The install gate, containment and machine health are selected to begin
with, and outbound control too in a signed release build. Choose the layers you
want and click **Turn on protection**. Anything macOS still needs from you then
appears on Overview under "Needs you".

Optional **Credential protection (experimental beta)** is off by default and can
be enabled under **Protections** in signed release builds (it is not included in
onboarding, Overview, Events, or `BoxCop --status`). It uses Apple's Endpoint
Security framework (`AUTH_OPEN`, `AUTH_CLONE`, `AUTH_RENAME`, `AUTH_LINK`,
`AUTH_COPYFILE`, and `AUTH_EXCHANGEDATA`) to deny four recognized signed agent
binaries and their descendants from reading, copying, cloning, linking, or
renaming common local credential files, and requires Full Disk Access for
**BoxCop Network Filter** plus an agent restart.

Some layers need something from you or from macOS:

| Layer | What turning it on does | What you are asked for |
| --- | --- | --- |
| Install gate | Starts a local registry check and routes npm and pnpm through it by adding a marked block to `~/.npmrc` | Nothing |
| Containment | Routes npm install scripts through BoxCop's sandbox wrapper, with another marked line in `~/.npmrc` | Nothing |
| Outbound control | Installs a network extension that records new connections and blocks listed hosts | Approve the extension in System Settings, then allow the network filter. Signed builds only. |
| Credential protection *(experimental, off by default)* | Uses Endpoint Security (`AUTH_OPEN` plus `AUTH_CLONE`/`AUTH_RENAME`/`AUTH_LINK`/`AUTH_COPYFILE`/`AUTH_EXCHANGEDATA`) in the same extension to deny reads and file copies/links/renames of SSH/AWS/gcloud/registry credentials by four recognized signed agents | Enable under **Protections**, grant Full Disk Access to **BoxCop Network Filter**, and restart agents. Signed builds only; see [credential-protection.md](credential-protection.md) for current limits. |
| Skill protection *(off by default)* | Checks installed skills and moves confirmed malware into a private quarantine | Choose any additional project folders under **Protections**. Home skill folders are included. |
| Machine health | Scans installed software for reviewed findings | Nothing |

You can change any of this later under Protections.

## The app

- **Overview** shows one word for the whole Mac and one line per layer. "Protected"
  appears only when the install gate, containment and outbound control
  are all enforcing. Otherwise it says "Partly protected", "Not protected"
  or "Paused" and what is missing. Anything macOS or BoxCop still needs from you
  is listed here under "Needs you".
- **Events** is one list, newest first, of what BoxCop blocked and found: package
  installs, install script connections, connections to listed hosts and software findings. Each entry is marked "Blocked" or "Finding" and
  says what happened and why in plain language. A blocked install of a release
  that is reported as malware but not confirmed has **Allow this release**.
- **Protections** has a switch for each layer and its current state. A layer is
  "On" only while it is enforcing right now. Otherwise it is "Off", "Needs setup"
  or "Unavailable", with the exact missing step, and **Fix** when BoxCop can
  repair it. Each layer's own controls are here too: the destinations you have
  allowed for install scripts, the threat blocking switch and today's connections
  by app, and the releases you have allowed through the install gate.
- **Health** shows skill reviews and quarantine when enabled. It lists software findings and, where BoxCop supports it, a guided
  update.
- **Settings** has start at login, notifications, updates when the build has an
  update feed, pause and resume, and removal of BoxCop's integrations. It also
  lists, in plain words, what BoxCop does not do.

## Test each layer

The install gate and outbound control have a **Test** button that
shows a harmless check and what to expect.

| Layer | Test | Expected |
| --- | --- | --- |
| Install gate | `npm install boxcop-test-malware` | npm fails with the BoxCop error `BOXCOP_KNOWN_MALWARE` and the block appears in Events. `boxcop-test-malware` is a name BoxCop always blocks. Nothing is downloaded. |
| Outbound control | Open any website | The app that made the connection appears in today's connections. BoxCop does not give you a listed host to try, because connecting to a real malware host is not a safe test. When an app tries one, the connection is dropped and Events shows the app, the process and its signing identity. |

The other layers show their own results:

| Layer | What to look for |
| --- | --- |
| Containment | Install an npm package whose install script downloads something. If the host is not on the allowlist, the install finishes, the connection is refused, and Events names the package and host. |
| Skill protection | **Health → Agent skills** shows the last check and list in use. Choose **Check skills** to run another local check. See [Skill protection](skill-security.md) for a folder list and recovery instructions. |
| Machine health | Health shows when the last check finished and what it found. |

## Check from the command line

```sh
/Applications/BoxCop.app/Contents/MacOS/BoxCop --status
```

```text
BoxCop: Partly protected
[x] Install gate: on. Feed dated 2026-12-08.
[x] Containment: on. npm install scripts run sandboxed.
[ ] Outbound control: needs setup. Approve BoxCop in System Settings, under Login Items & Extensions, Network Extensions.
[ ] Skill protection: off. Turn on Skill protection to check installed skills while BoxCop is open.
[x] Machine health: on. No findings need your attention.
```

`--status` only reads. It exits 0 when at least one enforcing layer is on, and 1
otherwise. `--status --json` prints the same information as
`boxcop.status.v1` JSON for scripts. The install gate and containment are "on"
only while BoxCop is running, because their local listeners live in the app's
engine. Skill protection status requires a running app and a recent local check.

## What BoxCop keeps on your Mac

Most app data is under `~/Library/Application Support/BoxCop/`, readable only by
you, except the network extension's history, which is under
`/Library/Application Support/BoxCopNetwork.noindex/`.

- On upgrades, the decision audit from earlier agent hooks. It holds the agent, the kind of action and
  the rule that matched. Denied shell commands include a local review copy with recognized sensitive details removed.
- Logs of blocked packages and blocked connections, with package names and
  hostnames only, and the list of releases and destinations you have allowed.
- Connection history from the network extension, encrypted, with process and
  destination details. It can include command-line arguments and URLs.
- The software inventory result.
- The signed skill list, local text-check cache and quarantined skills in
  `skill-protection/`. Project selections and reviewed IDs are in app preferences.

BoxCop sends nothing about you anywhere. Its own network requests are the signed
malware lists, update checks when the build has an update
feed, and the package downloads you asked for, which pass through the local
registry check.

## Pause

Pause, in the menu bar menu or under **Pause protection** in Settings, turns off
package checks, containment, skill checks, threat blocking and credential protection until you
resume. While paused, the app says "Paused".

If you quit BoxCop without pausing, the routing in `~/.npmrc` stays. npm installs
then fail, and contained install scripts have no network, until BoxCop is open
again. This is deliberate: the protection does not silently step aside. The network
extension keeps working while BoxCop is closed.

## Remove

1. In Settings, under **Remove BoxCop's integrations**, choose **Remove**. This
   removes the agent hooks, the package and script routing in `~/.npmrc`, and the
   network filter, so agents and npm go back to how they were. The app tells you
   when it is safe to delete. Your event history and settings stay on the Mac.
   Skill checks stop. Review **Health → Agent skills** before deleting any data.
   Quarantined skills stay in the data folder until restored.
2. Quit BoxCop and move it from Applications to the Trash. macOS removes the
   network extension with the app.
3. To delete BoxCop's data as well, remove
   `~/Library/Application Support/BoxCop`. The network history under
   `/Library/Application Support/BoxCopNetwork.noindex` needs an administrator
   to remove.

If you deleted the app first, undo its changes by hand: remove the two marked
BoxCop blocks from `~/.npmrc`, and remove the BoxCop entries from
`~/.claude/settings.json`, `~/.codex/hooks.json` and `~/.cursor/hooks.json`.

## Limits

BoxCop reduces risk. It does not make an agent safe to trust with everything.

- The install gate blocks releases that are already listed as malicious, whether
  confirmed or only reported. A new malicious release is allowed until a source
  lists it, and a reported release that is harmless stays blocked until you allow
  it.
- An agent can use a newly installed skill before BoxCop checks it.
- Containment is automatic only for npm install scripts.
- Outbound control blocks by hostname reputation. It does not inspect what is
  sent.
- Credential protection does not cover environment variables, Keychain/`ssh-agent`
  APIs, or inherited file descriptors; the newly added copy/link/rename events
  still await signed VM acceptance alongside `AUTH_OPEN`.

Each layer's limits are listed in [layers.md](layers.md), and the full boundary
analysis is in [threat-model.md](threat-model.md).
