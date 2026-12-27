# Skill protection

Turn on **Skill protection** during setup or in **Protections**. It starts off.
It works independently of the package install gate, with no agent hooks,
configuration edits, system extension or changes to how you install skills.

**An agent can load or run a skill before BoxCop checks it.** This layer looks
for files on disk after installation. If BoxCop finds malware, stop using the
affected agent, review the finding and restart the agent to clear instructions
already in memory. Moving files cannot undo a command or recover exposed secrets.

## What gets checked

BoxCop looks in the following folders under your home directory and under
each project root you select with **Protections → Skill protection → Add project**.

- `.agents/skills`
- `.claude/skills`
- `.codex/skills`
- `.cursor/skills`

Choose up to 32 project roots. Selecting a parent folder does not search all
the projects underneath it. A skill is a direct child directory containing a
regular `SKILL.md`. BoxCop reads the bundle recursively, including scripts and
nested helpers in `node_modules`. Normal same-name links from an agent to
the shared `.agents/skills` copy are counted once. A relative link such as
an npm command in `.bin` is covered when its target was checked separately
inside the skill. BoxCop never follows links to discover more files.

Checks run at startup, on enable or resume, after macOS reports folder changes
and roughly every five minutes while the app runs. BoxCop groups repeated file
events within five seconds and checks again after the last change. Events can
arrive late or be lost. **Health → Check skills** requests a local check.
Pausing, quitting or turning the layer off stops monitoring and feed checks.

## Decisions and recovery

- **Confirmed malware** requires a whole-file SHA-256 match against the reviewed
  list. BoxCop checks the bytes again and moves the containing skill to private
  storage. New confirmed matches share one notification per check when
  notifications are allowed. If the move fails, Health says the skill is still
  installed. Stop the agent and remove the affected copy before using it again.
- **Review** covers an exact listed source in a local lockfile or a suspicious
  text pattern. Examples include requests to run a helper on installation,
  packed code with dynamic execution, concealed actions, instructions to ignore
  safeguards, credential access alongside network tools and download-and-run
  patterns. These appear quietly in Health and Events. Inspect the folder in
  Finder, choose **Quarantine**, or **Mark reviewed** to dismiss the reminder
  for that installation and rule. Changed content, a new rule or a confirmed
  match can bring it back. **Mark all as reviewed** dismisses all current
  suggestions with verifiable file lists. It cannot hide confirmed matches.
  **Reviewed skills → Review again** undoes dismissal.
- **Quarantined** items stay in Health across launches, even with protection
  off. **Restore** checks the original location, receipt and inspected contents
  and refuses to replace an existing file or directory. Select the original
  project again if needed. Restore consults the current list, even if the
  original finding was only a suggestion. Restoring a current confirmed match
  requires turning protection off and accepting a warning. Resuming checks
  can quarantine it again.

If files changed or BoxCop could not enumerate the whole folder, automatic
restore is unavailable. **Show in Finder** selects that exact folder in
quarantine for inspection or recovery of individual files. Keep unknown files
isolated. Ordinary Finder changes to `.DS_Store` do not undo review or prevent
restore. BoxCop still checks that file against the malware list.

An atomic move takes the skill out of its original folder, including any local
edits inside it. Shared links may be dangling until restore. Lockfiles are left
alone. If the move requires it, BoxCop temporarily adds owner write permission
to a read-only skill directory you own and resets its mode after the move attempt.
Projects on a different filesystem from the quarantine folder cannot use
this move. Quarantine does not sandbox the stored bytes or revoke access for
processes running as the same user. Review quarantined items before deleting
BoxCop's data.

## Evidence and privacy

The [skills CLI](https://github.com/vercel-labs/skills/blob/main/docs/commands.md)
can record origins in `~/.agents/.skill-lock.json` and project `skills-lock.json`.
BoxCop compares `source` and `sourceUrl` with exact hostnames and GitHub
owner/repository pairs. It compares display names such as `React Tips` with
installed names such as `react-tips`. When a listed source has no matching
folder, Health identifies the lockfile for review. A lockfile may be stale or
forged. It cannot choose inspection paths, trigger an automatic move, supply
a trusted digest or cause a network lookup. A name or a suffix such as `-kit`
alone has no effect.

Only the [signed list download](network-egress.md) uses the network. The app
never uploads skill names, code, paths, hashes, lockfiles or results. It does
not run helpers, install dependencies or extract archives. Local preferences
hold project choices, check status and opaque review and notification IDs.
Under `~/Library/Application Support/BoxCop/skill-protection/`, BoxCop keeps
a signed snapshot, a hash-to-rule cache for text checks, and moved bundles
with their recovery records in `quarantine/`. Records include the original
local path, time and reason. Checks always hash the files against the current
list, even when a text result is cached.

### How the list is maintained

The engine embeds [reviewed indicators](../engine/assets/package-intelligence/reviewed-skills.json).
Revision 1 covers four malicious JavaScript helper hashes, 33 exact hosting
names and 349 distinct GitHub repositories from JFrog Security Research's
[LeaderboardCoup investigation](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/)
and [repository observations](https://research.jfrog.com/leaderboardcoup-skills-sh-campaign-github-kit-skills.csv).
Repository entries are lowercased, deduplicated observations marked
`helper confirmed` with a published helper digest prefix. See also
[Vercel's security bulletin](https://vercel.com/kb/bulletin/security-bulletin-malicious-agent-skills-listed-on-skills-sh).
This is a set of evidence from that investigation. It does not identify every
malicious skill or prove a particular machine was compromised.

Review changes to the list in a PR. Use full file hashes only for confirmed
malicious files, keep exact source hints separate, bump `revision` whenever
the contents change and update the indicator tests. The existing package
publisher signs `skills.json` with a distinct message prefix and the channel's
Ed25519 key. Each successful publisher run signs new revisions immediately
and renews an unchanged list after six hours, even while a package candidate
awaits approval. The feed health check alerts after twelve hours without a
fresh list. Renewal does not imply new research. Adding indicators still
requires review. Clients reject unknown fields, so incompatible formats need
a new filename and signature context.

While enabled, BoxCop fetches the full list on startup, enable, resume and
roughly every 15 minutes. New rules trigger a local recheck. This works
independently of Install gate.

The app verifies the download and cached copy against the bundled public key.
It rejects invalid signatures, inconsistent or decreasing revisions, older
publication times and new downloads over 24 hours old or over five minutes
in the future. A failed refresh leaves the last verified list in use. Health
shows stale or bundled coverage. With no usable signed snapshot or channel,
checks use the embedded list. A custom channel must serve `skills.json` next
to `policy.json` to support updates.

## Coverage limits

BoxCop looks for skills among up to 8,192 direct entries across the configured
folders. It reserves space for later folders and visits one skill per folder
before checking a second. Each pass can check up to 4,096 skills, 65,536
entries inside those skills and 256 MiB of files. BoxCop keeps a share of the
remaining bytes and entries for every pending skill. It uses leftover capacity
from small skills for later ones.

BoxCop prioritizes `SKILL.md`, other instructions and scripts ahead of bulk
data. It still checks nested helpers in `node_modules`. Each skill is limited
to 2,048 entries, 16 levels of nesting and 16 MiB, with at most 4 MiB per file.
Before moving a skill, BoxCop checks it again with its own per-skill allowance.
Binary data and files over 256 KiB receive hash checks only. A pass spends
up to about four seconds on uncached text rules, saves progress and continues
hashing within the byte limits. Prose rules apply to instruction files.
The packed-code check also covers text in dependencies. Lockfiles are limited
to 2 MiB.

Health quietly lists up to eight affected locations when missing projects,
unsupported links, hard-linked or special files, or scan limits leave gaps.
Files or folders beyond these limits can remain unchecked across passes.
A missing skill folder is normal. Access failures, unreadable recovery records
and failed moves require attention.

Health lists up to 512 installed findings and shows how many more were omitted.
Confirmed matches take priority. Filling this list does not stop the scan.
If the quarantine records are unreadable or 512 items are already held, BoxCop
leaves new matches in place and reports the problem in Health.

Only the configured folders are in scope. Plugin caches, alternate layouts,
unselected projects and already running processes can escape detection.
Files can change during or after inspection. The text checks can flag quoted
examples and miss paraphrases, split payloads or obfuscation. A changed byte
can break an exact hash match. A clean result cannot establish safety.

## Check a downloaded skill before use

The separate offline text scanner is available from the repository root.

```sh
cargo run --bin boxcop-skill-scan -- /path/to/downloaded/skill
```

It inspects a local file or extracted bundle without changing it and uses the
same original text checks informed by the threat categories in
[NVIDIA SkillSpector](https://github.com/NVIDIA/SkillSpector). It does not use
the signed feed, monitor folders or quarantine files. JSON gives a traversal
ordinal and fixed reasons without file names or excerpts. Exit code 0 means no
pattern matched, 1 means review the findings and 2 means incomplete coverage,
possibly with findings. Its limits are 256 entries, 20,000 bytes per file and
1 MiB in total. Symlinks, special files, invalid UTF-8 and binary data also make
that scan incomplete. Run it on a stable copy. Agent action hooks remain off.
