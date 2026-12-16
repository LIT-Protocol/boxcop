# Containment: install script protection

This is BoxCop's containment layer.

Packages can run their own scripts while npm installs them. Those scripts start
as ordinary processes with the developer's full network access, files and
credentials. Install script protection contains them: **a dependency's install
script, and everything it starts, can only connect to approved destinations, can
only write to its own package folder, temporary folders and caches, and cannot
read the usual credential files or see secrets in its environment.** The network
decision is made before any connection to the destination is opened.

This is **opt-in** and independent of the [registry firewall](package-registry-firewall.md).
It needs no special entitlement, no network extension, no private API and no TLS
interception, so it also works in a limited-development build.

## How it works

1. **Routing.** Enabling adds one marked, reversible line to the user `~/.npmrc`:
   `script-shell=<BoxCop data folder>/script-protection/boxcop-script-shell`. npm
   then runs every lifecycle script through that wrapper, however npm was
   launched (any Node version, absolute path, `npx`, an agent or an IDE). No PATH
   shim or symlink over `npm` is involved.
2. **Selection.** The wrapper contains a script only when npm reports an
   install-family event (`preinstall`, `install`, `postinstall`, `prepare` and
   the pack events used for git dependencies) *and* the script runs inside
   `node_modules` or npm's cache. Everything else (`npm run`, `npm test`, `npx`,
   the project's own scripts) is passed straight to `/bin/sh`.
3. **Containment.** A contained script is re-executed under `sandbox-exec` with
   a profile that denies all network access except BoxCop's two loopback
   listeners, restricts writes and credential reads (below), and starts with
   secrets removed from its environment. The kernel applies the profile to
   every descendant, including detached processes that outlive npm, and a
   process cannot remove it.
4. **Approved destinations.** The wrapper sets the standard proxy variables to
   BoxCop's loopback proxy (`127.0.0.1:8795`). The proxy allows a destination
   only if it is on the built-in list for all packages (`registry.npmjs.org`,
   `nodejs.org`), on the built-in list for that package, or approved by the user
   for that package. Otherwise it refuses and records the attempt. It never
   connects to loopback, private or link-local addresses. For HTTPS it reads the
   unencrypted TLS server name and closes the tunnel unless it equals the
   approved host; plain HTTP requests are sent with the approved host as `Host`.
5. **Verified context.** Before sandboxing, the wrapper registers the run with
   the engine over a Unix socket that the sandbox cannot reach, and receives a
   random token that it places in the proxy URL. The package name, version and
   event come from npm before the script has run, so a script cannot claim
   another package's approvals. The coding agent label (Claude Code, Codex,
   Cursor) is read from the live process ancestry at that moment and is used for
   display only.

## Files and environment

**Writes** are denied everywhere except:

- the script's own package folder (resolved through symlinks);
- for a few packages, named folders next to it (`PACKAGE_EXTRA_WRITES` in
  `engine/src/package_scripts.rs`; today Prisma's `node_modules/.prisma` and
  `node_modules/@prisma`);
- temporary folders: `/private/tmp`, `/private/var/tmp`, `/private/var/folders`
  and `$TMPDIR`;
- `~/Library/Caches`, `~/.cache` and `~/.node-gyp`, where node-gyp and binary
  downloaders (Puppeteer, Cypress, Playwright, Electron, Prisma) keep files;
- the terminal and device nodes such as `/dev/null`.

So a contained script cannot write `.git/hooks`, the project's own files, other
packages in `node_modules`, `~/.gitconfig`, `/opt/homebrew/bin` or other places
whose contents run later outside the sandbox. Shell startup files, npm, Yarn and
git configuration, `~/Library/LaunchAgents`, `~/.ssh`, coding-agent
configuration folders and BoxCop's own folders stay denied even where an allowed
folder would cover them.

**Reads** are denied for `~/.npmrc`, the installing project's `.npmrc`, and the
credential locations `--contain` also protects: `~/.ssh`, `~/.aws`, `~/.gnupg`,
`~/.config/gcloud`, `~/.azure`, `~/.kube`, `~/.config/gh`, `~/.netrc`,
`~/.git-credentials`, `~/.pypirc`, `~/.docker/config.json` and the Keychains
folder. Both modes use one list (`READ_DENIED_*` in `engine/src/containment.rs`).

npm treats a user configuration it cannot read as empty and quietly falls back
to the public registry. So that npm started by a script keeps BoxCop's registry
routing, the wrapper writes a per-run copy of the user configuration that keeps
only `registry`, scoped `@scope:registry`, `script-shell`, `strict-ssl`,
`cafile` and `replace-registry-host` lines (dropping any line whose URL carries a
user name or password) and points `npm_config_userconfig` at it. npm also passes
the routed registry and script shell to scripts in its environment. Nested npm
gets its own empty cache in the run's temporary folder, because writing to the
real npm cache would let a script plant packages or cached metadata that a later
uncontained `npm` or `npx` would use.

**Environment.** Before the sandbox starts, the wrapper removes
`NPM_TOKEN`, `NODE_AUTH_TOKEN`, `GITHUB_TOKEN`, `GH_TOKEN`, the AWS key
variables, `SSH_AUTH_SOCK`, npm authentication settings (`npm_config_*` with
`auth`, `token`, `password` or `otp`) and any variable whose name ends in
`_TOKEN`, `_SECRET`, `_API_KEY`, `_PASSWORD` (and similar) or contains
`SECRET`, `PASSWORD` or `CREDENTIAL` (`SECRET_ENV_PATTERN`). An npm registry
setting whose URL carries a user name or password is removed as well. npm's own
`npm_package_*` and `npm_lifecycle_*` variables are kept. If the wrapper cannot
list the environment, finds a variable whose name contains a newline (it could
not be removed by name), or cannot copy the npm configuration, the script is not
run.

A project `.npmrc` that is a link is unreadable under both its own name and the
name of the file it points to.

## What the developer sees

When a destination is refused, BoxCop notifies you and lists the attempt in
Events:

> Claude Code started an install of some-package@1.0.0, whose postinstall script
> tried to connect to unknown-domain.example. BoxCop blocked the connection
> because package install scripts can only reach approved destinations.

**Allow for this package** approves that one hostname for that one package name.
Run the install again afterwards. Approvals are listed and removable, and are
stored in `exceptions.json` in the script-protection folder. Refused connections
are logged beside it in `blocked-connections.json` with the package, host and
agent, and nothing else.

## When BoxCop is not running

Routing stays in place. Contained scripts still run, sandboxed, but the proxy is
gone, so they have **no network access at all** until BoxCop protection starts
again or the feature is disabled. Installs that need no downloads are unaffected.
Uninstalling BoxCop without disabling the feature leaves the wrapper in the data
folder; remove the marked block from `~/.npmrc` to stop using it.

## Limits

- **Approved destinations can carry data out.** A contained script can still
  read files outside the denied credential locations (project source, other
  dotfiles, browser data) and send them to any approved destination. Every
  package may reach `registry.npmjs.org`, so a script that finds a token it can
  read (one not in the list above, in a variable with an unexpected name, or in
  a registry URL's path) could still publish with it. Hosts that accept uploads
  from anyone, such as GitHub, are approved only for named packages.
- **Writable caches and temporary folders.** `~/Library/Caches`, `~/.cache`,
  `~/.node-gyp` and the temporary folders are writable by every contained
  script. A script can plant files there that other tools later run or trust,
  such as browsers downloaded by Puppeteer or Playwright, node-gyp headers, or
  other tools' caches (for example `~/.cache/pre-commit`). A project kept under
  `/tmp` or `$TMPDIR` gets no write protection at all, since the whole folder is
  writable.
- **Install breakage.** Scripts that write outside the allowed folders now fail
  with `Operation not permitted` (EPERM). Likely cases, not tested: git-hook
  installers that run from a dependency's own install script (Husky 4),
  packages that copy files into the project (such as MSW's worker script), and
  packages that write into sibling packages or `node_modules/.cache`. Hook
  installers run from the project's own `postinstall` are not contained and
  keep working. A refused write is not
  listed in BoxCop's Events and was not found in the macOS log; it shows only as
  the script's own error in npm's output. Add a package to
  `PACKAGE_EXTRA_WRITES` to fix a known legitimate writer.
- **What stays readable.** Only `~/.npmrc` and the installing project's `.npmrc`
  are hidden. A user configuration at another path (`--userconfig`) and the
  global `npmrc` are readable. Registry URLs are copied into the per-run
  configuration as written, so a token embedded in a registry URL's path stays
  visible. Secrets in variables whose names do not match the patterns (for
  example `DATABASE_URL`) are passed through.
- **Nested npm.** npm started by a script does not see authentication or
  settings other than the copied lines, so installing a private package from
  inside a script fails, and it starts with an empty cache.
- **Install time only.** Code that a package leaves behind runs with normal
  access when the project later imports or executes it.
- **Declared identity.** The package name is the one in the installed manifest.
  Registry packages are bound to their name by the registry; a tarball or git
  dependency can declare any name and would receive that name's approvals.
- **Unreported blocks.** Connections that ignore the proxy variables (raw
  sockets, DNS lookups, clients without proxy support) are denied by the sandbox
  but are not listed, because only the proxy sees a destination. Node 24 and
  later honor the variables through `NODE_USE_ENV_PROXY`.
- **Existing sandboxes.** macOS does not allow nested sandboxes. Inside an
  agent's own sandbox (Codex, or Claude Code with sandboxing on) the wrapper
  still removes secret environment variables, then passes the script through,
  and that outer sandbox's file and network rules apply instead of BoxCop's.
  The wrapper cannot tell an outer sandbox from any other reason the sandbox
  will not start, so in either case the script runs with secrets removed and
  without BoxCop's file and network rules.
- **Overrides.** A project `.npmrc`, an `npm_config_script_shell` environment
  variable or `--script-shell` replaces the user setting. A dependency cannot do
  this; a repository or the person running npm can. An existing user
  `script-shell` setting is preserved and prevents enabling.
- **Shared hosting.** BoxCop does not decrypt TLS. A script that sends the
  approved server name but asks for a different site inside the encrypted
  connection (domain fronting) is stopped only if the hosting provider refuses
  the mismatch. Connections that use Encrypted Client Hello are refused, and so
  are tunnels to port 80.
- **Other escapes.** Apart from writes, the sandbox allows by default and denies
  specific things. Launching apps through LaunchServices and sending Apple
  Events are denied, and the protected paths stay protected when they are
  symlinks. Services that write on a process's behalf, such as the preferences
  daemon behind `defaults write`, are not restricted by the write rules; this has
  not been tested.
- **Coverage.** Tested with npm 11. pnpm documents the same setting but is not
  yet tested. Yarn, Bun and Python installers are not covered.
- **Built-in package list.** `package_default_hosts` in `engine/src/package_scripts.rs` is a
  short starting list. Packages that download binaries and are not on it will be
  blocked until approved.
- `sandbox-exec` is marked deprecated by Apple. It is present and working on
  macOS 27; enabling fails with an explanation if it is unavailable.

## Running one command contained

The engine can apply the same sandbox and proxy to a single command:

```sh
ENGINE=/Applications/BoxCop.app/Contents/Resources/engine/boxcop-engine
$ENGINE --contain --allow-host registry.npmjs.org -- npm ci
$ENGINE --contain -- ./downloaded-script.sh        # no network at all
```

The command and everything it starts can reach only the hosts named with
`--allow-host` (`host` allows ports 80 and 443; `host:port` allows that port).
Writes are denied to shell startup files, npm and git configuration,
LaunchAgents, `~/.ssh` and coding-agent configuration folders; unlike install
scripts, everything else stays writable. Reads are denied to the same credential
locations as for install scripts, including `~/.npmrc`. The command gets the
same token-free copy of the npm user configuration, so `npm ci` keeps BoxCop's
registry routing but has no registry credentials (installing private packages
fails), and starts with the same secret environment variables removed. The
command's exit code is passed through, and refused connections appear in
Events.

If the sandbox cannot be started, the command is not run. The same limits apply
as above: programs that ignore the proxy variables simply have no network, an
allowed host can still be misused, and files outside the denied locations can
be read. Nothing runs contained automatically through this mode yet; applying it
to agent-written scripts and downloads is on the [roadmap](roadmap.md).

## Validation

```sh
cargo test -p boxcop-engine --test scripts_and_containment --test desktop_and_modes
```

On macOS with npm installed, `real_npm_install_script_is_contained_including_subprocesses`
installs a harmless local package whose `postinstall` tries a direct `fetch`, a
child `curl` with and without the proxy, a detached orphan process, writes to
`.git/hooks`, a sibling package, `~/.gitconfig`, `~/.zshenv` and `~/.npmrc`,
reads `~/.npmrc` and `~/.ssh`, checks `NPM_TOKEN` and `GITHUB_TOKEN`, and asks a
nested `npm` for its registry. Without protection all of it succeeds. With
protection the install still completes and the script writes its own folder,
but no request reaches the unapproved receiver, the approved receiver gets
exactly one request, every other write and read fails, the tokens are gone,
nested npm still reports BoxCop's registry (also with `npm_config_registry`
cleared), the attempt is reported with the package name, and the project's own
`npm run` script is unaffected.
`contained_install_script_writes_only_its_own_folder_temp_and_caches` runs the
wrapper directly (no npm needed) and checks the write allowlist, the Prisma
extra folders, the credential reads, the environment and the per-run npm
configuration. Elsewhere the sandbox tests are skipped; the routing, policy,
profile and proxy tests run on any platform.

Checked by hand (December 2026, npm 11.20, Node 26.13, macOS 27, throwaway home
folder, public registry, BoxCop wrapper as `script-shell`, install gate not
running): `esbuild` (postinstall; also with `--omit=optional`, where its script
installs the platform binary through a nested `npm`), `sharp` and
`better-sqlite3` 12 (no install scripts any more), `sqlite3` (prebuilt binary
downloaded from GitHub), `bcrypt`, `puppeteer` (Chrome downloaded into
`~/.cache/puppeteer`) and `prisma@5` with `@prisma/client@5` (client generated
into `node_modules/.prisma`) all installed and loaded. `better-sqlite3@11` and
`fsevents` fail to compile against Node 26 with or without BoxCop. The postinstall
script of `@prisma/client@5` is refused `binaries.prisma.sh`, which is approved
only for `prisma` and `@prisma/engines`; the install still succeeds.

Not yet established: behavior in a signed, installed build at scale; pnpm,
workspaces and other package layouts; and performance on installs with many
scripts (each contained script adds about ten short process launches and one
local request).
