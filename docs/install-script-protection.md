# Containment: install script protection

This is BoxCop's containment layer.

Packages can run their own scripts while npm installs them. Those scripts start
as ordinary processes with the developer's full network access. Install script
protection contains them: **a dependency's install script, and everything it
starts, can only connect to approved destinations.** The decision is made before
any connection to the destination is opened.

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
   listeners, denies `lsopen` and Apple Events, and denies all filesystem writes
   (`(deny file-write*)`) except an explicit allowlist passed per run via
   `sandbox-exec -D`:
   - the active package directory (`$PWD`, resolved and verified to stay inside
     `node_modules/<pkg>` or `npm_config_cache`, rejecting symlinks that resolve
     elsewhere, `/` and system roots, and `$HOME` or its ancestors),
   - npm's cache directory (`$npm_config_cache`, defaulting to `~/.npm`, rejected
     if it overlaps `node_modules`, `.git`, or an ancestor of the active
     `node_modules` package), excluding `<cache>/_npx` (which is explicitly
     denied so install scripts cannot tamper with cached `npx` binaries),
   - a private, per-run temporary directory (`mktemp -d`) bound to `TMPDIR`,
     `TMP`, and `TEMP` and removed when the script exits or receives
     `SIGINT`/`SIGTERM`/`SIGHUP` (which the wrapper forwards to the sandboxed
     child; `SIGKILL` cannot run cleanup traps and may leave an empty
     `boxcop-script.*` directory behind), and
   - standard character devices (`/dev/null`, `/dev/zero`, `/dev/random`,
     `/dev/urandom`, `/dev/tty`, `/dev/dtracehelper`, `/dev/fd/*`, `/dev/ttys*`).
   The kernel applies the profile to every descendant, including
   detached processes that outlive npm, and a process cannot remove it.
   **Credentials and tokens.** The same profile denies reads of `~/.ssh`,
   `~/.aws`, `~/.gnupg`, `~/.config/gcloud`, `~/.azure`, `~/.kube`,
   `~/.config/gh`, `~/Library/Keychains`, `~/.netrc`, `~/.git-credentials`,
   `~/.pypirc`, `~/.docker/config.json`, `~/.cargo/credentials.toml`,
   `~/.cargo/credentials` (plus `credentials.toml` and `credentials` under
   `CARGO_HOME` when set) and `~/.npmrc`, and the other npm
   configuration files in use: the installing project's `.npmrc`, a user or
   global configuration named by `npm_config_userconfig` or
   `npm_config_globalconfig` (in any letter case, as npm reads them) and
   `etc/npmrc` under npm's prefix. Each is denied under its own name and every
   traversed symlink entry and physical target (including missing files under
   symlinked folders and dangling symlinks), and `file-clone` (`clonefile(2)`)
   is denied on every credential file/folder and its ancestor directories so
   cloning `~/.cargo`, `~/.docker`, `~/.config`, `$HOME`, or `CARGO_HOME`
   cannot copy credentials to an unprotected path. `boxcop-engine --contain`
   denies the same home locations and configuration files, and `.npmrc` in the
   working folder and every folder above it. Not covered: a hard link to one of
   these files under another name, and key or certificate files a configuration
   points to.

   npm treats an unreadable user configuration as empty and would fall back to
   the public registry, so BoxCop writes a copy into the per-run temporary
   directory that keeps only the `registry`, scoped `@scope:registry`,
   `script-shell`, `strict-ssl`, `cafile` and `replace-registry-host` settings
   and points `npm_config_userconfig` at it. Each setting is read the way npm
   reads it (a record ends at a carriage return as well as a line feed) and
   written out again. A registry value is dropped if it has anything before an
   `@` in its host part, contains white space, or is filled in from the
   environment (`${NAME}`). If the configuration cannot be read in full (it is
   larger than 1 MiB, or reading fails), the script is not run, because a
   partial copy could lose the registry routing.

   Before the sandbox starts, BoxCop removes `NPM_TOKEN`,
   `NODE_AUTH_TOKEN`, `GITHUB_TOKEN`, `GH_TOKEN`, the AWS key variables,
   `SSH_AUTH_SOCK`, npm authentication settings and any variable whose name is,
   or ends in, `TOKEN`, `API_KEY`, `ACCESS_KEY`, `PRIVATE_KEY`, `PASS` or `AUTH`
   or contains `SECRET`, `PASSWORD` or `CREDENTIAL` (`SECRET_ENV_PATTERN`). It
   also removes, by value, any npm registry setting whose URL has something
   before an `@` in its host part and any other variable whose value is a URL
   with a user name and password (`DATABASE_URL=postgres://user:password@host/db`).
   npm's own `npm_package_*` and `npm_lifecycle_*` variables are kept. A secret
   under a name and in a form none of these rules recognise is not removed.

   The wrapper does none of this filtering in shell. It starts the script
   through BoxCop's engine (`boxcop-engine --script-env`), which reads the
   environment directly, so unusual names and values (newlines, bytes that are
   not text) are handled like any other, and which then replaces itself with
   the sandboxed script. If the engine is missing (BoxCop was deleted or moved
   while the protection was on), cannot write the npm configuration copy or
   cannot start the script, the script is not run. Opening BoxCop again
   rewrites the wrapper with the engine's current location.
4. **Approved destinations.** The wrapper discovers BoxCop's ephemeral loopback
   proxy port (bound on `127.0.0.1` with `:0`) over `control.sock`, verifies its per-start
   HMAC-SHA256 identity proof on `/_boxcop/identity` before exporting any proxy
   credentials or passing `-D PROXY_PORT=` into `sandbox-exec`, and then sets
   the standard proxy variables. The proxy requires a valid, unexpired per-run
   token on every request (including default hosts) and allows a destination
   only if it is on the built-in list for all packages (`registry.npmjs.org`,
   `nodejs.org`), on the built-in list for that package, or approved by the user
   for that package. Otherwise it refuses and records the attempt. It never
   connects to loopback, private or link-local addresses. For HTTPS it reads the
   unencrypted TLS server name and closes the tunnel unless it equals the
   approved host; plain HTTP requests are sent with the approved host as `Host`.
5. **Verified context and service identity.** Before sandboxing, the wrapper
   checks `lstat` ownership and mode on the `script-protection` directory
   (`0700`) and `control.sock` (`0600`), sends a fresh 128-bit random nonce over
   that Unix socket (which verifies the caller's UID via `LOCAL_PEERCRED`), and
   receives the active ephemeral port, a random per-run token, and a port-bound
   HMAC-SHA256 proof derived from the engine's in-memory per-start key. If
   `control.sock` is absent or untrusted, or the proxy fails the proof check,
   the wrapper discards the token, unsets all proxy variables (including
   `NO_PROXY`), and leaves both `PROXY_PORT` and `REGISTRY_PORT` empty so the
   script runs with all network access denied (fail closed). When containment
   discovery succeeds, the wrapper separately queries
   `boxcop-engine --registry-url` (which verifies `package-protection/control.sock`
   and the registry proxy's `/_boxcop/identity` proof) and opens
   `localhost:$REGISTRY_PORT` only if the install gate is active and verified.
   Installs run as `root` (`sudo npm`) fail closed because `control.sock`
   requires an exact UID match.
   The package name, version and event come from npm before the script has run,
   so a script cannot claim another package's approvals. The coding agent label
   (Claude Code, Codex, Cursor) is read from the live process ancestry at that
   moment and is used for display only. See
   [local-service-discovery.md](local-service-discovery.md) for the full
   protocol and lifecycle details.

As defense in depth, a trailing `(deny file-write* ...)` block also denies writes
to `~/.npmrc`, `~/.gitconfig`, `~/.cargo/config.toml`, `~/.cargo/config` (and
`config.toml`/`config` under `CARGO_HOME` when set), all read-denied credential
files and folders (preventing modifying, deleting, or renaming a credential out
from under its read rule), shell startup files, `~/.ssh`, coding-agent
configuration folders, `~/Library/LaunchAgents`, and BoxCop's own
`script-protection` and `package-protection` folders (including resolved symlink
targets, missing files under symlinked directories, and dangling symlinks), and
pins writable ancestor directories of those targets against `unlink`/`create`
so even an overlapping or misconfigured cache path cannot move or modify them.
Unrelated sibling packages in `node_modules`, `.git/hooks`, the consuming
project's files, and directories outside the allowlist are not writable.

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

- **Approved destinations can carry data out.** A contained script cannot read
  the credential locations listed under "Credentials and tokens", but it can
  still read other files (project source, other dotfiles, browser data) and send
  them to any approved destination. Hosts that accept uploads from anyone, such
  as GitHub, are approved only for named packages for that reason.
- **Private registries inside scripts.** Nested `npm` run by an install script has
  no registry credentials, so it cannot fetch from a private registry.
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
- **Write-allowlist compatibility (workspaces, native packages, caches, `/tmp`).**
  - *Workspaces and symlinked dependencies:* npm runs a workspace package's own
    lifecycle scripts from the workspace folder (outside `node_modules`), so they
    are not wrapped. Third-party dependencies inside `node_modules/<pkg>` or
    `packages/<w>/node_modules/<pkg>` can write only inside their own package
    folder, not into the repository root, `.git/hooks`, `node_modules/.cache`, or
    sibling packages. Packages whose install scripts intentionally write outside
    their own folder (for example `husky` installing git hooks from `node_modules`)
    will fail with `EPERM`. Symlinked `node_modules/<pkg>` entries resolving
    outside `node_modules` and `npm_config_cache` (such as some `file:` or
    `npm link` setups if invoked via `node_modules/`) do not receive a
    `PACKAGE_DIR` write grant.
  - *Download caches of known packages:* a few packages download a large binary
    into a cache folder of their own in the home folder. The package with that
    name, and no other, may also write to that one folder
    (`PACKAGE_HOME_CACHES`): `puppeteer` to `~/.cache/puppeteer`, `cypress` to
    `~/Library/Caches/Cypress`, `prisma`, `@prisma/engines` and
    `@prisma/client` to `~/.cache/prisma`, and `electron` to
    `~/Library/Caches/electron`. The rest of `~/.cache` and `~/Library/Caches`
    stays unwritable. A cache folder moved with `PUPPETEER_CACHE_DIR`,
    `CYPRESS_CACHE_FOLDER` or similar gets no extra access; place it inside the
    npm cache. The folder must be that very folder: if any part of its path is
    a link to somewhere else (a `~/.cache` kept on another volume, a cache
    folder linked into a project), the package gets no extra access. The
    package name is the one in the package's own `package.json`,
    so a package installed from a URL or Git under one of these names gets the
    same folder (as it already gets that package's download hosts).
  - *Native packages and other caches:* `node-gyp` defaults its `devdir`
    for downloaded Node headers to `~/Library/Caches/node-gyp`, and `playwright`
    caches browsers under `~/Library/Caches/ms-playwright`. Those paths are not
    on the write allowlist. Set
    `npm_config_devdir` inside `$TMPDIR` or the npm cache (or keep a pre-populated
    cache, since reads remain allowed) when building from source, or run with
    `--allow-write` in `--contain` mode. `prebuild-install` caches under
    `~/.npm/_prebuilds`, which is already inside the npm cache.
  - *Shared `/tmp` vs `TMPDIR`:* Blanket `/tmp` (`/private/tmp`) and `/var/tmp`
    are intentionally **not** allowlisted so projects cloned under `/tmp` stay
    protected from sibling writes and scripts cannot share `/tmp` state. Tools
    that honor `TMPDIR`/`TMP`/`TEMP` (`os.tmpdir()`, `clang`, `make`, `node-gyp`,
    `mktemp`) use the script's isolated per-run temp directory; scripts that
    hardcode `/tmp/...` fail with `EPERM`.
- **Other escapes.** Launching apps through LaunchServices and sending Apple
  Events are denied, and the sandbox matches resolved paths so symlinks cannot
  escape the write allowlist or trailing deny list (in `--contain`, ancestor
  directories of resolved denied targets inside an allowed root are also pinned
  against `unlink`/`create` so renaming a parent directory inside a dotfiles
  repo cannot bypass a literal deny rule). Because the profile starts from
  `(allow default)` for non-write, non-network operations, scripts still share
  the npm cache (`$npm_config_cache/_cacache`, though `<cache>/_npx` is denied
  for install scripts; tampering with `_cacache/index-v5` can still affect
  later installs without a lockfile), can read files outside the package
  directory, and can leave code inside their own package directory that runs
  uncontained once imported.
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
$ENGINE --contain --allow-write /path/to/output -- ./build.sh
$ENGINE --contain -- ./downloaded-script.sh        # no network at all
cargo fetch --locked && $ENGINE --contain -- cargo build --offline --locked
```

The command and everything it starts can reach only the hosts named with
`--allow-host` (`host` allows ports 80 and 443; `host:port` allows that port).
Filesystem writes are denied by default and allowed only to the current working
directory (when it is not `/`, a broad system/temp root such as `/var/folders`,
`/Users/Shared`, `/usr/local`, `/opt/homebrew`, `$HOME`, an ancestor of `$HOME`,
or `~/Library` — note that running from a broad subfolder such as `~/Documents`
still makes that subfolder writable), npm's cache (`$npm_config_cache` or
`~/.npm`, rejected if it widens `cwd` or sits under `node_modules`/`.git`), an
isolated per-run `TMPDIR`/`TMP`/`TEMP` subdirectory (separate from the generated
`profile.sb`),
any extra directories passed via repeatable `--allow-write DIR` (absolute,
no `..`, and not a broad system/temp/home root), and standard `/dev/*` devices.
A trailing deny keeps shell startup files, npm configuration (including
`~/.npmrc` and `.npmrc` in the working directory and its parent directories,
which can affect scaffolding tools that try to write `.npmrc` in the current
folder), git and user-level Cargo
configuration (`~/.cargo/config.toml`, `~/.cargo/config`, plus `config.toml` and
`config` under `CARGO_HOME` when set),
LaunchAgents, `~/.ssh`, coding-agent configuration folders, all read-denied
credential files and folders, and BoxCop's own state folders unwritable (and
pins their writable ancestors) even if an allowed directory overlaps them. Reads
are denied to the usual credential locations: `~/.ssh`, `~/.aws`, `~/.gnupg`,
cloud CLI folders, `~/.cargo/credentials.toml`, `~/.cargo/credentials` (and
under `CARGO_HOME` when set), `~/.docker/config.json`, `~/.pypirc`,
`~/.git-credentials`, `~/.netrc` and the Keychains folder (and `clonefile(2)` is
denied on their ancestor directories). Do not pass
`--allow-write "$HOME/.cargo"` for Cargo builds: `~/.cargo/bin`,
`~/.cargo/env` (sourced by shell startup files under `rustup`),
`~/.cargo/registry/src`, and `~/.cargo/git` hold shared executables, shell
hooks, and unpacked dependency sources that later uncontained commands execute.
Instead, prefetch with `cargo fetch --locked` (which downloads and unpacks crates before
containment), vendor dependencies (`cargo vendor`), or use a disposable
`CARGO_HOME`. Note that only user-level Cargo configuration files receive
trailing write protection: a project-local `.cargo/config.toml` inside an
allowed working directory remains writable, and user-level Cargo config remains
readable (keep registry tokens in `credentials.toml`, not `config.toml`). The
command's exit code is
passed through, and refused connections appear in Events.

If the sandbox cannot be started, the command is not run. The same limits apply
as above: programs that ignore the proxy variables simply have no network, an
allowed host can still be misused, and files outside the denied locations can
be read. Nothing runs contained automatically through this mode yet; applying it
to agent-written scripts and downloads is on the [roadmap](roadmap.md).

## Validation

```sh
cargo test -p boxcop-engine --test scripts_and_containment --test desktop_and_modes
```

On macOS with npm installed, `npm_install_script_write_allowlist_builds_fixture_and_blocks_siblings`
packs inert unscoped and scoped local tarballs, installs them through an enabled
`ScriptRuntime`, and verifies that `postinstall` can write inside its own package
directory, its isolated per-run `TMPDIR`, and `npm_config_cache`, while writes
(including symlink escapes, `rename`, and `link`) to a sibling package in
`node_modules`, `.git/hooks`, the consumer's `package.json`, an outside sibling
directory, `~/.gitconfig`, `~/.zshrc`, `~/.npmrc`, and BoxCop's state directory
are refused, the per-run temp directory is removed on exit, and a symlinked
`node_modules` entry pointing outside `node_modules` receives no `PACKAGE_DIR`
grant. `contained_run_blocks_sibling_writes_and_honors_allow_write` exercises
the matching default-deny write allowlist for `containment::run` (`--contain`).
Elsewhere the sandbox tests are skipped; the routing, write-root validation,
policy and proxy tests run on any platform.

Not yet established: behavior in a signed, installed build at scale; popular packages
with native builds or binary downloads at scale; pnpm; and performance
on installs with many scripts (each contained script adds two short process
launches and one local request).
