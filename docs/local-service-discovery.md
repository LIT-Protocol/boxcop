# Local service discovery and authentication

This document addresses the fixed local-port finding in
[security-audit.md](security-audit.md#medium) (GitHub issue #38) for BoxCop's
two engine-owned loopback proxies:

- **Containment proxy** (previously fixed `127.0.0.1:8795`) — **implemented**
  below.
- **Registry proxy / install gate** (previously fixed `127.0.0.1:8794`) —
  **implemented** below.

## Threat model and why a dynamic port is not enough

On a shared multi-user Mac, any local user can bind an unprivileged loopback
TCP port (`1024–65535`). With a fixed, unauthenticated port:

1. Another local user can pre-bind the port before BoxCop starts and receive
   routed traffic or spoof static status responses (such as
   `BOXCOP_INSTALL_SCRIPT_NETWORK` or `{"unknown_policy": ...}`).
2. Another local user can connect to BoxCop's listener directly (previously
   `Guard::decide_detail` permitted `DEFAULT_HOSTS` even without a valid token).
3. Switching to a random ephemeral port (`127.0.0.1:0`) written to a file prevents
   pre-binding before startup, **but a changing port alone does not establish
   identity**: if BoxCop crashes and releases port `P`, another local user can
   bind `P` before a client connects, and the client would talk to the imposter
   unless it verifies the server's cryptographic identity.

Same-UID processes remain inside the user's own trust boundary (see
[threat-model.md](threat-model.md#explicitly-out-of-scope)); the goal here is
isolation from **other local users** and **contained child processes**, plus
rejection of stale or spoofed endpoints.

---

## 1. Containment proxy (implemented)

### Summary

| Property | Mechanism |
| --- | --- |
| Listener binding | Ephemeral loopback TCP (`127.0.0.1`, bound with `:0` in `ScriptRuntime::default()`). |
| Service identity | Fresh per-start 32-byte random `identity_key` (OS CSPRNG, kept in memory, redacted in `Debug`, never written to disk or logs; not explicitly zeroized on drop). |
| Discovery channel | Owner-only Unix domain socket `control.sock` (`0600`) inside the verified `0700` `script-protection` directory, guarded by an exclusive `flock` on `control.lock` so a second engine cannot take over the socket. |
| OS-enforced access | Server rejects non-`0700`/unowned/symlinked parent dirs and non-socket/foreign entries at `control.sock` before binding, caps concurrent connections (`MAX_CONNECTIONS`) with bounded total request deadlines, and checks peer effective UID via `LOCAL_PEERCRED` (macOS) / `SO_PEERCRED` (Linux), closing mismatches silently. Clients verify `lstat` directory (`0700`, including special mode bits) and socket (`0600`) owned by the current UID before connecting; Rust probes also check `peer_uid` on the connected socket and enforce a single 2 s deadline across connect, write, and read. |
| Server authentication | Fresh 128-bit hex `nonce` -> `proof = HMAC-SHA256(identity_key, "boxcop-script-proxy-v1:<port>:<nonce>")`. Binding `<port>` inside the MAC prevents cross-port relay attacks. |
| Client authentication | Every `CONNECT` and forward HTTP request — including `DEFAULT_HOSTS` (`registry.npmjs.org`, `nodejs.org`) — must carry a single `Proxy-Authorization: Basic boxcop:<token>` with a valid, unexpired (<= 2 h) per-run 32-hex-char token. Tokens are stored in `Guard` only as keyed HMAC tags (`CtOutput`), compared in constant time across all active runs (at most 512, FIFO) without early exit. Missing, invalid, or expired tokens return HTTP `403` without writing to `blocked-connections.json` (and without suggesting "Allow it in BoxCop"). |
| Sandbox integration | `profile.sb` denies all `network*` and opens `(remote ip (string-append "localhost:" (param "PROXY_PORT")))` **only** when `PROXY_PORT` is non-empty, passed via `sandbox-exec -D` by the wrapper after verification succeeds. It opens `(remote ip (string-append "localhost:" (param "REGISTRY_PORT")))` **only** when **both** `PROXY_PORT` and `REGISTRY_PORT` are non-empty (`REGISTRY_PORT` is discovered via `boxcop-engine --registry-url` only after the containment proxy proof succeeds). When `PROXY_PORT` is empty or omitted, all network access is denied; when Install gate is off or fails verification, `REGISTRY_PORT` stays empty and only the verified containment proxy port is opened. |

### Handshake flow

1. **Before sandboxing**, the `boxcop-script-shell` wrapper verifies `lstat` on
   `script-protection` (`0700`, current UID, including special mode bits via
   `%Mp%Lp`) and `control.sock` (`0600`, current UID), clears any inherited
   proxy and `NO_PROXY` environment variables, and generates a 16-byte (32
   lowercase hex) random `nonce` from `/dev/urandom`. Both `curl` calls pass
   `-q` as their first argument (ignoring `~/.curlrc` so user diagnostics like
   `--trace-ascii` cannot capture the token or alter output), `--noproxy '*'`,
   `--proto =http`, `--connect-timeout 2 -m 2`, and `--max-filesize 256`, piped
   through `head -c 256` to cap captured memory.
2. **Registration (`POST /run` over `control.sock`):** sends `package`,
   `version`, `event`, `project`, and `nonce`. `ControlServer` verifies
   `peer_uid == current_uid`, registers a new run token (`32` hex chars), and
   returns `200 OK` with `<port> <token> <proof>` (`Cache-Control: no-store`).
   Requests missing a valid `nonce` (or carrying `Origin` / `Transfer-Encoding`)
   receive `400`.
3. **Identity verification (`GET /_boxcop/identity` over TCP):** *before*
   sending `token` or exporting `HTTP_PROXY`, the wrapper sends `GET
   /_boxcop/identity` to `http://127.0.0.1:<port>` with `--noproxy '*'`,
   `Host: 127.0.0.1:<port>`, and `X-BoxCop-Challenge: <nonce>` (no
   `Proxy-Authorization`, no `Origin`). `ProxyServer` responds `200 OK` with
   `X-BoxCop-Proof: <proof>` and body `<proof>`.
4. **Commit or fail closed:**
   - If the response matches `<proof>`, the wrapper sets `PROXY_PORT=<port>`,
     exports `HTTP_PROXY`/`HTTPS_PROXY` (and lowercase/`npm_config_*` variants)
     with `http://boxcop:<token>@127.0.0.1:<port>`, clears temporary shell
     variables, and launches `sandbox-exec`.
   - If *any* step fails (missing/untrusted `control.sock`, malformed response,
     unreachable port, or mismatched/missing proof), the wrapper discards
     `token`, leaves all proxy and `NO_PROXY` environment variables unset,
     passes `-D PROXY_PORT=` and `-D REGISTRY_PORT=`, and launches `sandbox-exec`
     with all network access denied (fail closed). An untrusted listener present
     during discovery never sees `token`.
5. **Status probes (`--protection-status` / `verify_script_endpoint`):** use
   `GET /probe` over `control.sock` with `X-BoxCop-Challenge: <nonce>` to obtain
   `<port> <proof>` **without** allocating a run token or mutating `GuardState`,
   then verify `GET /_boxcop/identity` (both `X-BoxCop-Proof` header and body)
   in constant time.

### Residual limits

- **Post-handshake port-reuse window (full script lifetime):** `HTTP_PROXY`
  clients (Node, `curl`, Python, npm) do not uniformly support mTLS or
  HTTP-over-Unix-socket, so the wrapper verifies identity once before spawning
  the script, and the sandbox keeps `localhost:$PROXY_PORT` open for the entire
  run. After **any** engine stop, crash, or restart frees port `P`, any process
  that subsequently binds `P` (another local user or an unrelated service asking
  for port `0`) receives every later proxied connection opened by already-running
  scripts or their detached descendants — exposing `CONNECT` hostnames,
  plaintext HTTP bodies, and the now-invalid old `Proxy-Authorization` token.
  Closing that window requires per-connection server authentication (a Unix
  domain socket data plane or local TLS/bridge).
- **Registry port inside the sandbox while Install gate is on:** When both
  containment discovery and registry discovery succeed, `profile.sb` opens
  `localhost:$REGISTRY_PORT` (the verified ephemeral registry port) alongside
  `localhost:$PROXY_PORT` so nested `npm` calls can reach the install gate.
  If Install gate is off or fails verification, `REGISTRY_PORT` stays empty and
  is not opened. If containment discovery fails (`PROXY_PORT` empty), all
  network access is denied.
- **Installs run as `root` (`sudo npm install -g`):** Both the wrapper
  (`stat` compared against `id -u`) and `ControlServer` (`peer_uid ==
  current_uid()`) require an exact UID match. Running a wrapped install as UID
  `0` against a non-root user's `script-protection` directory fails closed with
  no network access.
- **Run-table capacity and TTL:** `Guard` keeps at most 512 active runs (FIFO
  eviction) and expires each token after 2 hours (`RUN_TTL`). A build running
  longer than 2 hours, or an install spawning more than 512 lifecycle scripts
  before an earlier one finishes, receives HTTP `403` without creating a
  blocked-connection entry in BoxCop.
- **Per-run `token` in the child's environment and memory erasure:** macOS
  restricts reading another process's environment (`KERN_PROCARGS2`) to the same
  UID or root, and `token` is never passed in CLI arguments (`ps`). The
  contained script itself necessarily sees its own `HTTP_PROXY` token; it can
  use that token only for hosts approved for its own package name until the
  token expires, is evicted, or the engine stops. `identity_key` and tokens are
  not explicitly zeroized on drop (`Guard` stores only keyed HMAC tags, not
  plaintext tokens).

---

## 2. Registry proxy / install gate (implemented)

Unlike the containment proxy (whose only clients are BoxCop's own wrapper and
status probe), the registry proxy is called directly by `npm`, `pnpm`, `pip`,
and `uv`. Those tools cannot run a custom HMAC challenge-response before
issuing requests, and embedding a secret token in `registry=` or `--index-url`
URLs risks leaking it into debug logs, error messages, and `package-lock.json`
`resolved` fields. In addition, `package_proxy.rs` explicitly rejects
`Authorization` and `Cookie` headers so private-registry credentials are never
forwarded to BoxCop.

### Summary

| Property | Mechanism |
| --- | --- |
| Listener binding | Ephemeral loopback TCP (`127.0.0.1`, bound with `:0` in `PackageRuntime::default()`). |
| Service identity | Fresh per-start 32-byte random `identity_key` with distinct domain separation `"boxcop-registry-proxy-v1"` (separate from `"boxcop-script-proxy-v1"`), kept in memory, redacted in `Debug`, never written to disk or logs (not explicitly zeroized on drop). |
| Discovery & status channel | Owner-only Unix domain socket `package-protection/control.sock` (`0600`) inside the verified `0700` `package-protection` directory, guarded by an exclusive `flock` on `control.lock` so a second engine cannot take over the socket or `~/.npmrc`. `PackageRuntime` tightens drifted owned non-symlink directories (e.g. `0755`) to `0700` via `O_NOFOLLOW` + `fchmod` on enable. |
| OS-enforced access | Shares `ControlServer`'s `lstat`/`fstat` checks, `MAX_CONNECTIONS` cap, `LOCAL_PEERCRED` (macOS) / `SO_PEERCRED` (Linux) UID enforcement, and non-blocking `poll` + `UnixStream::pair()` shutdown with `(dev, ino)`-checked unlinking. `PackageRuntime` validates/tightens `package-protection` and acquires `control.lock` before reading `public.key`, rotating keys, bootstrapping policy, or touching `~/.npmrc`; offline `disable` paths also lock an existing `control.lock` so a second runtime or standalone `--package-setup disable` cannot strip an active owner's routing. Serves `GET /probe` (`<port> <proof>`) and `GET /status` (requires `X-BoxCop-Challenge: <nonce>` and returns `{port, proof, status}` in one response over the owner-only UDS); rejects `POST /run`. |
| Server authentication | Fresh 128-bit hex `nonce` -> `proof = HMAC-SHA256(identity_key, "boxcop-registry-proxy-v1:<port>:<nonce>")`, verified against TCP `GET /_boxcop/identity` (`Host: 127.0.0.1:<port>`, no `Origin`/`Authorization`/`Cookie`/`Proxy-Authorization`/`Transfer-Encoding`, single valid `X-BoxCop-Challenge`, served before `slots.try_acquire()`). Note: this authenticates BoxCop's own discovery and status clients; `npm`, `pnpm`, `pip`, and `uv` never run the handshake. |
| Authenticated status probes | `self_test::protection_status_value` discovers the verified registry port once via `discover_registry_port` / `verify_registry_endpoint_on` and checks `package_routing::status_for_port` against that exact port (emitting `routing_matches` so stale ports, overrides, malformed blocks, or unreadable `~/.npmrc` files do not report `on`). `package_service::management_status` and `package_channel::management_status` call `fetch_verified_status_with_port`, which reads `{port, proof, status}` atomically in one `GET /status` request over `package-protection/control.sock` with a fresh `X-BoxCop-Challenge`, then verifies that exact `proof` against `127.0.0.1:<port>/_boxcop/identity` over TCP so port and status cannot come from different engine generations. |
| `npm` / `pnpm` routing | On each start, `PackageRuntime` atomically updates the marked `# BEGIN/END BOXCOP PACKAGE PROTECTION` block in `~/.npmrc` to `registry=http://127.0.0.1:<port>/npm/` and records `"port"` in a typed `npm-routing.json` receipt (preserving `created` and `added_newline`, migrating legacy `8794` blocks in place, verifying the existing block's port matches the receipt, rechecking unscoped credentials and `replace-registry-host=always`, rolling back `npm-routing.json` if writing `.npmrc` fails, leaving unrelated edits untouched, and refusing edited blocks or overriding `registry=` lines). Registry and install-script `.npmrc` updates share a blocking `flock` (`.npmrc-routing.lock` in the owned parent data directory, acquired after `control.lock`) so concurrent changes cannot overwrite each other. No tokens or credentials are ever written to `~/.npmrc`. |
| `pip` / `uv` discovery helper | `boxcop-engine --registry-url [--data-dir <abs>] [--format base\|npm\|pnpm\|pypi]` verifies `package-protection/control.sock` and TCP `/_boxcop/identity`, then prints `http://127.0.0.1:<port>[/npm/\|/pnpm/\|/pypi/simple/]`. Exits `1` with empty stdout if unavailable or unverified, or `2` on invalid arguments. |
| Sandbox integration | The containment wrapper invokes `boxcop-engine --registry-url` only after the containment proxy proof succeeds and passes `-D REGISTRY_PORT=<port>` into `sandbox-exec` (plus `NO_PROXY=127.0.0.1:<port>`). |

### Residual limits

- **No per-request client authentication on package traffic (authenticated
  discovery vs. unauthenticated package traffic):** The HMAC handshake protects
  BoxCop's own discovery and status clients (`--registry-url`,
  `--protection-status`, `--package-setup`, and the containment wrapper).
  `npm`, `pnpm`, `pip`, and `uv` never run that handshake; they send
  unauthenticated loopback TCP `GET`/`HEAD` requests to `127.0.0.1:<port>`
  because embedding bearer tokens in `~/.npmrc` or `--index-url` would leak them
  into lockfiles and logs (and the proxy rejects `Authorization` headers).
  While the engine is running, another local user who learns the ephemeral port
  can issue read-only queries against public npm/PyPI metadata/artifacts and
  read the loopback TCP `/status` endpoint; ordinary requests also affect
  counters, event logs, and connection/upstream slots. They cannot write, read
  private registries, spoof BoxCop's status probes, or pre-bind a fixed port
  before the first start. Closing even that loopback-TCP visibility would
  require exposing the proxy over a Unix socket where clients support it or a
  persistent/per-invocation authenticated local intermediary (avoiding any
  custom root CA).
- **Downtime and post-discovery port-reuse window (both newly started and
  already-running installs):** `PackageRuntime::close()` stops the TCP listener
  while deliberately leaving the managed `# BEGIN/END BOXCOP PACKAGE PROTECTION`
  block in `~/.npmrc` naming the last ephemeral port `P` (removing routing
  automatically on quit or crash would silently fall back to the public registry
  and bypass the install gate). Because `npm` and `pnpm` never run the HMAC
  handshake, **every newly started** `npm`/`pnpm` invocation while the engine is
  stopped — including after normal quit, a crash, failed startup, deleting
  BoxCop without disabling, or the gap at login before enable rewrites
  `~/.npmrc` — continues connecting to `P` until BoxCop restarts and rewrites
  the block or the user disables/removes it. Likewise, any already-started
  `npm`/`pnpm`/`pip`/`uv` invocation keeps the port it read at startup for its
  entire lifetime. If another local process binds `P` during any of those
  windows (including by binding across the ephemeral range without reading the
  `0600` `~/.npmrc`), those unauthenticated requests reach that listener and
  could be served tampered responses (no registry credentials are attached, as
  BoxCop rejects/refuses unscoped credentials). By contrast,
  `boxcop-engine --registry-url` and status probes fail closed (exit `1` / not
  listening) whenever `control.sock` is absent or the proof does not match.
- **Lockfile `resolved` URLs:** For `npm`, BoxCop leaves `dist.tarball` on the
  validated upstream `registry.npmjs.org` URL (via `artifact_url`), so
  `package-lock.json` keeps upstream URLs rather than embedding the ephemeral
  loopback port (only refused versions receive a localhost refusal link). For
  `pnpm`, BoxCop rewrites `dist.tarball` to route through the proxy's ephemeral
  loopback URL under its `/npm/` or `/pnpm/` prefix. Changing ports across
  restarts requires retrying any in-flight install.
- **Unix socket path length limit (100 bytes):** Both `control.sock` paths are
  capped at 100 bytes for `sockaddr_un` portability. Because
  `Library/Application Support/BoxCop/package-protection/control.sock` is 67
  bytes after `$HOME/`, home directories longer than 33 bytes (usernames longer
  than 26 characters under `/Users/`) cannot enable registry protection (or
  containment); if `~/.npmrc` already points at a legacy `8794` block, disable
  routing until using a shorter `--data-dir` / home path.
- **Installs run as `root` (`sudo`):** `--registry-url` and
  `package-protection/control.sock` enforce an exact UID match via
  `LOCAL_PEERCRED` / `SO_PEERCRED`, so running `--registry-url` as UID `0`
  against a non-root user's state directory fails closed.

---

## 3. Lifecycle impact

| Lifecycle event | Containment proxy (implemented) | Registry proxy (implemented) |
| --- | --- | --- |
| **Existing `~/.npmrc` & package-manager settings** | Unchanged. `script-shell` still points to the static wrapper path; no port or credential is written to `~/.npmrc`. On enable, a pre-existing owned, non-symlink `script-protection` directory with drifted permissions (such as `0755`) is tightened to `0700` via its open descriptor; symlinks or foreign-owned folders are rejected. | Automatically migrates legacy `127.0.0.1:8794/npm/` and prior ephemeral-port managed blocks in `~/.npmrc` to the active ephemeral port on enable, preserving unrelated lines and original `created`/`added_newline` flags in `npm-routing.json` (which also records `port`). Tightens owned non-symlink `package-protection` dirs to `0700`. Manual `pip`/`uv` commands use `boxcop-engine --registry-url --format pypi`. |
| **Child processes** | Each contained install script receives the verified ephemeral port via `-D PROXY_PORT=` and its own `HTTP_PROXY` token. `profile.sb` does not hardcode the proxy port. | Package managers read `~/.npmrc` (or `--index-url`) at invocation start; `profile.sb` parameterizes `REGISTRY_PORT` via `sandbox-exec -D` (populated by the wrapper via `boxcop-engine --registry-url` only after containment verification succeeds). |
| **Engine restart** | A second overlapping engine is rejected by the exclusive `control.lock` `flock`. On sequential restart, the old runtime stops accepting connections, revokes all active run tokens, cancels in-flight proxy/control workers and relays, removes `control.sock` only if its device/inode still match, and releases `control.lock`. The new engine binds a new ephemeral port and generates a fresh `identity_key`. In-flight scripts fail closed on their next proxy request **unless** another process binds the released port (see Residual limits above); subsequent scripts automatically discover and verify the new port with zero `~/.npmrc` edits. | A second overlapping engine is rejected by `package-protection/control.lock` `flock` (acquired before key rotation, bootstrap, or routing changes) and cannot call `disable` against the active owner. On shutdown, `control.sock` is stopped and unlinked only if `(dev, ino)` match, then `RegistryServer` stops accepting connections and cooperatively stops serving (checking `stop` in header reads, after blocking upstream fetches, and in artifact copy loops; detached blocking upstream calls run to completion, and stopping an artifact stream without `Content-Length` closes the connection at EOF). On restart, a new ephemeral port and fresh `identity_key` are bound, and the managed `~/.npmrc` block is updated atomically. While stopped, both in-flight and newly started `npm`/`pnpm` installs fail closed **unless** another local process binds the stale port (see Residual limits above). |
| **Disable / uninstall** | Disabling removes the marked `script-shell` block, stops `control.sock`, revokes active tokens, and shuts down the proxy and active worker loops/relays. Deleting BoxCop without disabling stops the engine (leaving `control.sock` absent or unserved), so any newly launched wrapped script runs with `PROXY_PORT` empty and all network access denied until the `~/.npmrc` block is removed. | Disabling matches and removes the marked `registry=` block (for any valid managed port), deletes `npm-routing.json`, and stops `control.sock` and `RegistryServer`. Offline `--package-setup disable` works when no engine holds `control.lock` and refuses while an active engine is running. Deleting BoxCop without disabling stops the engine, leaving `~/.npmrc` pointing at the last port (fails closed **unless** another local process binds the stale port) and `--registry-url` exiting `1` until the block is removed manually. |
| **Logs & diagnostics** | `identity_key` stays in memory (`Debug` prints `<redacted>`); `Guard` stores only keyed HMAC tags of tokens. Run tokens and proofs are never written to `blocked-connections.json`, status JSON, error bodies, or CLI arguments, and wrapper `curl` calls pass `-q` so `~/.curlrc` trace options cannot capture them. `Proxy-Authorization` is stripped before forwarding upstream. `GET /probe` never creates a token. | `identity_key` stays in memory (`Debug` prints `<redacted>`); no bearer token is written to `~/.npmrc`, `npm-routing.json`, logs, or `blocks.json`; `Authorization` and `Cookie` headers remain rejected. `--registry-url` prints only `http://127.0.0.1:<port>...`. |
