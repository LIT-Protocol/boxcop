# Local service discovery and authentication

This document addresses the fixed local-port finding in
[security-audit.md](security-audit.md#medium) (GitHub issue #38) for BoxCop's
two engine-owned loopback proxies:

- **Containment proxy** (previously fixed `127.0.0.1:8795`) — **implemented**
  below.
- **Registry proxy / install gate** (currently fixed `127.0.0.1:8794`) —
  **designed** below; implementation is tracked separately because external
  package managers (`npm`, `pnpm`, `pip`, `uv`) consume its URL directly.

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
| Sandbox integration | `profile.sb` denies all `network*` and opens both `localhost:8794` (registry proxy) and `(remote ip (string-append "localhost:" (param "PROXY_PORT")))` **only** when `PROXY_PORT` is non-empty, passed via `sandbox-exec -D` by the wrapper after verification succeeds. When `PROXY_PORT` is empty or omitted, all network access — including `8794` — is denied. |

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
     passes `-D PROXY_PORT=`, and launches `sandbox-exec` with all network
     access denied — including `127.0.0.1:8794` (fail closed). An untrusted
     listener present during discovery never sees `token`.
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
- **Registry port while discovery succeeds:** When discovery succeeds,
  `profile.sb` also allows `localhost:8794` (the install gate), which remains
  unauthenticated until the follow-up below lands. When discovery fails
  (`PROXY_PORT` empty), `localhost:8794` is denied as well.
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

## 2. Registry proxy (`127.0.0.1:8794`, planned follow-up)

Unlike the containment proxy (whose only client is BoxCop's own wrapper and
status probe), the registry proxy is called directly by `npm`, `pnpm`, `pip`,
and `uv`. Those tools cannot run a custom HMAC challenge-response before
issuing requests, and embedding a secret token in `registry=` or `--index-url`
URLs risks leaking it into debug logs, error messages, and `package-lock.json`
`resolved` fields. In addition, `package_proxy.rs` explicitly rejects
`Authorization` headers so private-registry credentials are never forwarded to
BoxCop.

Planned design for the follow-up:

1. **Authenticated status probes first:** mirror the containment proxy's
   `package-protection/control.sock` (`0600` in verified `0700` dir) + in-memory
   `identity_key` + `GET /probe` + `GET /_boxcop/identity` so
   `self_test::registry_listening`, `package_service::management_status`, and
   `package_channel::management_status` stop trusting an unauthenticated static
   JSON response on `127.0.0.1:8794/status`.
2. **Ephemeral binding for `npm` / `pnpm`:** bind `RegistryServer` to
   `127.0.0.1:0` and update the marked `registry=http://127.0.0.1:<port>/npm/`
   block in `~/.npmrc` atomically on each engine start (storing the active port
   in `npm-routing.json` and matching the block by `BEGIN`/`END` markers on
   disable). Keep `~/.npmrc` free of bearer tokens, and document the
   `package-lock.json` `resolved` URL / restart interaction (in-flight installs
   fail closed across restart and must be retried).
3. **Discovery helper for `pip` / `uv`:** add a one-shot CLI helper (for example
   `boxcop-engine --registry-url`) that queries `package-protection/control.sock`
   and verifies `/_boxcop/identity` before printing the active URL, replacing
   hardcoded `http://127.0.0.1:8794/pypi/simple/` in docs and scripts.
4. **Client access and per-connection identity on loopback TCP:** steps 1–3
   prevent pre-binding and authenticate status/discovery probes, but they do not
   authenticate `npm`/`pnpm`/`pip`/`uv` package traffic itself (because
   `~/.npmrc` cannot carry per-run secrets without leaking them into lockfiles
   and logs). Closing that gap on a shared Mac requires either exposing the
   registry proxy over an owner-only `0600` Unix socket (checking
   `LOCAL_PEERCRED` / `SO_PEERCRED`) where the package manager supports it, or
   wrapping package-manager invocations with an ephemeral per-invocation local
   bridge/launcher that verifies `/_boxcop/identity` and forwards over that Unix
   socket (avoiding any custom root CA).

---

## 3. Lifecycle impact

| Lifecycle event | Containment proxy (implemented) | Registry proxy (planned follow-up) |
| --- | --- | --- |
| **Existing `~/.npmrc` & package-manager settings** | Unchanged. `script-shell` still points to the static wrapper path; no port or credential is written to `~/.npmrc`. On enable, a pre-existing owned, non-symlink `script-protection` directory with drifted permissions (such as `0755`) is tightened to `0700` via its open descriptor; symlinks or foreign-owned folders are rejected. | Currently writes static `http://127.0.0.1:8794/npm/`. Follow-up must migrate existing static blocks cleanly and record the active port in `npm-routing.json` without leaving stale lines behind. Manual `pip`/`uv` commands using `8794` will need the discovery helper. |
| **Child processes** | Each contained install script receives the verified ephemeral port via `-D PROXY_PORT=` and its own `HTTP_PROXY` token. `profile.sb` does not hardcode the proxy port. | Package managers read `~/.npmrc` (or `--index-url`) at invocation start; `profile.sb` will also parameterize `REGISTRY_PORT` via `sandbox-exec -D` once the registry port is dynamic. |
| **Engine restart** | A second overlapping engine is rejected by the exclusive `control.lock` `flock`. On sequential restart, the old runtime stops accepting connections, revokes all active run tokens, cancels in-flight proxy/control workers and relays, removes `control.sock` only if its device/inode still match, and releases `control.lock`. The new engine binds a new ephemeral port and generates a fresh `identity_key`. In-flight scripts fail closed on their next proxy request **unless** another process binds the released port (see Residual limits above); subsequent scripts automatically discover and verify the new port with zero `~/.npmrc` edits. | Will bind a new ephemeral port and atomically update the marked `~/.npmrc` block (leaving it untouched if the user edited it outside the markers). In-flight installs fail closed until retried. |
| **Disable / uninstall** | Disabling removes the marked `script-shell` block, stops `control.sock`, revokes active tokens, and shuts down the proxy and active worker loops/relays. Deleting BoxCop without disabling stops the engine (leaving `control.sock` absent or unserved), so any newly launched wrapped script runs with `PROXY_PORT` empty and all network access denied (including `8794`) until the `~/.npmrc` block is removed. | Disabling removes the marked `registry=` block and stops the server. Deleting BoxCop without disabling leaves routing pointing at the closed port (fail closed) until removed manually. |
| **Logs & diagnostics** | `identity_key` stays in memory (`Debug` prints `<redacted>`); `Guard` stores only keyed HMAC tags of tokens. Run tokens and proofs are never written to `blocked-connections.json`, status JSON, error bodies, or CLI arguments, and wrapper `curl` calls pass `-q` so `~/.curlrc` trace options cannot capture them. `Proxy-Authorization` is stripped before forwarding upstream. `GET /probe` never creates a token. | Same rule: `identity_key` stays in memory; no bearer token is embedded in `~/.npmrc` `registry=` URLs, logs, or `blocks.json`; `Authorization` headers remain rejected. |
