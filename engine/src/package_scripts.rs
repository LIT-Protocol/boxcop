//! Contain dependency install scripts: no network except an allowlisting local proxy.

use crate::containment::{
    read_denials, READ_DENIED_FILES, READ_DENIED_FOLDERS, WRITE_DENIED_FILES, WRITE_DENIED_FOLDERS,
};
use crate::event_log::EventLog;
use crate::fs_util::{
    atomic_write, create_private_new, current_uid, flock_exclusive, flock_unlock,
    format_iso_utc_secs, fstat_fd, home_dir, is_executable, lstat_path, open_lock_file,
    open_readonly_nofollow, private_directory, random_hex, Mode, OFlags,
};
use crate::http_util::{
    accept_backoff, bind_loopback, read_http_request, write_http_response, HttpRequest, Semaphore,
    MAX_CONNECTIONS,
};
use crate::json_util::canonical;
use crate::package_routing::{read_config, with_npmrc_lock};
use base64::Engine as _;
use chrono::Utc;
use hmac::digest::CtOutput;
use hmac::{Hmac, KeyInit, Mac};
use rand::{rngs::SysRng, TryRng};
use regex::Regex;
use rustix::event::{poll, PollFd, PollFlags, Timespec};
use rustix::io::{fcntl_setfd, FdFlags};
use serde_json::{json, Map, Value};
use sha2::Sha256;
use std::collections::{BTreeSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use url::Url;

pub const BEGIN: &str = "# BEGIN BOXCOP INSTALL SCRIPT PROTECTION";
pub const END: &str = "# END BOXCOP INSTALL SCRIPT PROTECTION";
/// Legacy default containment proxy port. `ScriptRuntime::default()` binds an
/// ephemeral loopback port (`0`) discovered over the private `control.sock`.
pub const PORT: u16 = 8795;
/// Legacy default registry proxy port. `profile()` and `wrapper()` now discover
/// the active ephemeral registry port dynamically via `boxcop-engine --registry-url`
/// and ignore the legacy parameter.
pub const REGISTRY_PORT: u16 = 8794;
pub const CONTAINMENT_LOG: &str = "blocked-connections.json";
pub const SANDBOX: &str = "/usr/bin/sandbox-exec";
/// Sandbox rules that stop a contained process handing work to an uncontained one.
pub const ESCAPE_DENIALS: &str = "(deny lsopen)\n(deny appleevent-send)";
const IDENTITY_DOMAIN: &str = "boxcop-script-proxy-v1";
const RUN_TTL: Duration = Duration::from_secs(7200);
const MAX_RUNS: usize = 512;
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
const CONTROL_REQUEST_DEADLINE: Duration = Duration::from_secs(5);
const PROXY_HEADER_DEADLINE: Duration = Duration::from_secs(10);
const AUTH_REFUSAL_TEXT: &str =
    "Proxy authentication is missing, invalid, or expired; retry the run.";

type HmacSha256 = Hmac<Sha256>;
type TokenMac = CtOutput<HmacSha256>;

static CT_KEY: LazyLock<[u8; 32]> = LazyLock::new(|| {
    let mut key = [0u8; 32];
    SysRng
        .try_fill_bytes(&mut key)
        .expect("operating system randomness unavailable");
    key
});

fn keyed_mac(bytes: &[u8]) -> TokenMac {
    let mut mac = HmacSha256::new_from_slice(&*CT_KEY).expect("32-byte HMAC key");
    mac.update(bytes);
    mac.finalize()
}

fn candidate_token_mac(token: Option<&str>) -> Option<TokenMac> {
    let tok = token.filter(|t| is_hex_len(t, 32))?;
    Some(keyed_mac(tok.as_bytes()))
}

/// Compare two byte slices by keying both with a process-local 32-byte HMAC and
/// comparing the fixed-width `CtOutput` tags in constant time. Note that HMAC
/// hashing time still depends on input length, so callers handling untrusted
/// tokens should validate expected length before calling.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    keyed_mac(a) == keyed_mac(b)
}

/// Whether `value` is a 32-to-64 lowercase hex challenge nonce.
pub fn is_valid_nonce(value: &str) -> bool {
    (32..=64).contains(&value.len())
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_hex_len(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Compute a domain-separated, port-bound HMAC-SHA256 identity proof for a local proxy challenge.
pub fn compute_domain_proof(domain: &str, key: &[u8; 32], port: u16, nonce: &str) -> String {
    let mut mac = HmacSha256::new_from_slice(key).expect("32-byte HMAC key");
    mac.update(format!("{domain}:{port}:{nonce}").as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Compute the port-bound HMAC-SHA256 identity proof for a containment proxy challenge.
pub fn compute_identity_proof(key: &[u8; 32], port: u16, nonce: &str) -> String {
    compute_domain_proof(IDENTITY_DOMAIN, key, port, nonce)
}

/// In-memory per-start identity of a local proxy server. Never persisted or printed
/// (not explicitly zeroized on drop).
#[derive(Clone)]
pub struct ProxyIdentity {
    pub port: u16,
    domain: &'static str,
    key: Arc<[u8; 32]>,
}

impl ProxyIdentity {
    fn generate(port: u16) -> Self {
        Self::generate_with_domain(port, IDENTITY_DOMAIN)
    }

    pub(crate) fn generate_with_domain(port: u16, domain: &'static str) -> Self {
        let mut key = [0u8; 32];
        SysRng
            .try_fill_bytes(&mut key)
            .expect("operating system randomness unavailable");
        Self {
            port,
            domain,
            key: Arc::new(key),
        }
    }

    pub fn from_parts(port: u16, key: [u8; 32]) -> Self {
        Self::from_parts_with_domain(port, key, IDENTITY_DOMAIN)
    }

    pub fn from_parts_with_domain(port: u16, key: [u8; 32], domain: &'static str) -> Self {
        Self {
            port,
            domain,
            key: Arc::new(key),
        }
    }

    pub fn domain(&self) -> &'static str {
        self.domain
    }

    pub fn proof(&self, nonce: &str) -> String {
        compute_domain_proof(self.domain, &self.key, self.port, nonce)
    }
}

impl std::fmt::Debug for ProxyIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyIdentity")
            .field("port", &self.port)
            .field("domain", &self.domain)
            .field("key", &"<redacted>")
            .finish()
    }
}

static HOST_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
        .unwrap()
});
static PACKAGE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:@[a-z0-9~][a-z0-9._~-]*/)?[a-z0-9~][a-z0-9._~-]*$").unwrap());
static SAFE_PATH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^/[A-Za-z0-9 _./@+-]+$").unwrap());
static SCRIPT_SHELL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^\s*script-shell\s*=\s*(.*?)\s*$").unwrap());
static MANAGED_BLOCK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"{}\nscript-shell=[^\n]*\n{}\n",
        regex::escape(BEGIN),
        regex::escape(END)
    ))
    .unwrap()
});

pub fn is_valid_host(value: &str) -> bool {
    (1..=253).contains(&value.len()) && HOST_RE.is_match(value)
}

pub fn is_valid_package(value: &str) -> bool {
    (1..=214).contains(&value.len()) && PACKAGE_RE.is_match(value)
}

pub const DEFAULT_HOSTS: &[&str] = &["registry.npmjs.org", "nodejs.org"];
pub const GITHUB_RELEASES: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

/// Packages whose install script downloads a large binary into a cache folder of its own
/// under the home folder, and that folder. Only the named package may write there. A
/// package that sets a different folder (`PUPPETEER_CACHE_DIR`, `CYPRESS_CACHE_FOLDER`)
/// gets no extra access.
pub const PACKAGE_HOME_CACHES: &[(&[&str], &str)] = &[
    (&["puppeteer"], ".cache/puppeteer"),
    (&["cypress"], "Library/Caches/Cypress"),
    (
        &["prisma", "@prisma/engines", "@prisma/client"],
        ".cache/prisma",
    ),
    (&["electron"], "Library/Caches/electron"),
];

/// Environment variable names (matched case-insensitively) that are removed before a
/// contained process starts.
pub const SECRET_ENV_PATTERN: &str = concat!(
    "^(AWS_ACCESS_KEY_ID|SSH_AUTH_SOCK)$",
    "|(^|_)(TOKEN|API_KEY|APIKEY|ACCESS_KEY|PRIVATE_KEY|PASS|AUTH)$",
    "|SECRET|PASSWORD|PASSWD|CREDENTIAL",
    "|^npm_config_.*(auth|token|password|otp|//)|^npm_config_key$"
);
/// npm also exports its registry settings to scripts. One whose URL carries credentials
/// (anything before an `@` in the host part) is removed by value: `NAME=value` matching
/// this.
pub const REGISTRY_USERINFO_ENV_PATTERN: &str = "^npm_config_[^=]*registry[^=]*=.*://[^/]*@";
/// Any other variable whose value is a URL with a user name and a password
/// (`DATABASE_URL=postgres://user:password@host/db`) is removed as well.
pub const CREDENTIAL_URL_PATTERN: &str = "^[[:space:]]*[a-z][a-z0-9+.-]*://[^/?#]*:[^/?#]*@";
/// The proxy variables are set by BoxCop itself and carry only its per-run token.
pub const PROXY_ENV_PATTERN: &str =
    "^(https?_proxy|all_proxy|npm_config_proxy|npm_config_https_proxy)$";
/// Names kept even when they match `SECRET_ENV_PATTERN`: what npm reports about the
/// package and script being run, which the package itself supplies.
pub const KEPT_ENV_PATTERN: &str = "^npm_(package|lifecycle)_";

static SECRET_ENV_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!("(?i){SECRET_ENV_PATTERN}")).unwrap());
static KEPT_ENV_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!("(?i){KEPT_ENV_PATTERN}")).unwrap());
static REGISTRY_USERINFO_ENV_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!("(?is){REGISTRY_USERINFO_ENV_PATTERN}")).unwrap());
static CREDENTIAL_URL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!("(?i){CREDENTIAL_URL_PATTERN}")).unwrap());
static PROXY_ENV_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!("(?i){PROXY_ENV_PATTERN}")).unwrap());
static NPMRC_SCOPED_REGISTRY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^@[^:=\s]+:registry$").unwrap());
static URL_USERINFO_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new("://[^/]*@").unwrap());

/// Whether an environment variable is removed before a contained process starts.
pub fn is_secret_env_name(name: &str) -> bool {
    SECRET_ENV_RE.is_match(name) && !KEPT_ENV_RE.is_match(name)
}

/// Whether an environment variable is removed before a contained process starts: by its
/// name, because it is an npm registry setting whose URL carries credentials, or because
/// its value is a URL with a user name and password.
pub fn is_secret_env(name: &str, value: &str) -> bool {
    is_secret_env_name(name)
        || REGISTRY_USERINFO_ENV_RE.is_match(&format!("{name}={value}"))
        || (CREDENTIAL_URL_RE.is_match(value)
            && !PROXY_ENV_RE.is_match(name)
            && !KEPT_ENV_RE.is_match(name))
}

/// The npm user configuration a contained process gets in place of the real one: only
/// the settings that route registries and scripts, written out again as `key=value`.
/// Nothing that authenticates is kept: a registry value with anything before an `@` in
/// its host part, with white space, or filled in from the environment (`${NAME}`) is
/// dropped. Records end at a carriage return as well as a line feed, as npm reads them.
pub fn contained_npmrc(text: &str) -> String {
    let mut out = String::new();
    for line in text.split(['\n', '\r']) {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        let bare = value.trim_matches(['"', '\'']);
        if bare.is_empty() || bare.contains("${") || bare.chars().any(char::is_control) {
            continue;
        }
        let keep = match key {
            "strict-ssl" => matches!(bare, "true" | "false"),
            "script-shell" | "cafile" => !bare.contains([';', '#']),
            "registry" | "replace-registry-host" => registry_value(bare),
            _ => NPMRC_SCOPED_REGISTRY_RE.is_match(key) && registry_value(bare),
        };
        if keep {
            let _ = writeln!(out, "{key}={value}");
        }
    }
    out
}

fn registry_value(value: &str) -> bool {
    !value.chars().any(char::is_whitespace)
        && !value.contains([';', '#', '\\'])
        && !URL_USERINFO_RE.is_match(value)
}

/// How many `NPM_CONFIG_<n>` parameters the install-script profile takes.
pub const NPM_CONFIG_PARAMS: usize = 32;
/// How many `CARGO_CRED_<n>` parameters the install-script profile takes.
pub const CARGO_CRED_PARAMS: usize = 32;
/// How many `CARGO_CFG_<n>` parameters the install-script profile takes.
pub const CARGO_CFG_PARAMS: usize = 32;
/// How many `CLONE_DENY_<n>` ancestor parameters the install-script profile takes.
pub const CLONE_DENY_PARAMS: usize = 48;
/// How many `PINNED_ANCESTOR_<n>` parameters the install-script profile takes.
pub const PINNED_ANCESTOR_PARAMS: usize = 48;

/// Resolve every candidate path (logical, physical parent entry, canonical target,
/// deepest-ancestor resolution, and dangling symlink target) into `out` without duplicates.
fn push_resolved_paths(out: &mut Vec<PathBuf>, path: PathBuf) {
    for candidate in with_resolved(path.to_string_lossy().into_owned()) {
        let candidate = PathBuf::from(candidate);
        if !out.contains(&candidate) {
            out.push(candidate);
        }
    }
}

/// The npm configuration files a contained process could read tokens from, other than
/// `~/.npmrc` (always denied): the user and global configuration the environment names
/// (npm reads those names in any letter case), the global configuration under npm's
/// prefix and the installing project's `.npmrc`. With `walk_up`, also `.npmrc` in the
/// working folder and every folder above it. Each is listed under its own name and under
/// the name of the file it resolves to, because the sandbox matches resolved paths.
pub fn npm_config_files(
    env: &[(OsString, OsString)],
    cwd: Option<&Path>,
    walk_up: bool,
) -> Vec<PathBuf> {
    let mut named: Vec<PathBuf> = Vec::new();
    for (name, value) in env {
        let Some(name) = name.to_str().map(str::to_ascii_lowercase) else {
            continue;
        };
        if value.is_empty() {
            continue;
        }
        let value = Path::new(value);
        match name.as_str() {
            "npm_config_userconfig" | "npm_config_globalconfig" => named.push(value.into()),
            "npm_config_prefix" | "npm_config_global_prefix" => {
                named.push(value.join("etc/npmrc"));
            }
            "npm_config_local_prefix" | "init_cwd" => named.push(value.join(".npmrc")),
            _ => {}
        }
    }
    if let (true, Some(cwd)) = (walk_up, cwd) {
        named.extend(cwd.ancestors().map(|dir| dir.join(".npmrc")));
    }
    let mut files: Vec<PathBuf> = Vec::new();
    for path in named {
        let path = match cwd {
            Some(cwd) if path.is_relative() => cwd.join(path),
            _ => path,
        };
        if !path.is_absolute() {
            continue;
        }
        push_resolved_paths(&mut files, path);
    }
    files
}

/// Cargo credential and configuration files under an explicit `CARGO_HOME` environment
/// variable (and optionally the default `$HOME/.cargo` so persistent profiles pick up
/// symlinks created after enabling). Returns `(credential_files, config_files)`.
pub fn cargo_home_files(
    env: &[(OsString, OsString)],
    cwd: Option<&Path>,
    default_home: Option<&Path>,
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut homes: Vec<PathBuf> = Vec::new();
    if let Some(home) = default_home {
        homes.push(home.join(".cargo"));
    }
    for (name, value) in env {
        if name == "CARGO_HOME" && !value.is_empty() {
            let raw = PathBuf::from(value);
            let abs = match cwd {
                Some(cwd) if raw.is_relative() => cwd.join(raw),
                _ => raw,
            };
            if abs.is_absolute() {
                homes.push(abs.clone());
                if let Some(normalized) = normalize_lexical(&abs) {
                    if normalized != abs {
                        homes.push(normalized);
                    }
                }
            }
        }
    }
    let mut creds = Vec::new();
    let mut cfgs = Vec::new();
    for cargo_home in homes {
        for name in ["credentials.toml", "credentials"] {
            push_resolved_paths(&mut creds, cargo_home.join(name));
        }
        for name in ["config.toml", "config"] {
            push_resolved_paths(&mut cfgs, cargo_home.join(name));
        }
    }
    (creds, cfgs)
}

/// Every strict ancestor directory of `targets` (up to and including `/`).
/// Used to deny `file-clone` on directories containing read-denied credentials so
/// `clonefile(2)` cannot copy a parent folder to a new path outside literal read rules.
pub fn collect_all_ancestors(targets: &[String]) -> BTreeSet<String> {
    let mut ancestors = BTreeSet::new();
    for target in targets {
        let mut cur = Path::new(target).parent();
        while let Some(parent) = cur {
            let s = parent.to_string_lossy().into_owned();
            if !s.is_empty() {
                ancestors.insert(s);
            }
            cur = parent.parent();
        }
    }
    ancestors
}

/// Ancestor directories inside `allowed_paths` that hold any denied target. Pinning
/// them against `file-write-unlink` and `file-write-create` stops a contained process
/// from renaming a directory inside a writable root (such as a dotfiles repo or linked
/// Cargo home) to move a denied target out from under its literal deny rule.
pub fn collect_pinned_ancestors(
    allowed_paths: &[&Path],
    denied_targets: &[String],
) -> BTreeSet<String> {
    let mut pinned = BTreeSet::new();
    for target in denied_targets {
        let mut cur = Path::new(target).parent();
        while let Some(parent) = cur {
            if allowed_paths.iter().any(|root| parent.starts_with(root)) {
                pinned.insert(parent.to_string_lossy().into_owned());
            } else {
                break;
            }
            cur = parent.parent();
        }
    }
    pinned
}

pub fn package_default_hosts(package: &str) -> &'static [&'static str] {
    match package {
        "electron" | "sharp" | "better-sqlite3" | "sqlite3" | "bcrypt" | "canvas" | "keytar"
        | "node-sass" => GITHUB_RELEASES,
        "puppeteer" => &["storage.googleapis.com", "googlechromelabs.github.io"],
        "cypress" => &["download.cypress.io", "cdn.cypress.io"],
        "prisma" | "@prisma/engines" => &["binaries.prisma.sh"],
        "@sentry/cli" => &["downloads.sentry-cdn.com"],
        _ => &[],
    }
}

static AGENT_PATTERNS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    vec![
        (
            "Claude Code",
            Regex::new(r"(^|/)claude(\s|$)|claude-code").unwrap(),
        ),
        (
            "Codex",
            Regex::new(r"(^|/)codex(\s|$)|@openai/codex").unwrap(),
        ),
        (
            "Cursor",
            Regex::new(r"Cursor\.app/|(^|/)cursor-agent(\s|$)").unwrap(),
        ),
    ]
});

pub fn state_directory() -> PathBuf {
    home_dir().join("Library/Application Support/BoxCop/script-protection")
}

// --- npm routing -----------------------------------------------------------

fn routing_block(shell: &str) -> String {
    format!("{BEGIN}\nscript-shell={shell}\n{END}\n")
}

fn script_shell_setting(text: &str) -> Option<String> {
    SCRIPT_SHELL_RE
        .captures_iter(text)
        .last()
        .and_then(|c| c.get(1))
        .map(|m| {
            m.as_str()
                .trim_matches(|ch| ch == '"' || ch == '\'')
                .to_string()
        })
}

pub fn enable_routing(home: &Path, state: &Path, shell: &Path) -> Result<(), String> {
    with_npmrc_lock(state, || enable_routing_locked(home, state, shell))
}

fn enable_routing_locked(home: &Path, state: &Path, shell: &Path) -> Result<(), String> {
    let path = home.join(".npmrc");
    let receipt = state.join("npm-script-shell.json");
    let shell_str = shell.to_string_lossy();
    if !SAFE_PATH_RE.is_match(&shell_str) {
        return Err("The BoxCop data folder path cannot be written to npm configuration".into());
    }
    let text = read_config(&path)?;
    let block = routing_block(&shell_str);
    if text.contains(BEGIN) || text.contains(END) {
        if !text.contains(&block) || !receipt.exists() {
            return Err("Existing BoxCop install-script routing needs manual review".into());
        }
        if script_shell_setting(&text).as_deref() != Some(shell_str.as_ref()) {
            return Err(
                "Another script-shell setting overrides BoxCop install-script protection".into(),
            );
        }
        return Ok(());
    }
    if script_shell_setting(&text).is_some() {
        return Err(
            "Existing npm script-shell setting preserved; remove it to enable install-script protection"
                .into(),
        );
    }
    let newline = !text.is_empty() && !text.ends_with('\n');
    let receipt_bytes = canonical(&json!({
        "created": !path.exists(),
        "added_newline": newline,
    }))?;
    atomic_write(&receipt, &receipt_bytes).map_err(|e| e.to_string())?;
    let mut updated = text;
    if newline {
        updated.push('\n');
    }
    updated.push_str(&block);
    atomic_write(&path, updated.as_bytes()).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn disable_routing(home: &Path, state: &Path) -> Result<(), String> {
    with_npmrc_lock(state, || disable_routing_locked(home, state))
}

fn disable_routing_locked(home: &Path, state: &Path) -> Result<(), String> {
    let path = home.join(".npmrc");
    let receipt = state.join("npm-script-shell.json");
    let text = read_config(&path)?;
    if !text.contains(BEGIN) && !text.contains(END) {
        let _ = fs::remove_file(&receipt);
        return Ok(());
    }
    let blocks: Vec<&str> = MANAGED_BLOCK_RE
        .find_iter(&text)
        .map(|m| m.as_str())
        .collect();
    if blocks.len() != 1 || text.matches(BEGIN).count() != 1 || text.matches(END).count() != 1 {
        return Err(
            "BoxCop install-script routing was edited; remove the marked block manually".into(),
        );
    }
    let value: Value = if receipt.exists() {
        let bytes = fs::read(&receipt).map_err(|e| e.to_string())?;
        serde_json::from_slice(&bytes).map_err(|e| e.to_string())?
    } else {
        json!({})
    };
    let suffix = text.ends_with(blocks[0]);
    let mut restored = text.replacen(blocks[0], "", 1);
    if suffix
        && value
            .get("added_newline")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        && restored.ends_with('\n')
    {
        restored.pop();
    }
    if restored.is_empty()
        && value
            .get("created")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    {
        fs::remove_file(&path).map_err(|e| e.to_string())?;
    } else {
        atomic_write(&path, restored.as_bytes()).map_err(|e| e.to_string())?;
    }
    let _ = fs::remove_file(&receipt);
    Ok(())
}

pub fn routing_status(home: &Path, shell: &Path) -> Result<(bool, bool), String> {
    let text = read_config(&home.join(".npmrc"))?;
    let shell_str = shell.to_string_lossy();
    let managed = text.contains(BEGIN) || text.contains(END);
    let configured = text.contains(&routing_block(&shell_str))
        && script_shell_setting(&text).as_deref() == Some(shell_str.as_ref());
    Ok((managed, configured))
}

// --- wrapper and sandbox profile -------------------------------------------

fn sh_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

pub fn sb_quote(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

pub fn realpath_best_effort(path: &Path) -> String {
    fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

fn normalize_lexical(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    let mut parts: Vec<&OsStr> = Vec::new();
    for comp in path.components() {
        match comp {
            std::path::Component::RootDir => parts.clear(),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                parts.pop();
            }
            std::path::Component::Normal(p) => parts.push(p),
            std::path::Component::Prefix(_) => return None,
        }
    }
    let mut out = PathBuf::from("/");
    for part in parts {
        out.push(part);
    }
    Some(out)
}

/// A protected path and every physical path traversed on the way to its target —
/// walking symlinks component-by-component with POSIX semantics (resolving symlinks
/// before `..`, recording intermediate symlink entries even when the final target
/// exists, resolving non-existent filenames beneath symlinked ancestors, and following
/// dangling symlinks up to 32 hops).
pub fn with_resolved(path: String) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_unique = |candidate: String| {
        if !candidate.is_empty() && !out.contains(&candidate) {
            out.push(candidate);
        }
    };
    let input = Path::new(&path);
    if !input.is_absolute() {
        push_unique(path);
        return out;
    }
    let has_parent_dir = input
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir));
    if !has_parent_dir {
        push_unique(path.clone());
    }

    let mut remaining: VecDeque<OsString> = VecDeque::new();
    for comp in input.components() {
        match comp {
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            std::path::Component::ParentDir => remaining.push_back(OsString::from("..")),
            std::path::Component::Normal(p) => remaining.push_back(p.to_os_string()),
            std::path::Component::Prefix(_) => return out,
        }
    }

    let mut resolved = PathBuf::from("/");
    let mut hops = 0usize;
    while let Some(comp) = remaining.pop_front() {
        if comp == "." {
            continue;
        }
        if comp == ".." {
            resolved.pop();
            continue;
        }
        let candidate = resolved.join(&comp);
        match fs::symlink_metadata(&candidate) {
            Ok(meta) if meta.file_type().is_symlink() => {
                // Record the path through this symlink entry (when the remaining suffix
                // contains no `..`) so intermediate file links and symlinked parent
                // directories stay protected even when the final target exists.
                if !remaining.iter().any(|p| p == "..") {
                    let mut through = candidate.clone();
                    for part in &remaining {
                        if part != "." {
                            through.push(part);
                        }
                    }
                    push_unique(through.to_string_lossy().into_owned());
                }
                if hops >= 32 {
                    return out;
                }
                let Ok(target) = fs::read_link(&candidate) else {
                    return out;
                };
                hops += 1;
                let mut target_parts: Vec<OsString> = Vec::new();
                let mut is_abs = false;
                for tc in target.components() {
                    match tc {
                        std::path::Component::RootDir => is_abs = true,
                        std::path::Component::CurDir => {}
                        std::path::Component::ParentDir => {
                            target_parts.push(OsString::from(".."));
                        }
                        std::path::Component::Normal(p) => target_parts.push(p.to_os_string()),
                        std::path::Component::Prefix(_) => return out,
                    }
                }
                if is_abs {
                    resolved = PathBuf::from("/");
                }
                for part in target_parts.into_iter().rev() {
                    remaining.push_front(part);
                }
            }
            Ok(_) => {
                resolved = candidate;
            }
            Err(_) => {
                resolved = candidate;
                while let Some(part) = remaining.pop_front() {
                    if part == "." {
                        continue;
                    }
                    if part == ".." {
                        resolved.pop();
                    } else {
                        resolved.push(part);
                    }
                }
                break;
            }
        }
    }
    if resolved != Path::new("/") {
        push_unique(resolved.to_string_lossy().into_owned());
    }
    out
}

pub const UNSAFE_WRITE_ROOTS: &[&str] = &[
    "/",
    "/tmp",
    "/private",
    "/private/tmp",
    "/var",
    "/private/var",
    "/var/tmp",
    "/private/var/tmp",
    "/var/folders",
    "/private/var/folders",
    "/Users",
    "/Users/Shared",
    "/home",
    "/System",
    "/Library",
    "/Applications",
    "/etc",
    "/private/etc",
    "/usr",
    "/usr/local",
    "/bin",
    "/sbin",
    "/opt",
    "/opt/homebrew",
    "/Volumes",
];

/// Resolve an absolute path by validating raw components first (rejecting `..`),
/// canonicalizing its deepest existing ancestor, and appending remaining normal
/// components.
pub fn resolve_existing_or_ancestor(path: &Path) -> Option<PathBuf> {
    if !path.is_absolute() {
        return None;
    }
    if path
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return None;
    }
    let mut tail = Vec::new();
    let mut cur = path;
    loop {
        if let Ok(real) = fs::canonicalize(cur) {
            let mut out = real;
            for part in tail.into_iter().rev() {
                out.push(part);
            }
            return Some(out);
        }
        let name = cur.file_name()?;
        if name == "." || name == ".." {
            return None;
        }
        tail.push(name.to_os_string());
        cur = cur.parent()?;
    }
}

/// Whether `resolved` (an already-canonicalized path) is narrow enough to place in a
/// sandbox `file-write*` allowlist. Rejects `/`, system roots, shared temp roots,
/// the user's home directory, and any ancestor of the home directory.
pub fn is_safe_write_root(resolved: &Path, home_real: &Path) -> bool {
    if !resolved.is_absolute() {
        return false;
    }
    if resolved.components().any(|c| {
        matches!(
            c,
            std::path::Component::ParentDir | std::path::Component::CurDir
        )
    }) {
        return false;
    }
    let text = resolved.to_string_lossy();
    let trimmed = text.trim_end_matches('/');
    if trimmed.is_empty() || UNSAFE_WRITE_ROOTS.contains(&trimmed) {
        return false;
    }
    if home_real.is_absolute()
        && (home_real.starts_with(resolved) || resolved == home_real.join("Library"))
    {
        return false;
    }
    true
}

/// Whether a path sits at or inside a `node_modules` or `.git` directory.
pub fn is_inside_project_metadata(path: &Path) -> bool {
    path.components().any(|c| {
        matches!(
            c,
            std::path::Component::Normal(name) if name == "node_modules" || name == ".git"
        )
    })
}

/// Standard character devices that shells and compilers need write access to.
pub fn append_device_write_allows(lines: &mut Vec<String>) {
    lines.push("(allow file-write*".to_string());
    for dev in [
        "/dev/null",
        "/dev/zero",
        "/dev/random",
        "/dev/urandom",
        "/dev/tty",
        "/dev/dtracehelper",
    ] {
        lines.push(format!("  (literal \"{dev}\")"));
    }
    lines.push("  (regex #\"^/dev/fd/\")".to_string());
    lines.push("  (regex #\"^/dev/ttys[0-9]+$\")".to_string());
    lines.push(")".to_string());
}

static ENGINE_OVERRIDE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Name the engine binary for this process. Only a process that is not the engine
/// itself needs this: the test binaries, which pass the engine Cargo built for them.
pub fn set_engine_executable(path: &Path) {
    let _ = ENGINE_OVERRIDE.set(path.to_path_buf());
}

/// The engine binary the wrapper hands the script to: this process, unless named with
/// `set_engine_executable`.
pub fn engine_executable() -> PathBuf {
    ENGINE_OVERRIDE.get().cloned().unwrap_or_else(|| {
        std::env::current_exe().unwrap_or_else(|_| PathBuf::from("boxcop-engine"))
    })
}

/// The `case` arms that pick a package's own download cache (see `PACKAGE_HOME_CACHES`).
fn home_cache_cases() -> String {
    let mut text = String::new();
    for (names, folder) in PACKAGE_HOME_CACHES {
        let pattern: Vec<String> = names.iter().map(|n| sh_quote(n)).collect();
        let _ = writeln!(
            text,
            "    {}) pkg_want=\"$home_real\"/{};;",
            pattern.join("|"),
            sh_quote(folder)
        );
    }
    text
}

pub fn wrapper(directory: &Path, port: u16, registry_port: u16) -> String {
    wrapper_with_engine(directory, port, registry_port, &engine_executable())
}

/// The npm `script-shell`. Secrets are removed from the environment, and the token-free
/// npm configuration is written, by the engine (`--script-env`) rather than by shell
/// pipelines here: it sees the environment exactly as the script would, including names
/// and values that hold newlines, and a failure there stops the script.
pub fn wrapper_with_engine(
    directory: &Path,
    _port: u16,
    _registry_port: u16,
    engine: &Path,
) -> String {
    let dir_q = sh_quote(&directory.to_string_lossy());
    let data_dir_q = directory
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| sh_quote(&p.to_string_lossy()))
        .unwrap_or_else(|| "''".to_string());
    let engine_q = sh_quote(&engine.to_string_lossy());
    let home_caches = home_cache_cases();
    format!(
        "#!/bin/sh\n\
# Managed by BoxCop install-script protection. Turn it off in BoxCop; do not edit.\n\
D={dir_q}\n\
DATA_DIR={data_dir_q}\n\
E={engine_q}\n\
contain=\n\
case \"$npm_lifecycle_event\" in\n\
  preinstall|install|postinstall|preprepare|prepare|postprepare|prepublish|prepack|postpack)\n\
    case \"$PWD/\" in */node_modules/*) contain=1;; esac\n\
    if [ -z \"$contain\" ] && [ -n \"$npm_config_cache\" ]; then\n\
      case \"$PWD/\" in \"$npm_config_cache\"/*) contain=1;; esac\n\
    fi;;\n\
esac\n\
[ -n \"$contain\" ] || exec /bin/sh \"$@\"\n\
fail() {{ echo \"BoxCop install-script protection: $1, so the script was not run.\" >&2; exit 1; }}\n\
# The engine removes secrets from the environment before the script starts.\n\
[ -f \"$E\" ] && [ -x \"$E\" ] || fail 'BoxCop is missing or was moved (open BoxCop again, or turn the protection off)'\n\
# A sandbox cannot be nested. Inside an agent's own sandbox (or one of ours), that\n\
# outer sandbox applies to this script and all its children; only secrets are removed.\n\
if ! {SANDBOX} -p '(version 1)(allow default)' /usr/bin/true 2>/dev/null; then\n\
  exec \"$E\" --script-env -- /bin/sh \"$@\"\n\
fi\n\
resolve_dir() {{\n\
  p=$1\n\
  case \"$p\" in /*) ;; *) return 1;; esac\n\
  case \"$p/\" in */../*) return 1;; esac\n\
  tail=''\n\
  while [ \"$p\" != '/' ] && [ ! -d \"$p\" ]; do\n\
    base=$(/usr/bin/basename -- \"$p\")\n\
    case \"$base\" in ''|.|..) return 1;; esac\n\
    tail=\"/$base$tail\"\n\
    p=$(/usr/bin/dirname -- \"$p\")\n\
  done\n\
  real=$(cd -P -- \"$p\" 2>/dev/null && pwd -P) || return 1\n\
  real=\"${{real%/}}\"\n\
  printf '%s\\n' \"${{real}}${{tail}}\"\n\
}}\n\
home_real=$(cd -P -- \"${{HOME:-}}\" 2>/dev/null && pwd -P) || home_real=''\n\
home_real=\"${{home_real%/}}\"\n\
safe_dir() {{\n\
  d=$(resolve_dir \"$1\") || return 1\n\
  d=\"${{d%/}}\"\n\
  case \"$d\" in\n\
    ''|/|/tmp|/private|/private/tmp|/var|/private/var|/var/tmp|/private/var/tmp|/var/folders|/private/var/folders|/Users|/Users/Shared|/home|/System|/Library|/Applications|/etc|/private/etc|/usr|/usr/local|/bin|/sbin|/opt|/opt/homebrew|/Volumes) return 1;;\n\
  esac\n\
  if [ -n \"$home_real\" ]; then\n\
    case \"$home_real/\" in \"$d/\"*) return 1;; esac\n\
    [ \"$d\" = \"$home_real/Library\" ] && return 1\n\
  fi\n\
  printf '%s\\n' \"$d\"\n\
}}\n\
cache_input=\"${{npm_config_cache:-}}\"\n\
if [ -z \"$cache_input\" ] && [ -n \"$home_real\" ]; then\n\
  cache_input=\"$home_real/.npm\"\n\
fi\n\
cache_dir=$(safe_dir \"$cache_input\" 2>/dev/null) || cache_dir=''\n\
if [ -n \"$cache_dir\" ]; then\n\
  case \"$cache_dir/\" in */node_modules/*|*/.git/*) cache_dir='';; esac\n\
fi\n\
pkg_raw=$(pwd -P 2>/dev/null) || pkg_raw=''\n\
pkg_dir=$(safe_dir \"$pkg_raw\" 2>/dev/null) || pkg_dir=''\n\
# Ensure a symlinked node_modules entry cannot widen PACKAGE_DIR outside node_modules or npm's cache,\n\
# and ensure CACHE_DIR cannot overlap an ancestor of a node_modules package (e.g. project root).\n\
case \"$pkg_dir\" in\n\
  */node_modules/*)\n\
    after_nm=\"${{pkg_dir##*/node_modules/}}\"\n\
    case \"$after_nm\" in\n\
      ''|@*/) pkg_dir='';;\n\
      @*/*) ;;\n\
      @*) pkg_dir='';;\n\
      *) ;;\n\
    esac\n\
    if [ -n \"$pkg_dir\" ] && [ -n \"$cache_dir\" ]; then\n\
      case \"$pkg_dir/\" in \"$cache_dir/\"*) cache_dir='';; esac\n\
    fi;;\n\
  *)\n\
    if [ -n \"$cache_dir\" ]; then\n\
      case \"$pkg_dir/\" in \"$cache_dir/\"*) ;; *) pkg_dir='';; esac\n\
    else\n\
      pkg_dir=''\n\
    fi;;\n\
esac\n\
# A few packages download a large binary into a cache folder of their own in the home\n\
# folder. Only that package gets its own folder, and only when it runs from node_modules.\n\
# The folder must be that very folder: if any part of it is a link to somewhere else,\n\
# before or after it is created, the package gets no extra access.\n\
pkg_cache=''\n\
pkg_want=''\n\
if [ -n \"$home_real\" ] && [ -n \"$pkg_dir\" ]; then\n\
  case \"$npm_package_name\" in\n\
{home_caches}  esac\n\
  if [ -n \"$pkg_want\" ] && [ \"$(safe_dir \"$pkg_want\" 2>/dev/null)\" = \"$pkg_want\" ]; then\n\
    /bin/mkdir -p -- \"$pkg_want\" 2>/dev/null\n\
    if [ -d \"$pkg_want\" ] && [ \"$(safe_dir \"$pkg_want\" 2>/dev/null)\" = \"$pkg_want\" ]; then pkg_cache=$pkg_want; fi\n\
  fi\n\
fi\n\
base_tmp=\"${{TMPDIR:-$(/usr/bin/getconf DARWIN_USER_TEMP_DIR 2>/dev/null)}}\"\n\
base_tmp=\"${{base_tmp:-/tmp}}\"\n\
run_tmp=$(/usr/bin/mktemp -d \"${{base_tmp%/}}/boxcop-script.XXXXXX\" 2>/dev/null) || \\\n\
  run_tmp=$(/usr/bin/mktemp -d \"/tmp/boxcop-script.XXXXXX\" 2>/dev/null) || run_tmp=''\n\
tmp_dir=''\n\
if [ -n \"$run_tmp\" ]; then\n\
  tmp_dir=$(safe_dir \"$run_tmp\" 2>/dev/null) || tmp_dir=''\n\
  if [ -n \"$tmp_dir\" ]; then\n\
    export TMPDIR=\"$tmp_dir\" TMP=\"$tmp_dir\" TEMP=\"$tmp_dir\"\n\
  fi\n\
fi\n\
cleanup() {{\n\
  if [ -n \"$run_tmp\" ]; then\n\
    /bin/rm -rf -- \"$run_tmp\"\n\
    run_tmp=''\n\
  fi\n\
}}\n\
child=''\n\
sig_rc=''\n\
on_signal() {{\n\
  sig_rc=$1\n\
  if [ -n \"$child\" ]; then\n\
    /bin/kill -s \"$2\" \"$child\" 2>/dev/null || true\n\
  fi\n\
}}\n\
trap cleanup EXIT\n\
trap 'on_signal 130 INT' INT\n\
trap 'on_signal 143 TERM' TERM\n\
trap 'on_signal 129 HUP' HUP\n\
proxy_port=''\n\
registry_port=''\n\
unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy ALL_PROXY all_proxy npm_config_proxy npm_config_https_proxy NO_PROXY no_proxy npm_config_noproxy\n\
uid=$(/usr/bin/id -u 2>/dev/null) || uid=''\n\
dir_stat=$(/usr/bin/stat -f '%HT:%u:%Mp%Lp' -- \"$D\" 2>/dev/null) || dir_stat=''\n\
sock_stat=$(/usr/bin/stat -f '%HT:%u:%Mp%Lp' -- \"$D/control.sock\" 2>/dev/null) || sock_stat=''\n\
reg_port=''; reg_token=''; reg_proof=''; reg_extra=''\n\
parse_reg() {{\n\
  old_ifs=$IFS; IFS=' '; set -f\n\
  set -- $1\n\
  set +f; IFS=$old_ifs\n\
  reg_port=$1; reg_token=$2; reg_proof=$3; reg_extra=$4\n\
}}\n\
if [ -n \"$uid\" ] && [ \"$dir_stat\" = \"Directory:$uid:0700\" ] && [ \"$sock_stat\" = \"Socket:$uid:0600\" ]; then\n\
  nonce=$(/usr/bin/od -An -tx1 -N16 /dev/urandom 2>/dev/null | /usr/bin/tr -d ' \\n') || nonce=''\n\
  case \"$nonce\" in ''|*[!0-9a-f]*) nonce='';; esac\n\
  if [ \"${{#nonce}}\" -eq 32 ]; then\n\
    reg=$(/usr/bin/curl -q -fsS -m 2 --connect-timeout 2 --proto =http --max-filesize 256 --noproxy '*' --unix-socket \"$D/control.sock\" \\\n\
      --data-urlencode \"package=$npm_package_name\" --data-urlencode \"version=$npm_package_version\" \\\n\
      --data-urlencode \"event=$npm_lifecycle_event\" --data-urlencode \"project=${{npm_config_local_prefix:-$INIT_CWD}}\" \\\n\
      --data-urlencode \"nonce=$nonce\" \\\n\
      http://boxcop/run 2>/dev/null | /usr/bin/head -c 256) || reg=''\n\
    parse_reg \"$reg\"\n\
    valid_reg=1\n\
    [ -z \"$reg_extra\" ] || valid_reg=''\n\
    case \"$reg_port\" in\n\
      ''|0*|*[!0-9]*) valid_reg='';;\n\
      *) [ \"$reg_port\" -le 65535 ] 2>/dev/null || valid_reg='';;\n\
    esac\n\
    case \"$reg_token\" in ''|*[!0-9a-f]*) valid_reg='';; esac\n\
    [ \"${{#reg_token}}\" -eq 32 ] || valid_reg=''\n\
    case \"$reg_proof\" in ''|*[!0-9a-f]*) valid_reg='';; esac\n\
    [ \"${{#reg_proof}}\" -eq 64 ] || valid_reg=''\n\
    if [ -n \"$valid_reg\" ]; then\n\
      got_proof=$(/usr/bin/curl -q -fsS -m 2 --connect-timeout 2 --proto =http --max-filesize 256 --noproxy '*' \\\n\
        -H \"X-BoxCop-Challenge: $nonce\" \\\n\
        \"http://127.0.0.1:$reg_port/_boxcop/identity\" 2>/dev/null | /usr/bin/head -c 256) || got_proof=''\n\
      if [ \"$got_proof\" = \"$reg_proof\" ]; then\n\
        proxy_port=\"$reg_port\"\n\
        proxy=\"http://boxcop:$reg_token@127.0.0.1:$proxy_port\"\n\
        export HTTP_PROXY=\"$proxy\" HTTPS_PROXY=\"$proxy\" http_proxy=\"$proxy\" https_proxy=\"$proxy\"\n\
        export npm_config_proxy=\"$proxy\" npm_config_https_proxy=\"$proxy\" NODE_USE_ENV_PROXY=1\n\
        if [ -n \"$DATA_DIR\" ]; then\n\
          reg_url=$(\"$E\" --registry-url --data-dir \"$DATA_DIR\" --format base 2>/dev/null) || reg_url=''\n\
          [ \"${{#reg_url}}\" -le 32 ] || reg_url=''\n\
          case \"$reg_url\" in\n\
            http://127.0.0.1:*)\n\
              cand_rp=\"${{reg_url#http://127.0.0.1:}}\"\n\
              case \"$cand_rp\" in\n\
                ''|0*|*[!0-9]*) ;;\n\
                *) if [ \"$cand_rp\" -le 65535 ] 2>/dev/null; then\n\
                     registry_port=\"$cand_rp\"\n\
                     export NO_PROXY=\"127.0.0.1:$registry_port\" no_proxy=\"127.0.0.1:$registry_port\" npm_config_noproxy=\"127.0.0.1:$registry_port\"\n\
                   fi;;\n\
              esac;;\n\
          esac\n\
          unset reg_url cand_rp\n\
        fi\n\
      fi\n\
    fi\n\
    unset reg reg_port reg_token reg_proof reg_extra got_proof proxy valid_reg nonce\n\
  fi\n\
fi\n\
# The user npm configuration holds registry tokens and is unreadable in the sandbox.\n\
# npm would treat it as empty and fall back to the public registry, so nested npm gets\n\
# a copy of its routing lines only, written by the engine below.\n\
[ -n \"$tmp_dir\" ] || fail 'a temporary folder could not be created'\n\
# Other npm configuration files can hold tokens too (the installing project's, a\n\
# custom user or global one). The engine finds them and passes them to the sandbox.\n\
[ -n \"$sig_rc\" ] && exit \"$sig_rc\"\n\
\"$E\" --script-env --npmrc-out \"$tmp_dir/boxcop-npmrc\" --npm-config-params -- {SANDBOX} -D \"PROXY_PORT=$proxy_port\" -D \"REGISTRY_PORT=$registry_port\" -D \"PACKAGE_DIR=$pkg_dir\" -D \"CACHE_DIR=$cache_dir\" -D \"TMP_DIR=$tmp_dir\" -D \"PACKAGE_CACHE_DIR=$pkg_cache\" -f \"$D/profile.sb\" /bin/sh \"$@\" &\n\
child=$!\n\
while :; do\n\
  wait \"$child\"\n\
  rc=$?\n\
  if [ -n \"$sig_rc\" ]; then\n\
    /bin/kill -0 \"$child\" 2>/dev/null && continue\n\
    rc=$sig_rc\n\
  fi\n\
  break\n\
done\n\
cleanup\n\
trap - EXIT INT TERM HUP\n\
exit \"$rc\"\n"
    )
}

pub fn profile(home: &Path, directory: &Path, _port: u16, _registry_port: u16) -> String {
    let home_real = realpath_best_effort(home);
    let dir_real = realpath_best_effort(directory);
    let pkg_dir = Path::new(&dir_real)
        .parent()
        .map(|p| p.join("package-protection").to_string_lossy().into_owned())
        .unwrap_or_else(|| "package-protection".to_string());
    let mut lines = vec![
        "(version 1)".to_string(),
        "(allow default)".to_string(),
        "(deny network*)".to_string(),
        "(if (and (param \"PROXY_PORT\") (not (string=? (param \"PROXY_PORT\") \"\")) (param \"REGISTRY_PORT\") (not (string=? (param \"REGISTRY_PORT\") \"\"))) (allow network-outbound (remote ip (string-append \"localhost:\" (param \"REGISTRY_PORT\")))))".to_string(),
        "(if (and (param \"PROXY_PORT\") (not (string=? (param \"PROXY_PORT\") \"\"))) (allow network-outbound (remote ip (string-append \"localhost:\" (param \"PROXY_PORT\")))))".to_string(),
        // LaunchServices and Apple Events start work in processes outside this sandbox
        // (`open some.app`, `osascript -e 'tell application ...'`), which would get
        // unrestricted network access.
        ESCAPE_DENIALS.to_string(),
        // Default-deny filesystem writes; only standard devices, the active package
        // directory, npm's cache directory, this run's isolated temp directory and,
        // for a few known packages, that package's own download cache are writable
        // (supplied via `sandbox-exec -D` by the wrapper).
        "(deny file-write*)".to_string(),
    ];
    append_device_write_allows(&mut lines);
    for param in ["PACKAGE_DIR", "CACHE_DIR", "TMP_DIR", "PACKAGE_CACHE_DIR"] {
        lines.push(format!(
            "(if (and (param \"{param}\") (not (string=? (param \"{param}\") \"\"))) (allow file-write* (subpath (param \"{param}\"))))"
        ));
    }
    // Cached npx packages under `<cache>/_npx` execute uncontained on later `npx` runs.
    lines.push(
        "(if (and (param \"CACHE_DIR\") (not (string=? (param \"CACHE_DIR\") \"\"))) (deny file-write* (subpath (string-append (param \"CACHE_DIR\") \"/_npx\"))))".to_string(),
    );
    // Defense-in-depth trailing deny: even if a misconfigured cache/temp path overlaps
    // a sensitive location or symlinked dotfile, BoxCop state, persistence paths and
    // credential files remain unwritable (preventing both tampering and mv-to-read bypasses).
    let mut denied_file_writes: BTreeSet<String> = BTreeSet::new();
    let mut denied_folder_writes: BTreeSet<String> = BTreeSet::new();
    for name in WRITE_DENIED_FILES.iter().chain(READ_DENIED_FILES.iter()) {
        for path in with_resolved(format!("{home_real}/{name}")) {
            denied_file_writes.insert(path);
        }
    }
    for name in WRITE_DENIED_FOLDERS
        .iter()
        .chain(READ_DENIED_FOLDERS.iter())
    {
        for path in with_resolved(format!("{home_real}/{name}")) {
            denied_folder_writes.insert(path);
        }
    }
    for folder in [dir_real, pkg_dir] {
        for path in with_resolved(folder) {
            denied_folder_writes.insert(path);
        }
    }
    lines.push("(deny file-write*".to_string());
    for path in &denied_file_writes {
        lines.push(format!("  (literal {})", sb_quote(path)));
    }
    for path in &denied_folder_writes {
        lines.push(format!("  (subpath {})", sb_quote(path)));
    }
    lines.push(")".to_string());
    // Credentials are unreadable. The engine supplies invocation-time npm/Cargo
    // configuration/credential paths and pinned writable ancestors (see `script_env_main`).
    lines.push(read_denials(&home_real));
    for index in 0..NPM_CONFIG_PARAMS {
        let param = format!("NPM_CONFIG_{index}");
        lines.push(format!(
            "(if (and (param \"{param}\") (not (string=? (param \"{param}\") \"\"))) (deny file-read* (literal (param \"{param}\"))))"
        ));
        lines.push(format!(
            "(if (and (param \"{param}\") (not (string=? (param \"{param}\") \"\"))) (deny file-write* (literal (param \"{param}\"))))"
        ));
        lines.push(format!(
            "(if (and (param \"{param}\") (not (string=? (param \"{param}\") \"\"))) (deny file-clone (literal (param \"{param}\"))))"
        ));
    }
    for index in 0..CARGO_CRED_PARAMS {
        let param = format!("CARGO_CRED_{index}");
        lines.push(format!(
            "(if (and (param \"{param}\") (not (string=? (param \"{param}\") \"\"))) (deny file-read* (literal (param \"{param}\"))))"
        ));
        lines.push(format!(
            "(if (and (param \"{param}\") (not (string=? (param \"{param}\") \"\"))) (deny file-write* (literal (param \"{param}\"))))"
        ));
        lines.push(format!(
            "(if (and (param \"{param}\") (not (string=? (param \"{param}\") \"\"))) (deny file-clone (literal (param \"{param}\"))))"
        ));
    }
    for index in 0..CARGO_CFG_PARAMS {
        let param = format!("CARGO_CFG_{index}");
        lines.push(format!(
            "(if (and (param \"{param}\") (not (string=? (param \"{param}\") \"\"))) (deny file-write* (literal (param \"{param}\"))))"
        ));
    }
    for index in 0..CLONE_DENY_PARAMS {
        let param = format!("CLONE_DENY_{index}");
        lines.push(format!(
            "(if (and (param \"{param}\") (not (string=? (param \"{param}\") \"\"))) (deny file-clone (literal (param \"{param}\"))))"
        ));
    }
    for index in 0..PINNED_ANCESTOR_PARAMS {
        let param = format!("PINNED_ANCESTOR_{index}");
        lines.push(format!(
            "(if (and (param \"{param}\") (not (string=? (param \"{param}\") \"\"))) (deny file-write-unlink file-write-create (literal (param \"{param}\"))))"
        ));
    }
    lines.push(String::new());
    lines.join("\n")
}

pub fn sandbox_available() -> bool {
    if !cfg!(target_os = "macos") {
        return false;
    }
    if !is_executable(Path::new(SANDBOX)) {
        return false;
    }
    Command::new(SANDBOX)
        .args(["-p", "(version 1)(allow default)", "/usr/bin/true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

// --- initiator & global IP checks ------------------------------------------

pub fn initiator(mut pid: i32) -> Option<String> {
    let output = Command::new("/bin/ps")
        .args(["-axo", "pid=,ppid=,command="])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut table = std::collections::HashMap::new();
    for line in stdout.lines() {
        let trimmed = line.trim_start();
        let Some((p_str, after_pid)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        let Some((pp_str, cmd)) = after_pid.trim_start().split_once(char::is_whitespace) else {
            continue;
        };
        if let (Ok(p), Ok(pp)) = (p_str.parse::<i32>(), pp_str.parse::<i32>()) {
            table.insert(p, (pp, cmd.trim_start().to_string()));
        }
    }
    for _ in 0..32 {
        let (ppid, cmd) = table.get(&pid)?;
        let snippet: String = cmd.chars().take(512).collect();
        for (label, pattern) in AGENT_PATTERNS.iter() {
            if pattern.is_match(&snippet) {
                return Some((*label).to_string());
            }
        }
        pid = *ppid;
    }
    None
}

pub fn is_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_global_v4(v4),
        IpAddr::V6(v6) => is_global_v6(v6),
    }
}

fn is_global_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(o[0] == 0
        || o[0] == 10
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || o[0] == 127
        || (o[0] == 169 && o[1] == 254)
        || (o[0] == 172 && (o[1] & 0xf0) == 16)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0 && o[3] != 9 && o[3] != 10)
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        || o[0] >= 224)
}

fn is_global_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_global_v4(v4);
    }
    let s = ip.segments();
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || (s[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
        || (s[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
        || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
        || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001)
        || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
        || s[0] == 0x2002
    // 6to4
    {
        return false;
    }
    if s[0] == 0x2001 && (s[1] & 0xfe00) == 0 {
        // 2001::/23 IETF protocol assignments (non-global except specific allocations)
        let allowed_ietf = (s == [0x2001, 1, 0, 0, 0, 0, 0, 1])
            || (s == [0x2001, 1, 0, 0, 0, 0, 0, 2])
            || s[1] == 3
            || (s[1] == 4 && s[2] == 0x0112)
            || (s[1] & 0xfff0) == 0x0020
            || (s[1] & 0xfff0) == 0x0030;
        return allowed_ietf;
    }
    true
}

pub fn resolve_address(host: &str, port: u16, allow_private: bool) -> io::Result<SocketAddr> {
    let addrs = (host, port).to_socket_addrs()?;
    for addr in addrs {
        if allow_private || is_global_ip(addr.ip()) {
            return Ok(addr);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "No public address",
    ))
}

// --- Guard trait and Script Guard ------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyDecision {
    Allow,
    Denied,
    Unauthenticated,
}

pub trait ProxyGuard: Send + Sync {
    fn error_code(&self) -> &'static str;
    fn refusal_text(&self) -> &'static str;
    fn decide(&self, token: Option<&str>, host: &str, port: u16) -> bool;
    fn check_request(&self, token: Option<&str>, host: &str, port: u16) -> ProxyDecision {
        if self.decide(token, host, port) {
            ProxyDecision::Allow
        } else {
            ProxyDecision::Denied
        }
    }
    fn resolve(&self, host: &str, port: u16) -> io::Result<SocketAddr>;
    /// An approved HTTPS tunnel was closed because its TLS ClientHello asked the
    /// destination for `sni_host` instead of the approved CONNECT host.
    fn tunnel_refused(&self, _token: Option<&str>, _sni_host: &str, _port: u16) {}
}

#[derive(Clone)]
struct RunInfo {
    token_mac: TokenMac,
    package: Option<String>,
    version: Option<String>,
    event: Option<String>,
    project: Option<String>,
    agent: Option<String>,
    started: Instant,
}

#[derive(Clone)]
struct BlockedRow {
    key: (Option<String>, Option<String>, String, u16),
    id: String,
    time: String,
    package: Option<String>,
    package_version: Option<String>,
    event: Option<String>,
    agent: Option<String>,
    project: Option<String>,
    host: String,
    port: u16,
    count: u64,
    message: String,
}

struct GuardState {
    runs: VecDeque<RunInfo>,
    blocked: VecDeque<BlockedRow>,
    exceptions: BTreeSet<(String, String)>,
}

pub struct Guard {
    pub path: PathBuf,
    pub allow_private: bool,
    pub ports: Vec<u16>,
    pub log: Option<EventLog>,
    state: Mutex<GuardState>,
}

impl Guard {
    pub fn new(
        directory: impl AsRef<Path>,
        allow_private: bool,
        ports: Vec<u16>,
        log: Option<EventLog>,
    ) -> Self {
        let path = directory.as_ref().join("exceptions.json");
        let mut exceptions = BTreeSet::new();
        if let Ok(raw) = fs::read(&path) {
            if let Ok(Value::Array(rows)) = serde_json::from_slice::<Value>(&raw) {
                for row in rows {
                    if let (Some(pkg), Some(host)) = (
                        row.get("package").and_then(|v| v.as_str()),
                        row.get("host").and_then(|v| v.as_str()),
                    ) {
                        if is_valid_package(pkg) && is_valid_host(host) {
                            exceptions.insert((pkg.to_string(), host.to_string()));
                        }
                    }
                }
            }
        }
        Self {
            path,
            allow_private,
            ports,
            log,
            state: Mutex::new(GuardState {
                runs: VecDeque::new(),
                blocked: VecDeque::new(),
                exceptions,
            }),
        }
    }

    pub fn register(
        &self,
        package: Option<&str>,
        version: Option<&str>,
        event: Option<&str>,
        project: Option<&str>,
        agent: Option<String>,
    ) -> String {
        let token = random_hex(16);
        let valid_pkg = package
            .filter(|p| is_valid_package(p))
            .map(|p| p.chars().take(214).collect());
        let ver = version
            .filter(|v| !v.is_empty())
            .map(|v| v.chars().take(64).collect());
        let ev = event
            .filter(|e| !e.is_empty())
            .map(|e| e.chars().take(32).collect());
        let proj = project
            .filter(|p| !p.is_empty())
            .map(|p| p.chars().take(1024).collect());
        let token_mac = keyed_mac(token.as_bytes());
        let info = RunInfo {
            token_mac,
            package: valid_pkg,
            version: ver,
            event: ev,
            project: proj,
            agent,
            started: Instant::now(),
        };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.runs.push_back(info);
        while st.runs.len() > MAX_RUNS
            || st
                .runs
                .front()
                .is_some_and(|r| r.started.elapsed() > RUN_TTL)
        {
            st.runs.pop_front();
        }
        token
    }

    /// Revoke all currently issued per-run tokens (for example on runtime shutdown).
    pub fn revoke_all(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.runs.clear();
    }

    fn lookup_active_run_mac(st: &GuardState, candidate: &TokenMac) -> Option<RunInfo> {
        let mut matched: Option<RunInfo> = None;
        for run in &st.runs {
            if run.token_mac == *candidate && run.started.elapsed() <= RUN_TTL {
                matched = Some(run.clone());
            }
        }
        matched
    }

    pub fn decide_detail(&self, token: Option<&str>, host_raw: &str, port: u16) -> bool {
        self.check_request_detail(token, host_raw, port) == ProxyDecision::Allow
    }

    fn check_request_detail(
        &self,
        token: Option<&str>,
        host_raw: &str,
        port: u16,
    ) -> ProxyDecision {
        // Validate width/alphabet and compute the keyed MAC once before acquiring the lock.
        let Some(candidate) = candidate_token_mac(token) else {
            return ProxyDecision::Unauthenticated;
        };
        let host = host_raw.to_ascii_lowercase();
        let host = host.trim_end_matches('.');
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(run) = Self::lookup_active_run_mac(&st, &candidate) else {
            // Reject missing, forged, or expired tokens for ALL hosts (including
            // DEFAULT_HOSTS) without polluting blocked-connection logs.
            return ProxyDecision::Unauthenticated;
        };
        let pkg = run.package.as_deref();
        let allowed = self.ports.contains(&port)
            && is_valid_host(host)
            && (DEFAULT_HOSTS.contains(&host)
                || pkg.is_some_and(|p| {
                    package_default_hosts(p).contains(&host)
                        || st.exceptions.contains(&(p.to_string(), host.to_string()))
                }));
        if !allowed {
            let host_clipped: String = host.chars().take(253).collect();
            self.record_blocked(&mut st, Some(&run), &host_clipped, port);
            ProxyDecision::Denied
        } else {
            ProxyDecision::Allow
        }
    }

    fn record_blocked(&self, st: &mut GuardState, run: Option<&RunInfo>, host: &str, port: u16) {
        let pkg = run.and_then(|r| r.package.clone());
        let ver = run.and_then(|r| r.version.clone());
        let ev = run.and_then(|r| r.event.clone());
        let agent = run.and_then(|r| r.agent.clone());
        let project = run.and_then(|r| r.project.clone());
        let key = (pkg.clone(), ver.clone(), host.to_string(), port);
        let name = pkg.as_ref().map(|p| match ver.as_ref() {
            Some(v) => format!("{p}@{v}"),
            None => p.clone(),
        });
        let script = format!("{} script", ev.as_deref().unwrap_or("install"));
        let subject = match (&agent, &name) {
            (Some(a), Some(n)) => format!("{a} started an install of {n}, whose {script}"),
            (None, Some(n)) => format!("The {script} of {n}"),
            _ => "A package install script".to_string(),
        };
        let dest = if host.is_empty() {
            "an unnamed destination"
        } else {
            host
        };
        let message = format!(
            "{subject} tried to connect to {dest}. BoxCop blocked the connection because package install scripts can only reach approved destinations."
        );

        if let Some(ref log) = self.log {
            let mut entry = Map::new();
            entry.insert("kind".into(), Value::String("script".into()));
            entry.insert(
                "package".into(),
                pkg.clone().map(Value::String).unwrap_or(Value::Null),
            );
            entry.insert(
                "package_version".into(),
                ver.clone().map(Value::String).unwrap_or(Value::Null),
            );
            entry.insert(
                "agent".into(),
                agent.clone().map(Value::String).unwrap_or(Value::Null),
            );
            entry.insert("host".into(), Value::String(host.to_string()));
            entry.insert("port".into(), Value::Number(port.into()));
            entry.insert("message".into(), Value::String(message.clone()));
            let repeat_key = format!(
                "script|{}|{}|{}|{}",
                pkg.as_deref().unwrap_or("None"),
                ver.as_deref().unwrap_or("None"),
                host,
                port
            );
            log.append(entry, Some(&repeat_key));
        }

        let now_str = format_iso_utc_secs(Utc::now());
        for item in &mut st.blocked {
            if item.key == key {
                item.count += 1;
                item.time = now_str;
                return;
            }
        }
        st.blocked.push_front(BlockedRow {
            key,
            id: random_hex(8),
            time: now_str,
            package: pkg,
            package_version: ver,
            event: ev,
            agent,
            project,
            host: host.to_string(),
            port,
            count: 1,
            message,
        });
        while st.blocked.len() > 50 {
            st.blocked.pop_back();
        }
    }

    pub fn change(&self, action: &str, package: &str, host_raw: &str) -> Result<(), String> {
        let host = host_raw.to_ascii_lowercase();
        let host = host.trim_end_matches('.');
        if !is_valid_package(package) || !is_valid_host(host) {
            return Err("Choose a package name and a destination hostname".into());
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let pair = (package.to_string(), host.to_string());
        if action == "allow" {
            st.exceptions.insert(pair);
            st.blocked
                .retain(|item| !(item.package.as_deref() == Some(package) && item.host == host));
        } else {
            st.exceptions.remove(&pair);
        }
        let rows: Vec<Value> = st
            .exceptions
            .iter()
            .map(|(p, h)| json!({"package": p, "host": h}))
            .collect();
        let encoded = canonical(&Value::Array(rows))?;
        atomic_write(&self.path, &encoded).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn snapshot(&self) -> (Vec<Value>, Vec<Value>) {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let blocked = st
            .blocked
            .iter()
            .map(|item| {
                json!({
                    "id": item.id,
                    "time": item.time,
                    "package": item.package,
                    "package_version": item.package_version,
                    "event": item.event,
                    "agent": item.agent,
                    "project": item.project,
                    "host": item.host,
                    "port": item.port,
                    "count": item.count,
                    "message": item.message,
                })
            })
            .collect();
        let exceptions = st
            .exceptions
            .iter()
            .map(|(p, h)| json!({"package": p, "host": h}))
            .collect();
        (blocked, exceptions)
    }

    pub fn address(&self, host: &str, port: u16) -> io::Result<SocketAddr> {
        resolve_address(host, port, self.allow_private)
    }
}

impl ProxyGuard for Guard {
    fn error_code(&self) -> &'static str {
        "BOXCOP_INSTALL_SCRIPT_NETWORK"
    }

    fn refusal_text(&self) -> &'static str {
        "BoxCop blocked this destination for package install scripts. Allow it in BoxCop if it is expected."
    }

    fn decide(&self, token: Option<&str>, host: &str, port: u16) -> bool {
        self.decide_detail(token, host, port)
    }

    fn check_request(&self, token: Option<&str>, host: &str, port: u16) -> ProxyDecision {
        self.check_request_detail(token, host, port)
    }

    fn resolve(&self, host: &str, port: u16) -> io::Result<SocketAddr> {
        self.address(host, port)
    }

    fn tunnel_refused(&self, token: Option<&str>, sni_host: &str, port: u16) {
        let Some(candidate) = candidate_token_mac(token) else {
            return;
        };
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(run) = Self::lookup_active_run_mac(&st, &candidate) {
            self.record_blocked(&mut st, Some(&run), sni_host, port);
        }
    }
}

#[allow(clippy::unnecessary_cast)]
fn duration_to_timespec(duration: Duration) -> Timespec {
    Timespec {
        tv_sec: duration.as_secs() as _,
        tv_nsec: duration.subsec_nanos() as _,
    }
}

fn poll_fd_until(
    fd: BorrowedFd<'_>,
    events: PollFlags,
    deadline: Instant,
    stop: Option<&AtomicBool>,
) -> bool {
    loop {
        if stop.is_some_and(|s| s.load(Ordering::Acquire)) {
            return false;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return false;
        }
        let wait = if stop.is_some() {
            remaining.min(Duration::from_millis(50))
        } else {
            remaining
        };
        let ts = duration_to_timespec(wait);
        let mut fds = [PollFd::new(&fd, events)];
        match poll(&mut fds, Some(&ts)) {
            Ok(0) => continue,
            Ok(_) => {
                let rev = fds[0].revents();
                return !rev.is_empty() && !rev.contains(PollFlags::NVAL);
            }
            Err(rustix::io::Errno::INTR) => continue,
            Err(_) => return false,
        }
    }
}

fn write_all_with_deadline<W: Write + AsFd>(
    stream: &mut W,
    mut data: &[u8],
    deadline: Instant,
    stop: Option<&AtomicBool>,
) -> io::Result<()> {
    while !data.is_empty() {
        if !poll_fd_until(stream.as_fd(), PollFlags::OUT, deadline, stop) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "write deadline exceeded",
            ));
        }
        match stream.write(data) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "write zero")),
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    stream.flush()
}

pub(crate) struct DeadlineReader<T> {
    inner: T,
    deadline: Instant,
    stop: Option<Arc<AtomicBool>>,
}

impl<T> DeadlineReader<T> {
    pub(crate) fn new(inner: T, deadline: Instant, stop: Option<Arc<AtomicBool>>) -> Self {
        Self {
            inner,
            deadline,
            stop,
        }
    }
}

impl<T: Read + AsFd> Read for DeadlineReader<T> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if !poll_fd_until(
                self.inner.as_fd(),
                PollFlags::IN,
                self.deadline,
                self.stop.as_deref(),
            ) {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "read deadline exceeded",
                ));
            }
            match self.inner.read(buf) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                other => return other,
            }
        }
    }
}

// --- ProxyServer (CONNECT + forward HTTP) ----------------------------------

pub struct ProxyServer {
    pub port: u16,
    identity: ProxyIdentity,
    stop: Arc<AtomicBool>,
    wake: Mutex<Option<UnixStream>>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl ProxyServer {
    pub fn start(guard: Arc<dyn ProxyGuard>, port: u16) -> io::Result<Self> {
        let (listener, actual_port) = bind_loopback(port)?;
        listener.set_nonblocking(true)?;
        let (wake_tx, wake_rx) = UnixStream::pair()?;
        wake_tx.set_nonblocking(true)?;
        wake_rx.set_nonblocking(true)?;
        let identity = ProxyIdentity::generate(actual_port);
        let id_clone = identity.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let slots = Arc::new(Semaphore::new(64));
        let stop_clone = stop.clone();
        let handle = thread::Builder::new()
            .name("boxcop-script-proxy".to_string())
            .spawn(move || {
                Self::serve_loop(listener, wake_rx, guard, id_clone, slots, stop_clone);
            })?;
        Ok(Self {
            port: actual_port,
            identity,
            stop,
            wake: Mutex::new(Some(wake_tx)),
            handle: Mutex::new(Some(handle)),
        })
    }

    pub fn identity(&self) -> ProxyIdentity {
        self.identity.clone()
    }

    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(mut tx) = self.wake.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = tx.write_all(&[1]);
        }
        if let Some(h) = self.handle.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = h.join();
        }
    }

    fn serve_loop(
        listener: TcpListener,
        wake_rx: UnixStream,
        guard: Arc<dyn ProxyGuard>,
        identity: ProxyIdentity,
        slots: Arc<Semaphore>,
        stop: Arc<AtomicBool>,
    ) {
        let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        while !stop.load(Ordering::SeqCst) {
            let mut fds = [
                PollFd::new(&listener, PollFlags::IN),
                PollFd::new(&wake_rx, PollFlags::IN),
            ];
            match poll(&mut fds, None) {
                Ok(_) => {}
                Err(rustix::io::Errno::INTR) => continue,
                Err(_) => {
                    accept_backoff();
                    continue;
                }
            }
            if stop.load(Ordering::SeqCst) || !fds[1].revents().is_empty() {
                break;
            }
            if !fds[0].revents().is_empty() {
                loop {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    match listener.accept() {
                        Ok((stream, _)) => {
                            if stream.set_nonblocking(false).is_err() {
                                continue;
                            }
                            let Some(permit) = connections.try_acquire() else {
                                continue;
                            };
                            let g = guard.clone();
                            let id = identity.clone();
                            let s = slots.clone();
                            let st = stop.clone();
                            let _ = thread::Builder::new()
                                .name("boxcop-script-proxy-conn".to_string())
                                .spawn(move || {
                                    let _permit = permit;
                                    handle_proxy_connection(stream, g, id, s, st);
                                });
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            accept_backoff();
                            break;
                        }
                    }
                }
            }
        }
    }
}

impl Drop for ProxyServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn proxy_token(req: &HttpRequest) -> Option<String> {
    if req.header_count("Proxy-Authorization") != 1 {
        return None;
    }
    let header = req.header("Proxy-Authorization")?;
    let (scheme, value) = header.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let trimmed = value.trim();
    // `boxcop:` (7 bytes) + 32 lowercase hex chars = 39 bytes = 52 base64 chars.
    if trimmed.len() != 52 {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (user, tok) = text.split_once(':')?;
    if user != "boxcop" || !is_hex_len(tok, 32) {
        return None;
    }
    Some(tok.to_string())
}

fn send_proxy_refusal(stream: &mut TcpStream, guard: &dyn ProxyGuard, status: u16, message: &str) {
    let body = canonical(&json!({"error": guard.error_code(), "message": message}))
        .unwrap_or_else(|_| b"{}".to_vec());
    let len_str = body.len().to_string();
    let _ = write_http_response(
        stream,
        status,
        None,
        &[
            ("Content-Type", "application/json"),
            ("Content-Length", len_str.as_str()),
        ],
        Some(&body),
    );
}

fn parse_target_host_port(netloc: &str, default_port: u16) -> Result<(String, u16), ()> {
    let parsed = Url::parse(&format!("http://{netloc}")).map_err(|_| ())?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(());
    }
    let host = parsed.host_str().ok_or(())?.to_string();
    // The URL parser reports no port for an explicit ":80", its own default for "http".
    let explicit_80 = netloc
        .rsplit_once(':')
        .is_some_and(|(_, port)| port.parse::<u16>() == Ok(80));
    let port = parsed
        .port()
        .unwrap_or(if explicit_80 { 80 } else { default_port });
    Ok((host, port))
}

// --- TLS ClientHello server name ---------------------------------------------

/// Most bytes the proxy will buffer while waiting for a complete ClientHello. Real ones,
/// including post-quantum key shares, are around 2 KiB.
pub const MAX_CLIENT_HELLO: usize = 16 * 1024;
const CLIENT_HELLO_DEADLINE: Duration = Duration::from_secs(10);
const TLS_HANDSHAKE_RECORD: u8 = 0x16;
const TLS_CLIENT_HELLO: u8 = 0x01;
const TLS_MAX_RECORD: usize = 16 * 1024;
const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;

/// What the first bytes a client sent through a tunnel say about its TLS destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientHelloSni {
    /// Well formed so far; the ClientHello is not complete yet.
    Incomplete,
    /// The one host name in the server_name extension, lower-cased, without a trailing dot.
    Host(String),
    /// The bytes do not start a TLS handshake record.
    NotTls,
    /// A TLS handshake that is not one well-formed ClientHello of acceptable size.
    Malformed,
    /// A ClientHello with no server_name extension.
    Missing,
    /// A ClientHello carrying encrypted_client_hello: the name it really asks for is hidden.
    Encrypted,
}

struct TlsCursor<'a>(&'a [u8]);

impl<'a> TlsCursor<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        if self.0.len() < count {
            return None;
        }
        let (head, tail) = self.0.split_at(count);
        self.0 = tail;
        Some(head)
    }

    fn u8(&mut self) -> Option<usize> {
        self.take(1).map(|b| b[0] as usize)
    }

    fn u16(&mut self) -> Option<usize> {
        self.take(2).map(|b| ((b[0] as usize) << 8) | b[1] as usize)
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Read the server name out of the TLS ClientHello at the start of `data`.
///
/// `data` is what the client has sent so far. The ClientHello may be split over several
/// handshake records; anything after it is ignored. Parsing is deliberately strict, so
/// that this proxy and the destination's TLS stack cannot disagree about which name was
/// asked for: every record up to the end of the ClientHello must be a handshake record,
/// the ClientHello must end on a record boundary, and the server_name extension must
/// appear once and hold exactly one DNS host name.
pub fn client_hello_sni(data: &[u8]) -> ClientHelloSni {
    let mut handshake: Vec<u8> = Vec::new();
    let mut needed: Option<usize> = None;
    let mut rest = data;
    let mut first = true;
    while needed.is_none_or(|n| handshake.len() < n) {
        let bad = if first {
            ClientHelloSni::NotTls
        } else {
            ClientHelloSni::Malformed
        };
        if rest.is_empty() {
            return ClientHelloSni::Incomplete;
        }
        if rest[0] != TLS_HANDSHAKE_RECORD
            || rest.get(1).is_some_and(|&major| major != 0x03)
            || rest.get(2).is_some_and(|&minor| minor > 0x04)
        {
            return bad;
        }
        if rest.len() < 5 {
            return ClientHelloSni::Incomplete;
        }
        let length = ((rest[3] as usize) << 8) | rest[4] as usize;
        if length == 0 || length > TLS_MAX_RECORD {
            return ClientHelloSni::Malformed;
        }
        if rest.len() < 5 + length {
            return ClientHelloSni::Incomplete;
        }
        handshake.extend_from_slice(&rest[5..5 + length]);
        rest = &rest[5 + length..];
        first = false;
        if needed.is_none() && handshake.len() >= 4 {
            let body = ((handshake[1] as usize) << 16)
                | ((handshake[2] as usize) << 8)
                | handshake[3] as usize;
            if handshake[0] != TLS_CLIENT_HELLO || 4 + body > MAX_CLIENT_HELLO {
                return ClientHelloSni::Malformed;
            }
            needed = Some(4 + body);
        }
    }
    if Some(handshake.len()) != needed {
        return ClientHelloSni::Malformed;
    }
    client_hello_body_sni(&handshake[4..]).unwrap_or(ClientHelloSni::Malformed)
}

fn client_hello_body_sni(body: &[u8]) -> Option<ClientHelloSni> {
    let mut hello = TlsCursor(body);
    hello.take(2 + 32)?; // legacy_version, random
    let session_id = hello.u8()?;
    if session_id > 32 {
        return None;
    }
    hello.take(session_id)?;
    let cipher_suites = hello.u16()?;
    if cipher_suites < 2 || cipher_suites % 2 != 0 {
        return None;
    }
    hello.take(cipher_suites)?;
    let compression = hello.u8()?;
    if compression == 0 {
        return None;
    }
    hello.take(compression)?;
    if hello.is_empty() {
        return Some(ClientHelloSni::Missing);
    }
    let extensions_length = hello.u16()?;
    let mut extensions = TlsCursor(hello.take(extensions_length)?);
    if !hello.is_empty() {
        return None;
    }
    let mut name: Option<String> = None;
    let mut encrypted = false;
    while !extensions.is_empty() {
        let kind = extensions.u16()? as u16;
        let length = extensions.u16()?;
        let content = extensions.take(length)?;
        match kind {
            EXT_SERVER_NAME => {
                if name.is_some() {
                    return None;
                }
                let mut list = TlsCursor(content);
                let list_length = list.u16()?;
                let mut names = TlsCursor(list.take(list_length)?);
                if !list.is_empty() || names.u8()? != 0 {
                    return None;
                }
                let name_length = names.u16()?;
                let raw = names.take(name_length)?;
                if !names.is_empty() {
                    return None;
                }
                let text = std::str::from_utf8(raw).ok()?.to_ascii_lowercase();
                let host = text.strip_suffix('.').unwrap_or(&text);
                if !is_valid_host(host) {
                    return None;
                }
                name = Some(host.to_string());
            }
            EXT_ENCRYPTED_CLIENT_HELLO => encrypted = true,
            _ => {}
        }
    }
    Some(if encrypted {
        ClientHelloSni::Encrypted
    } else {
        match name {
            Some(host) => ClientHelloSni::Host(host),
            None => ClientHelloSni::Missing,
        }
    })
}

/// Whether a ClientHello server name is the host the tunnel was approved for.
pub fn sni_matches_host(sni: &str, approved: &str) -> bool {
    let approved = approved.strip_suffix('.').unwrap_or(approved);
    let sni = sni.strip_suffix('.').unwrap_or(sni);
    !sni.is_empty() && sni.eq_ignore_ascii_case(approved)
}

/// Collect the client's first bytes until its ClientHello is complete, starting from
/// `buffered`. Returns everything read (to forward verbatim) and what it asked for.
fn read_client_hello(
    client: &mut TcpStream,
    buffered: Vec<u8>,
    stop: &AtomicBool,
) -> (Vec<u8>, ClientHelloSni) {
    let deadline = Instant::now() + CLIENT_HELLO_DEADLINE;
    let mut data = buffered;
    let mut chunk = [0u8; 4096];
    loop {
        if stop.load(Ordering::Acquire) {
            return (data, ClientHelloSni::Malformed);
        }
        let outcome = client_hello_sni(&data);
        if outcome != ClientHelloSni::Incomplete {
            return (data, outcome);
        }
        let room = MAX_CLIENT_HELLO.saturating_sub(data.len()).min(chunk.len());
        let remaining = deadline.saturating_duration_since(Instant::now());
        if room == 0
            || remaining.is_zero()
            || !poll_fd_until(client.as_fd(), PollFlags::IN, deadline, Some(stop))
            || client.set_read_timeout(Some(remaining)).is_err()
        {
            return (data, ClientHelloSni::Malformed);
        }
        match client.read(&mut chunk[..room]) {
            Ok(0) | Err(_) => return (data, ClientHelloSni::Malformed),
            Ok(n) => data.extend_from_slice(&chunk[..n]),
        }
    }
}

fn relay_bidirectional(left: &mut TcpStream, right: &mut TcpStream, stop: &AtomicBool) {
    let mut buf = [0u8; 65536];
    let idle_limit = Duration::from_secs(120);
    let mut last_activity = Instant::now();
    loop {
        if stop.load(Ordering::Acquire) {
            return;
        }
        let remaining = idle_limit.saturating_sub(last_activity.elapsed());
        if remaining.is_zero() {
            return;
        }
        let timeout = duration_to_timespec(remaining.min(Duration::from_millis(100)));
        let (left_revents, right_revents) = {
            let mut fds = [
                PollFd::new(&*left, PollFlags::IN),
                PollFd::new(&*right, PollFlags::IN),
            ];
            match poll(&mut fds, Some(&timeout)) {
                Ok(0) => continue,
                Ok(_) => (fds[0].revents(), fds[1].revents()),
                Err(rustix::io::Errno::INTR) => continue,
                Err(_) => return,
            }
        };
        if stop.load(Ordering::Acquire)
            || left_revents.intersects(PollFlags::ERR | PollFlags::NVAL)
            || right_revents.intersects(PollFlags::ERR | PollFlags::NVAL)
        {
            return;
        }
        if left_revents.intersects(PollFlags::IN | PollFlags::HUP) {
            match left.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    last_activity = Instant::now();
                    if right.write_all(&buf[..n]).is_err() {
                        return;
                    }
                }
            }
        }
        if right_revents.intersects(PollFlags::IN | PollFlags::HUP) {
            match right.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    last_activity = Instant::now();
                    if left.write_all(&buf[..n]).is_err() {
                        return;
                    }
                }
            }
        }
    }
}

pub(crate) fn handle_identity_challenge(
    req: &HttpRequest,
    stream: &mut TcpStream,
    identity: &ProxyIdentity,
) {
    let expected_host = format!("127.0.0.1:{}", identity.port);
    let content_length_ok = req.header_count("Content-Length") <= 1
        && matches!(req.header("Content-Length"), None | Some("0"));
    if req.header_count("Host") != 1
        || req.header("Host") != Some(expected_host.as_str())
        || req.header("Origin").is_some()
        || req.header("Proxy-Authorization").is_some()
        || req.header("Transfer-Encoding").is_some()
        || !content_length_ok
        || req.header_count("X-BoxCop-Challenge") != 1
    {
        let _ = write_http_response(stream, 400, None, &[("Content-Length", "0")], Some(b""));
        return;
    }
    let Some(nonce) = req
        .header("X-BoxCop-Challenge")
        .filter(|n| is_valid_nonce(n))
    else {
        let _ = write_http_response(stream, 400, None, &[("Content-Length", "0")], Some(b""));
        return;
    };
    let proof = identity.proof(nonce);
    let body = proof.as_bytes();
    let len_str = body.len().to_string();
    let _ = write_http_response(
        stream,
        200,
        None,
        &[
            ("Content-Type", "text/plain"),
            ("Cache-Control", "no-store"),
            ("X-Content-Type-Options", "nosniff"),
            ("X-BoxCop-Proof", proof.as_str()),
            ("Content-Length", len_str.as_str()),
        ],
        Some(body),
    );
}

fn handle_proxy_connection(
    mut stream: TcpStream,
    guard: Arc<dyn ProxyGuard>,
    identity: ProxyIdentity,
    slots: Arc<Semaphore>,
    stop: Arc<AtomicBool>,
) {
    if stop.load(Ordering::Acquire) {
        return;
    }
    let _ = stream.set_read_timeout(Some(PROXY_HEADER_DEADLINE));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let Ok(read_clone) = stream.try_clone() else {
        return;
    };
    let header_deadline = Instant::now() + PROXY_HEADER_DEADLINE;
    let mut reader = BufReader::new(DeadlineReader::new(
        read_clone,
        header_deadline,
        Some(stop.clone()),
    ));
    let Ok(Some(req)) = read_http_request(&mut reader) else {
        return;
    };
    if stop.load(Ordering::Acquire) {
        return;
    }

    if req.method == "GET" && req.target == "/_boxcop/identity" {
        handle_identity_challenge(&req, &mut stream, &identity);
        return;
    }

    if req.method == "CONNECT" {
        let Ok((host, port)) = parse_target_host_port(&req.target, 443) else {
            send_proxy_refusal(&mut stream, &*guard, 400, "Unsupported request target");
            return;
        };
        let Some(_slot) = slots.try_acquire() else {
            send_proxy_refusal(&mut stream, &*guard, 503, "The BoxCop proxy is busy");
            return;
        };
        let token = proxy_token(&req);
        match guard.check_request(token.as_deref(), &host, port) {
            ProxyDecision::Allow => {}
            ProxyDecision::Unauthenticated => {
                send_proxy_refusal(&mut stream, &*guard, 403, AUTH_REFUSAL_TEXT);
                return;
            }
            ProxyDecision::Denied => {
                send_proxy_refusal(&mut stream, &*guard, 403, guard.refusal_text());
                return;
            }
        }
        // A tunnel carries bytes this proxy cannot rewrite. Plain HTTP has to arrive as a
        // forward-proxy request, where the Host header is replaced with the approved name.
        if port == 80 {
            send_proxy_refusal(
                &mut stream,
                &*guard,
                403,
                "BoxCop does not tunnel to port 80. Send plain HTTP as a proxy request.",
            );
            return;
        }
        if stop.load(Ordering::Acquire) {
            return;
        }
        let Ok(addr) = guard.resolve(&host, port) else {
            send_proxy_refusal(&mut stream, &*guard, 502, "Destination unavailable");
            return;
        };
        if stop.load(Ordering::Acquire) {
            return;
        }
        let Ok(mut upstream) = TcpStream::connect_timeout(&addr, Duration::from_secs(15)) else {
            send_proxy_refusal(&mut stream, &*guard, 502, "Destination unavailable");
            return;
        };
        // Without this a destination that stops reading would hold the relay, and one of
        // the proxy's slots, for as long as the client kept sending.
        let _ = upstream.set_write_timeout(Some(Duration::from_secs(30)));
        if stop.load(Ordering::Acquire)
            || stream
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .is_err()
            || stream.flush().is_err()
        {
            return;
        }
        // Bytes the BufReader already took from the socket belong to the tunnel.
        let mut buffered = reader.buffer().to_vec();
        drop(reader);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
        if port == 443 {
            // The destination was approved by name, but its addresses are often a shared
            // CDN edge that picks the site from the TLS server name. Nothing the client
            // sends reaches the destination until its ClientHello is seen to ask for the
            // approved host; otherwise an allowed tunnel reaches every site on that edge.
            //
            // Limits: this reads only what TLS sends in the clear. A ClientHello with
            // Encrypted Client Hello hides the real name, so it is refused outright. A
            // client can still send the approved server name and then a different Host
            // header inside the encrypted session (domain fronting); seeing that needs
            // TLS interception, so it is stopped only where the edge itself enforces
            // that the two agree.
            let (data, outcome) = read_client_hello(&mut stream, buffered, &stop);
            let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
            match outcome {
                ClientHelloSni::Host(ref sni) if sni_matches_host(sni, &host) => {}
                ClientHelloSni::Host(sni) => {
                    guard.tunnel_refused(token.as_deref(), &sni, port);
                    return;
                }
                _ => return,
            }
            buffered = data;
        }
        if stop.load(Ordering::Acquire)
            || (!buffered.is_empty() && upstream.write_all(&buffered).is_err())
        {
            return;
        }
        relay_bidirectional(&mut stream, &mut upstream, &stop);
        return;
    }

    if !matches!(
        req.method.as_str(),
        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
    ) {
        send_proxy_refusal(&mut stream, &*guard, 501, "Unsupported method");
        return;
    }

    let parsed = match Url::parse(&req.target) {
        Ok(u) => u,
        Err(_) => {
            send_proxy_refusal(&mut stream, &*guard, 400, "Unsupported proxy request");
            return;
        }
    };
    let host = match parsed.host_str() {
        Some(h) if !h.is_empty() => h.to_string(),
        _ => {
            send_proxy_refusal(&mut stream, &*guard, 400, "Unsupported proxy request");
            return;
        }
    };
    let port = parsed.port().unwrap_or(80);
    if req.header_count("Content-Length") > 1 {
        send_proxy_refusal(&mut stream, &*guard, 400, "Unsupported proxy request");
        return;
    }
    let length: usize = match req.header("Content-Length") {
        None => 0,
        Some(v) => match v.parse::<usize>() {
            Ok(n) => n,
            Err(_) => {
                send_proxy_refusal(&mut stream, &*guard, 400, "Unsupported request target");
                return;
            }
        },
    };
    if parsed.scheme() != "http"
        || req.header("Transfer-Encoding").is_some()
        || length > 64 * 1024 * 1024
    {
        send_proxy_refusal(&mut stream, &*guard, 400, "Unsupported proxy request");
        return;
    }

    let Some(_slot) = slots.try_acquire() else {
        send_proxy_refusal(&mut stream, &*guard, 503, "The BoxCop proxy is busy");
        return;
    };
    match guard.check_request(proxy_token(&req).as_deref(), &host, port) {
        ProxyDecision::Allow => {}
        ProxyDecision::Unauthenticated => {
            send_proxy_refusal(&mut stream, &*guard, 403, AUTH_REFUSAL_TEXT);
            return;
        }
        ProxyDecision::Denied => {
            send_proxy_refusal(&mut stream, &*guard, 403, guard.refusal_text());
            return;
        }
    }
    if stop.load(Ordering::Acquire) {
        return;
    }
    let Ok(addr) = guard.resolve(&host, port) else {
        send_proxy_refusal(&mut stream, &*guard, 502, "Destination unavailable");
        return;
    };
    if stop.load(Ordering::Acquire) {
        return;
    }
    let Ok(mut upstream) = TcpStream::connect_timeout(&addr, Duration::from_secs(15)) else {
        send_proxy_refusal(&mut stream, &*guard, 502, "Destination unavailable");
        return;
    };
    let _ = upstream.set_write_timeout(Some(Duration::from_secs(30)));
    let mut path_and_query = parsed.path().to_string();
    if path_and_query.is_empty() {
        path_and_query.push('/');
    }
    if let Some(q) = parsed.query() {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }
    let mut head_buf = format!("{} {} HTTP/1.0\r\n", req.method, path_and_query);
    // The destination was approved by the request URL, so the origin must see that same
    // name. Forwarding the client's own Host would let it reach any other site served
    // from the approved host's addresses (shared CDN edges route plain HTTP by Host).
    match parsed.port() {
        Some(explicit) => {
            let _ = write!(head_buf, "Host: {host}:{explicit}\r\n");
        }
        None => {
            let _ = write!(head_buf, "Host: {host}\r\n");
        }
    }
    for (name, value) in &req.headers {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "proxy-authorization" | "proxy-connection" | "connection" | "keep-alive"
        ) {
            continue;
        }
        let _ = write!(head_buf, "{name}: {value}\r\n");
    }
    head_buf.push_str("Connection: close\r\n\r\n");
    if upstream.write_all(head_buf.as_bytes()).is_err() {
        return;
    }
    let buffered = reader.buffer().to_vec();
    drop(reader);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let mut remaining = length;
    if !buffered.is_empty() && remaining > 0 {
        let take = buffered.len().min(remaining);
        if upstream.write_all(&buffered[..take]).is_err() {
            return;
        }
        remaining -= take;
    }
    let mut buf = [0u8; 65536];
    while remaining > 0 {
        if !poll_fd_until(
            stream.as_fd(),
            PollFlags::IN,
            Instant::now() + Duration::from_secs(30),
            Some(&stop),
        ) {
            return;
        }
        let to_read = remaining.min(buf.len());
        match stream.read(&mut buf[..to_read]) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                if upstream.write_all(&buf[..n]).is_err() {
                    return;
                }
                remaining -= n;
            }
        }
    }
    let _ = upstream.set_read_timeout(Some(Duration::from_secs(120)));
    loop {
        if !poll_fd_until(
            upstream.as_fd(),
            PollFlags::IN,
            Instant::now() + Duration::from_secs(120),
            Some(&stop),
        ) {
            return;
        }
        match upstream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if stream.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        }
    }
    let _ = stream.flush();
}

// --- ControlServer (Unix domain socket) ------------------------------------

pub type InitiatorFn = Arc<dyn Fn(i32) -> Option<String> + Send + Sync>;
pub type StatusFn = Arc<dyn Fn() -> Value + Send + Sync>;

#[derive(Clone)]
enum ControlMode {
    Script {
        guard: Arc<Guard>,
        initiator_fn: InitiatorFn,
    },
    Registry {
        status_fn: StatusFn,
    },
}

/// Exclusive `flock` guard on a service directory's `control.lock`.
/// Automatically unlocks when dropped.
pub(crate) struct ControlLock(File);

impl Drop for ControlLock {
    fn drop(&mut self) {
        flock_unlock(&self.0);
    }
}

/// Acquire the nonblocking exclusive ownership lock for `socket_path` (`control.lock`)
/// after validating the 100-byte Unix socket path budget.
pub(crate) fn acquire_control_lock(
    socket_path: &Path,
    service_label: &str,
) -> Result<ControlLock, String> {
    if socket_path.as_os_str().as_bytes().len() > 100 {
        return Err(format!(
            "The BoxCop data folder path is too long for {service_label}"
        ));
    }
    let lock_path = socket_path.with_extension("lock");
    if lock_path == socket_path {
        return Err("Invalid control socket path".into());
    }
    let lock_file = open_lock_file(&lock_path).map_err(|e| e.to_string())?;
    let lock_stat = fstat_fd(&lock_file).map_err(|e| e.to_string())?;
    if !lock_stat.is_reg() || lock_stat.uid != current_uid() {
        return Err("Control lock file is not an owned regular file".into());
    }
    if lock_stat.permissions() != 0o600 {
        lock_file
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
    }
    if let Err(e) = flock_exclusive(&lock_file, true) {
        if e.kind() == io::ErrorKind::WouldBlock {
            return Err(format!(
                "Another instance of BoxCop is already running {service_label}; close it and retry"
            ));
        }
        return Err(e.to_string());
    }
    Ok(ControlLock(lock_file))
}

/// Non-blockingly lock an existing `control.lock` inside `directory` without creating
/// the directory or lock file, preserving offline cleanup when no engine is active.
pub(crate) fn try_lock_existing_control(
    directory: &Path,
    folder_label: &str,
    service_label: &str,
) -> Result<Option<ControlLock>, String> {
    match lstat_path(directory) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
        Ok(st) if !st.is_dir() || st.uid != current_uid() => {
            return Err(format!(
                "The BoxCop {folder_label} folder is not private and owned"
            ));
        }
        Ok(_) => {}
    }
    let lock_path = directory.join("control.lock");
    match lstat_path(&lock_path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
        Ok(st) if st.is_symlink() => {
            return Err("Control lock file is not an owned regular file".into());
        }
        Ok(_) => {}
    }
    let opened = rustix::fs::open(
        &lock_path,
        OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(io::Error::from);
    let file = match opened {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let st = fstat_fd(&file).map_err(|e| e.to_string())?;
    if !st.is_reg() || st.uid != current_uid() {
        return Err("Control lock file is not an owned regular file".into());
    }
    match flock_exclusive(&file, true) {
        Ok(()) => Ok(Some(ControlLock(file))),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Err(format!(
            "Another instance of BoxCop is already running {service_label}; close it and retry"
        )),
        Err(e) => Err(e.to_string()),
    }
}

pub struct ControlServer {
    pub path: PathBuf,
    bound_dev: u64,
    bound_ino: u64,
    stop: Arc<AtomicBool>,
    wake: Mutex<Option<UnixStream>>,
    handle: Mutex<Option<JoinHandle<()>>>,
    lock_file: Mutex<Option<ControlLock>>,
}

/// Ensure `directory` exists and is an owned, non-symlink `0o700` directory,
/// tightening drifted permissions via the opened descriptor (`O_NOFOLLOW`).
pub(crate) fn tighten_private_dir(directory: &Path, label: &str) -> Result<(), String> {
    private_directory(directory).map_err(|e| e.to_string())?;
    let dir_file = open_readonly_nofollow(directory)
        .map_err(|_| format!("The BoxCop {label} folder is not private and owned"))?;
    let dir_stat = fstat_fd(&dir_file).map_err(|e| e.to_string())?;
    if !dir_stat.is_dir() || dir_stat.uid != current_uid() {
        return Err(format!(
            "The BoxCop {label} folder is not private and owned"
        ));
    }
    if dir_stat.permissions() != 0o700 {
        dir_file
            .set_permissions(fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn ensure_private_control_dir(dir: &Path, label: &str) -> Result<(), String> {
    let st = lstat_path(dir).map_err(|e| e.to_string())?;
    if !st.is_dir() || st.uid != current_uid() || st.permissions() != 0o700 {
        return Err(format!(
            "The BoxCop {label} folder is not private and owned"
        ));
    }
    Ok(())
}

impl ControlServer {
    pub fn start(
        guard: Arc<Guard>,
        path: PathBuf,
        identity: ProxyIdentity,
        initiator_fn: Option<InitiatorFn>,
    ) -> Result<Self, String> {
        let mode = ControlMode::Script {
            guard,
            initiator_fn: initiator_fn.unwrap_or_else(|| Arc::new(initiator)),
        };
        Self::start_inner(
            mode,
            path,
            identity,
            "script-protection",
            "install-script protection",
            "boxcop-script-control",
            None,
        )
    }

    pub fn start_registry(
        path: PathBuf,
        identity: ProxyIdentity,
        status_fn: StatusFn,
    ) -> Result<Self, String> {
        Self::start_inner(
            ControlMode::Registry { status_fn },
            path,
            identity,
            "package-protection",
            "package protection",
            "boxcop-registry-control",
            None,
        )
    }

    pub(crate) fn start_registry_with_lock(
        path: PathBuf,
        identity: ProxyIdentity,
        status_fn: StatusFn,
        lock: ControlLock,
    ) -> Result<Self, String> {
        Self::start_inner(
            ControlMode::Registry { status_fn },
            path,
            identity,
            "package-protection",
            "package protection",
            "boxcop-registry-control",
            Some(lock),
        )
    }

    fn start_inner(
        mode: ControlMode,
        path: PathBuf,
        identity: ProxyIdentity,
        folder_label: &str,
        service_label: &str,
        thread_prefix: &str,
        existing_lock: Option<ControlLock>,
    ) -> Result<Self, String> {
        if path.as_os_str().as_bytes().len() > 100 {
            return Err(format!(
                "The BoxCop data folder path is too long for {service_label}"
            ));
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| "Invalid control socket path".to_string())?;
        ensure_private_control_dir(parent, folder_label)?;
        let lock_file = match existing_lock {
            Some(lock) => lock,
            None => acquire_control_lock(&path, service_label)?,
        };
        if let Ok(existing) = lstat_path(&path) {
            if !existing.is_socket() || existing.uid != current_uid() {
                return Err("Control socket path is not an owned socket".into());
            }
            fs::remove_file(&path).map_err(|e| e.to_string())?;
        }
        let listener = UnixListener::bind(&path).map_err(|e| e.to_string())?;
        type ControlParts = (u64, u64, Arc<AtomicBool>, UnixStream, JoinHandle<()>);
        let conn_thread_name = format!("{thread_prefix}-conn");
        let setup = (|| -> Result<ControlParts, String> {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
                .map_err(|e| e.to_string())?;
            let bound = lstat_path(&path).map_err(|e| e.to_string())?;
            if !bound.is_socket() || bound.uid != current_uid() {
                return Err("Control socket changed during initialization".into());
            }
            listener.set_nonblocking(true).map_err(|e| e.to_string())?;
            let (wake_tx, wake_rx) = UnixStream::pair().map_err(|e| e.to_string())?;
            wake_tx.set_nonblocking(true).map_err(|e| e.to_string())?;
            wake_rx.set_nonblocking(true).map_err(|e| e.to_string())?;
            let stop = Arc::new(AtomicBool::new(false));
            let stop_clone = stop.clone();
            let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
            let handle = thread::Builder::new()
                .name(thread_prefix.to_string())
                .spawn(move || {
                    while !stop_clone.load(Ordering::SeqCst) {
                        let mut fds = [
                            PollFd::new(&listener, PollFlags::IN),
                            PollFd::new(&wake_rx, PollFlags::IN),
                        ];
                        match poll(&mut fds, None) {
                            Ok(_) => {}
                            Err(rustix::io::Errno::INTR) => continue,
                            Err(_) => {
                                accept_backoff();
                                continue;
                            }
                        }
                        if stop_clone.load(Ordering::SeqCst) || !fds[1].revents().is_empty() {
                            break;
                        }
                        if !fds[0].revents().is_empty() {
                            loop {
                                if stop_clone.load(Ordering::SeqCst) {
                                    break;
                                }
                                match listener.accept() {
                                    Ok((stream, _)) => {
                                        if stream.set_nonblocking(false).is_err() {
                                            continue;
                                        }
                                        let Some(permit) = connections.try_acquire() else {
                                            continue;
                                        };
                                        let m = mode.clone();
                                        let id = identity.clone();
                                        let st = stop_clone.clone();
                                        let _ = thread::Builder::new()
                                            .name(conn_thread_name.clone())
                                            .spawn(move || {
                                                let _permit = permit;
                                                handle_control_connection(stream, m, id, st);
                                            });
                                    }
                                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                    Err(_) => {
                                        accept_backoff();
                                        break;
                                    }
                                }
                            }
                        }
                    }
                })
                .map_err(|e| e.to_string())?;
            Ok((bound.dev, bound.ino, stop, wake_tx, handle))
        })();
        let (bound_dev, bound_ino, stop, wake_tx, handle) = match setup {
            Ok(parts) => parts,
            Err(err) => {
                if let Ok(st) = lstat_path(&path) {
                    if st.is_socket() && st.uid == current_uid() {
                        let _ = fs::remove_file(&path);
                    }
                }
                drop(lock_file);
                return Err(err);
            }
        };
        Ok(Self {
            path,
            bound_dev,
            bound_ino,
            stop,
            wake: Mutex::new(Some(wake_tx)),
            handle: Mutex::new(Some(handle)),
            lock_file: Mutex::new(Some(lock_file)),
        })
    }

    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(mut tx) = self.wake.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = tx.write_all(&[1]);
        }
        if let Some(h) = self.handle.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = h.join();
        }
        // Only remove the socket once, while still holding the ownership lock, and
        // only if its device/inode still match the socket this instance bound.
        if let Some(lock) = self
            .lock_file
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            if let Ok(st) = lstat_path(&self.path) {
                if st.is_socket() && st.dev == self.bound_dev && st.ino == self.bound_ino {
                    let _ = fs::remove_file(&self.path);
                }
            }
            drop(lock);
        }
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(target_os = "macos")]
fn peer_pid(stream: &UnixStream) -> Option<i32> {
    nix::sys::socket::getsockopt(stream, nix::sys::socket::sockopt::LocalPeerPid).ok()
}

#[cfg(not(target_os = "macos"))]
fn peer_pid(_stream: &UnixStream) -> Option<i32> {
    None
}

#[cfg(target_os = "macos")]
fn peer_uid(stream: &UnixStream) -> Option<u32> {
    nix::sys::socket::getsockopt(stream, nix::sys::socket::sockopt::LocalPeerCred)
        .ok()
        .map(|c| c.uid())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn peer_uid(stream: &UnixStream) -> Option<u32> {
    nix::sys::socket::getsockopt(stream, nix::sys::socket::sockopt::PeerCredentials)
        .ok()
        .map(|c| c.uid())
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "android")))]
fn peer_uid(_stream: &UnixStream) -> Option<u32> {
    None
}

fn handle_control_connection(
    mut stream: UnixStream,
    mode: ControlMode,
    identity: ProxyIdentity,
    stop: Arc<AtomicBool>,
) {
    if stop.load(Ordering::Acquire) {
        return;
    }
    let deadline = Instant::now() + CONTROL_REQUEST_DEADLINE;
    let _ = stream.set_read_timeout(Some(CONTROL_REQUEST_DEADLINE));
    let _ = stream.set_write_timeout(Some(CONTROL_REQUEST_DEADLINE));
    if peer_uid(&stream) != Some(current_uid()) {
        return;
    }
    let Ok(read_clone) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(DeadlineReader::new(
        read_clone,
        deadline,
        Some(stop.clone()),
    ));
    let Ok(Some(req)) = read_http_request(&mut reader) else {
        return;
    };
    if stop.load(Ordering::Acquire) {
        return;
    }
    if req.header("Origin").is_some() || req.header("Transfer-Encoding").is_some() {
        let _ = write_http_response(
            &mut stream,
            400,
            None,
            &[("Content-Length", "0")],
            Some(b""),
        );
        return;
    }
    let res: Result<(&'static str, Vec<u8>), ()> = if req.method == "GET" && req.target == "/probe"
    {
        (|| {
            if req.header_count("Content-Length") > 1
                || !matches!(req.header("Content-Length"), None | Some("0"))
                || req.header_count("X-BoxCop-Challenge") != 1
            {
                return Err(());
            }
            let nonce = req
                .header("X-BoxCop-Challenge")
                .filter(|n| is_valid_nonce(n))
                .ok_or(())?;
            let proof = identity.proof(nonce);
            Ok((
                "text/plain",
                format!("{} {proof}", identity.port).into_bytes(),
            ))
        })()
    } else if req.method == "GET" && req.target == "/status" {
        match mode {
            ControlMode::Registry { ref status_fn } => (|| {
                if req.header_count("Content-Length") > 1
                    || !matches!(req.header("Content-Length"), None | Some("0"))
                    || req.header_count("X-BoxCop-Challenge") != 1
                {
                    return Err(());
                }
                let nonce = req
                    .header("X-BoxCop-Challenge")
                    .filter(|n| is_valid_nonce(n))
                    .ok_or(())?;
                if stop.load(Ordering::Acquire) {
                    return Err(());
                }
                let proof = identity.proof(nonce);
                let body = canonical(&json!({
                    "port": identity.port,
                    "proof": proof,
                    "status": status_fn(),
                }))
                .map_err(|_| ())?;
                Ok(("application/json", body))
            })(),
            ControlMode::Script { .. } => Err(()),
        }
    } else if req.method == "POST" && req.target == "/run" {
        match mode {
            ControlMode::Script {
                ref guard,
                ref initiator_fn,
            } => (|| {
                if req.header_count("Content-Length") > 1 {
                    return Err(());
                }
                let len: usize = req
                    .header("Content-Length")
                    .unwrap_or("0")
                    .parse()
                    .map_err(|_| ())?;
                if len > 8192 {
                    return Err(());
                }
                let mut body = vec![0u8; len];
                reader.read_exact(&mut body).map_err(|_| ())?;
                if stop.load(Ordering::Acquire) {
                    return Err(());
                }
                let mut form = std::collections::HashMap::new();
                for (k, v) in url::form_urlencoded::parse(&body) {
                    if form.insert(k.into_owned(), v.into_owned()).is_some() {
                        return Err(());
                    }
                }
                let nonce = form
                    .get("nonce")
                    .map(String::as_str)
                    .filter(|n| is_valid_nonce(n))
                    .ok_or(())?;
                let agent = peer_pid(&stream).and_then(|pid| initiator_fn(pid));
                if stop.load(Ordering::Acquire) {
                    return Err(());
                }
                let token = guard.register(
                    form.get("package").map(|s| s.as_str()),
                    form.get("version").map(|s| s.as_str()),
                    form.get("event").map(|s| s.as_str()),
                    form.get("project").map(|s| s.as_str()),
                    agent,
                );
                let proof = identity.proof(nonce);
                Ok((
                    "text/plain",
                    format!("{} {token} {proof}", identity.port).into_bytes(),
                ))
            })(),
            ControlMode::Registry { .. } => Err(()),
        }
    } else {
        Err(())
    };
    if stop.load(Ordering::Acquire) {
        return;
    }
    match res {
        Ok((content_type, body)) => {
            let ls = body.len().to_string();
            let _ = write_http_response(
                &mut stream,
                200,
                None,
                &[
                    ("Content-Type", content_type),
                    ("Cache-Control", "no-store"),
                    ("X-Content-Type-Options", "nosniff"),
                    ("Content-Length", ls.as_str()),
                ],
                Some(&body),
            );
        }
        Err(()) => {
            let _ = write_http_response(
                &mut stream,
                400,
                None,
                &[("Content-Length", "0")],
                Some(b""),
            );
        }
    }
}

fn connect_unix_timeout(path: &Path, deadline: Instant) -> Option<UnixStream> {
    use nix::sys::socket::{
        connect, getsockopt, socket, sockopt, AddressFamily, SockFlag, SockType, UnixAddr,
    };
    let addr = UnixAddr::new(path).ok()?;
    let fd = socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::empty(),
        None,
    )
    .ok()?;
    let _ = fcntl_setfd(&fd, FdFlags::CLOEXEC);
    let stream = UnixStream::from(fd);
    stream.set_nonblocking(true).ok()?;
    match connect(stream.as_raw_fd(), &addr) {
        Ok(()) => {}
        Err(nix::errno::Errno::EINPROGRESS | nix::errno::Errno::EAGAIN) => {
            if !poll_fd_until(stream.as_fd(), PollFlags::OUT, deadline, None) {
                return None;
            }
            if getsockopt(&stream, sockopt::SocketError).ok()? != 0 {
                return None;
            }
        }
        Err(_) => return None,
    }
    stream.set_nonblocking(false).ok()?;
    Some(stream)
}

type HttpResponseParts = (u16, Vec<(String, String)>, String);

fn read_bounded_http_response<R: Read + AsFd>(
    stream: &mut R,
    limit: usize,
    deadline: Instant,
) -> Option<HttpResponseParts> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 512];
    while raw.len() <= limit {
        if !poll_fd_until(stream.as_fd(), PollFlags::IN, deadline, None) {
            return None;
        }
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                let take = n.min(limit + 1 - raw.len());
                raw.extend_from_slice(&buf[..take]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return None,
        }
    }
    if raw.len() > limit {
        return None;
    }
    let text = String::from_utf8(raw).ok()?;
    let (head, body) = text.split_once("\r\n\r\n")?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next()?;
    let (version, rest) = status_line.split_once(' ')?;
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return None;
    }
    let code_str = rest.split_once(' ').map(|(c, _)| c).unwrap_or(rest);
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let code: u16 = code_str.parse().ok()?;
    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    for line in lines {
        let (k, v) = line.split_once(':')?;
        let name = k.trim();
        if name.is_empty() {
            return None;
        }
        let val = v.trim();
        if name.eq_ignore_ascii_case("Transfer-Encoding") {
            return None;
        }
        if name.eq_ignore_ascii_case("Content-Length") {
            if content_length.is_some() {
                return None;
            }
            content_length = Some(val.parse::<usize>().ok()?);
        }
        headers.push((name.to_string(), val.to_string()));
    }
    if let Some(cl) = content_length {
        if body.len() != cl {
            return None;
        }
    }
    Some((code, headers, body.to_string()))
}

fn check_private_control_socket(directory: &Path) -> Option<PathBuf> {
    let dir_stat = lstat_path(directory).ok()?;
    let uid = current_uid();
    if !dir_stat.is_dir() || dir_stat.uid != uid || dir_stat.permissions() != 0o700 {
        return None;
    }
    let sock_path = directory.join("control.sock");
    let sock_stat = lstat_path(&sock_path).ok()?;
    if !sock_stat.is_socket() || sock_stat.uid != uid || sock_stat.permissions() != 0o600 {
        return None;
    }
    Some(sock_path)
}

/// Discover the containment proxy port and an expected HMAC proof via the private
/// Unix control socket without allocating a run token.
pub fn probe_control_socket(directory: &Path, nonce: &str) -> Option<(u16, String)> {
    if !is_valid_nonce(nonce) {
        return None;
    }
    let deadline = Instant::now() + PROBE_TIMEOUT;
    let sock_path = check_private_control_socket(directory)?;
    let mut stream = connect_unix_timeout(&sock_path, deadline)?;
    let _ = stream.set_read_timeout(Some(PROBE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(PROBE_TIMEOUT));
    if peer_uid(&stream) != Some(current_uid()) {
        return None;
    }
    let req = format!("GET /probe HTTP/1.0\r\nHost: boxcop\r\nX-BoxCop-Challenge: {nonce}\r\n\r\n");
    write_all_with_deadline(&mut stream, req.as_bytes(), deadline, None).ok()?;
    let (code, _, body) = read_bounded_http_response(&mut stream, 1024, deadline)?;
    if code != 200 {
        return None;
    }
    let mut parts = body.split(' ');
    let port_str = parts.next()?;
    let proof = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let port: u16 = port_str.parse().ok().filter(|&p| p > 0)?;
    if !is_hex_len(proof, 64) {
        return None;
    }
    Some((port, proof.to_string()))
}

/// Verify that the listener on `127.0.0.1:port` holds the expected per-start identity key
/// by sending `nonce` and checking the port-bound HMAC-SHA256 proof in constant time.
pub fn verify_proxy_identity(port: u16, nonce: &str, expected_proof: &str) -> bool {
    if port == 0 || !is_valid_nonce(nonce) || !is_hex_len(expected_proof, 64) {
        return false;
    }
    let deadline = Instant::now() + PROBE_TIMEOUT;
    let addr: SocketAddr = ([127, 0, 0, 1], port).into();
    let Ok(mut conn) = TcpStream::connect_timeout(&addr, PROBE_TIMEOUT) else {
        return false;
    };
    let _ = conn.set_read_timeout(Some(PROBE_TIMEOUT));
    let _ = conn.set_write_timeout(Some(PROBE_TIMEOUT));
    let req = format!(
        "GET /_boxcop/identity HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\nX-BoxCop-Challenge: {nonce}\r\n\r\n"
    );
    if write_all_with_deadline(&mut conn, req.as_bytes(), deadline, None).is_err() {
        return false;
    }
    let Some((code, headers, body)) = read_bounded_http_response(&mut conn, 1024, deadline) else {
        return false;
    };
    if code != 200 {
        return false;
    }
    let mut header_proofs = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("X-BoxCop-Proof"))
        .map(|(_, v)| v.as_str());
    let Some(header_proof) = header_proofs.next() else {
        return false;
    };
    if header_proofs.next().is_some() {
        return false;
    }
    is_hex_len(header_proof, 64)
        && is_hex_len(&body, 64)
        && constant_time_eq(header_proof.as_bytes(), expected_proof.as_bytes())
        && constant_time_eq(body.as_bytes(), expected_proof.as_bytes())
}

/// Discover and cryptographically verify the running proxy endpoint for `directory`,
/// returning its verified ephemeral loopback port.
pub(crate) fn discover_verified_endpoint(directory: &Path) -> Option<u16> {
    let nonce = random_hex(16);
    let (port, proof) = probe_control_socket(directory, &nonce)?;
    verify_proxy_identity(port, &nonce, &proof).then_some(port)
}

/// Discover and verify the running proxy endpoint, requiring it to match `expected_port`.
pub(crate) fn verify_endpoint_on(directory: &Path, expected_port: u16) -> bool {
    if expected_port == 0 {
        return false;
    }
    let nonce = random_hex(16);
    let Some((port, proof)) = probe_control_socket(directory, &nonce) else {
        return false;
    };
    port == expected_port && verify_proxy_identity(port, &nonce, &proof)
}

/// Atomically read the registry proxy's port, challenge-bound HMAC proof, and
/// JSON status payload in a single request over the owner-only `control.sock`.
pub(crate) fn fetch_control_status_with_challenge(
    directory: &Path,
    nonce: &str,
) -> Option<(u16, String, Value)> {
    if !is_valid_nonce(nonce) {
        return None;
    }
    let deadline = Instant::now() + PROBE_TIMEOUT;
    let sock_path = check_private_control_socket(directory)?;
    let mut stream = connect_unix_timeout(&sock_path, deadline)?;
    let _ = stream.set_read_timeout(Some(PROBE_TIMEOUT));
    let _ = stream.set_write_timeout(Some(PROBE_TIMEOUT));
    if peer_uid(&stream) != Some(current_uid()) {
        return None;
    }
    let req =
        format!("GET /status HTTP/1.0\r\nHost: boxcop\r\nX-BoxCop-Challenge: {nonce}\r\n\r\n");
    write_all_with_deadline(&mut stream, req.as_bytes(), deadline, None).ok()?;
    let (code, _, body) = read_bounded_http_response(&mut stream, 64 * 1024, deadline)?;
    if code != 200 {
        return None;
    }
    let mut parsed: Value = serde_json::from_str(&body).ok()?;
    let obj = parsed.as_object_mut()?;
    let port = u16::try_from(obj.get("port")?.as_u64()?)
        .ok()
        .filter(|&p| p > 0)?;
    let proof = obj.get("proof")?.as_str()?.to_string();
    if !is_hex_len(&proof, 64) {
        return None;
    }
    let status = obj.remove("status")?;
    if !status.is_object() {
        return None;
    }
    Some((port, proof, status))
}

/// Discover and cryptographically verify the running containment proxy for `directory`.
pub fn verify_script_endpoint(directory: &Path) -> bool {
    discover_verified_endpoint(directory).is_some()
}

/// Discover and verify the running containment proxy, requiring it to match `expected_port`.
pub fn verify_script_endpoint_on(directory: &Path, expected_port: u16) -> bool {
    verify_endpoint_on(directory, expected_port)
}

// --- Engine-owned ScriptRuntime --------------------------------------------

struct ScriptState {
    guard: Option<Arc<Guard>>,
    proxy: Option<ProxyServer>,
    control: Option<ControlServer>,
    message: Option<String>,
    initialized: bool,
    closed: bool,
}

pub struct ScriptRuntime {
    pub home: PathBuf,
    pub directory: PathBuf,
    pub port: u16,
    pub allow_private: bool,
    pub ports: Vec<u16>,
    pub shell: PathBuf,
    available_fn: Arc<dyn Fn() -> bool + Send + Sync>,
    initiator_fn: Option<InitiatorFn>,
    state: Mutex<ScriptState>,
}

impl Default for ScriptRuntime {
    fn default() -> Self {
        Self::new(None, None, 0, false, vec![80, 443], None, None)
    }
}

impl ScriptRuntime {
    pub fn new(
        home: Option<PathBuf>,
        directory: Option<PathBuf>,
        port: u16,
        allow_private: bool,
        ports: Vec<u16>,
        available_fn: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
        initiator_fn: Option<InitiatorFn>,
    ) -> Self {
        let home = home.unwrap_or_else(home_dir);
        let directory = directory.unwrap_or_else(state_directory);
        let shell = directory.join("boxcop-script-shell");
        Self {
            home,
            directory,
            port,
            allow_private,
            ports,
            shell,
            available_fn: available_fn.unwrap_or_else(|| Arc::new(sandbox_available)),
            initiator_fn,
            state: Mutex::new(ScriptState {
                guard: None,
                proxy: None,
                control: None,
                message: None,
                initialized: false,
                closed: false,
            }),
        }
    }

    pub fn has_proxy(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .proxy
            .is_some()
    }

    pub fn proxy_port(&self) -> Option<u16> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .proxy
            .as_ref()
            .map(|p| p.port)
    }

    pub fn status(&self) -> Value {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.status_locked(&st)
    }

    fn status_locked(&self, st: &ScriptState) -> Value {
        let (managed, configured) =
            routing_status(&self.home, &self.shell).unwrap_or((true, false));
        let listening = st.proxy.is_some();
        let (blocked, exceptions) = match st.guard {
            Some(ref g) => g.snapshot(),
            None => (Vec::new(), Vec::new()),
        };
        let summary = st.message.clone().unwrap_or_else(|| {
            if listening && configured {
                "Install scripts can only reach approved destinations".to_string()
            } else if configured {
                "Install scripts are contained with no network until BoxCop protection starts"
                    .to_string()
            } else if managed {
                "Install-script routing needs review".to_string()
            } else {
                "Ready to enable".to_string()
            }
        });
        json!({
            "routed": managed,
            "active": listening && configured,
            "summary": summary,
            "blocked": blocked,
            "exceptions": exceptions,
        })
    }

    pub fn command(&self, action: &str, package: &str, host: &str) -> Value {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !st.closed {
            let mut effective = action;
            if effective != "status" {
                st.message = None;
            }
            if effective == "status" && !st.initialized {
                st.initialized = true;
                if routing_status(&self.home, &self.shell).is_ok_and(|(managed, _)| managed) {
                    effective = "enable";
                }
            }
            let res: Result<(), String> = match effective {
                "enable" => self.enable_locked(&mut st),
                "disable" => disable_routing(&self.home, &self.directory).map(|()| {
                    self.stop_locked(&mut st);
                    st.message = None;
                }),
                "allow" | "revoke" => {
                    if let Some(ref g) = st.guard {
                        g.change(effective, package, host)
                    } else {
                        Guard::new(
                            &self.directory,
                            self.allow_private,
                            self.ports.clone(),
                            None,
                        )
                        .change(effective, package, host)
                    }
                }
                _ => Ok(()),
            };
            if let Err(err) = res {
                st.message = Some(err);
            }
        }
        self.status_locked(&st)
    }

    fn enable_locked(&self, st: &mut ScriptState) -> Result<(), String> {
        if !(self.available_fn)() {
            return Err(
                "Install-script protection needs the macOS sandbox, which is unavailable here"
                    .into(),
            );
        }
        tighten_private_dir(&self.directory, "script-protection")?;
        let started_here = st.proxy.is_none();
        if started_here {
            let guard = Arc::new(Guard::new(
                &self.directory,
                self.allow_private,
                self.ports.clone(),
                Some(EventLog::new(self.directory.join(CONTAINMENT_LOG))),
            ));
            let proxy = match ProxyServer::start(guard.clone(), self.port) {
                Ok(p) => p,
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
                    return Err(format!(
                        "Port {} is already in use; close the other instance of BoxCop and retry",
                        self.port
                    ));
                }
                Err(e) => {
                    return Err(format!(
                        "Install-script protection failed ({e}). Retry or disable it."
                    ));
                }
            };
            let control = match ControlServer::start(
                guard.clone(),
                self.directory.join("control.sock"),
                proxy.identity(),
                self.initiator_fn.clone(),
            ) {
                Ok(c) => c,
                Err(err) => {
                    guard.revoke_all();
                    proxy.shutdown();
                    return Err(err);
                }
            };
            st.guard = Some(guard);
            st.proxy = Some(proxy);
            st.control = Some(control);
        }
        let actual_port = st.proxy.as_ref().map(|p| p.port).unwrap_or(self.port);
        let write_files = (|| -> Result<(), String> {
            let suffix = random_hex(4);
            let tmp_profile = self.directory.join(format!(".profile.sb.{suffix}"));
            let tmp_shell = self
                .directory
                .join(format!(".boxcop-script-shell.{suffix}"));
            let stage_res = (|| -> io::Result<()> {
                let mut pf = create_private_new(&tmp_profile, 0o600)?;
                pf.write_all(
                    profile(&self.home, &self.directory, actual_port, REGISTRY_PORT).as_bytes(),
                )?;
                pf.flush()?;
                pf.sync_all()?;

                let mut sf = create_private_new(&tmp_shell, 0o700)?;
                sf.write_all(wrapper(&self.directory, actual_port, REGISTRY_PORT).as_bytes())?;
                sf.flush()?;
                sf.set_permissions(fs::Permissions::from_mode(0o755))?;
                sf.sync_all()?;
                Ok(())
            })();
            if let Err(e) = stage_res {
                let _ = fs::remove_file(&tmp_profile);
                let _ = fs::remove_file(&tmp_shell);
                return Err(e.to_string());
            }
            if let Err(e) = fs::rename(&tmp_profile, self.directory.join("profile.sb")) {
                let _ = fs::remove_file(&tmp_profile);
                let _ = fs::remove_file(&tmp_shell);
                return Err(e.to_string());
            }
            if let Err(e) = fs::rename(&tmp_shell, &self.shell) {
                let _ = fs::remove_file(&tmp_shell);
                return Err(e.to_string());
            }
            Ok(())
        })();
        if let Err(err) = write_files {
            if started_here {
                self.stop_locked(st);
            }
            return Err(err);
        }
        if let Err(err) = enable_routing(&self.home, &self.directory, &self.shell) {
            if started_here {
                self.stop_locked(st);
            }
            return Err(err);
        }
        st.message = None;
        Ok(())
    }

    fn stop_locked(&self, st: &mut ScriptState) {
        if let Some(control) = st.control.take() {
            control.shutdown();
        }
        if let Some(ref guard) = st.guard {
            guard.revoke_all();
        }
        if let Some(proxy) = st.proxy.take() {
            proxy.shutdown();
        }
    }

    pub fn close(&self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.closed = true;
        self.stop_locked(&mut st);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_run_ttl_expiry_and_fifo_capacity() {
        let dir = tempfile::TempDir::new().unwrap();
        let guard = Guard::new(dir.path(), false, vec![443], None);
        let first = guard.register(Some("demo"), Some("1.0.0"), Some("postinstall"), None, None);
        assert_eq!(
            guard.check_request_detail(Some(&first), "registry.npmjs.org", 443),
            ProxyDecision::Allow
        );

        // Age the token past RUN_TTL: must be rejected as Unauthenticated without logging.
        {
            let mut st = guard.state.lock().unwrap();
            st.runs[0].started = Instant::now() - RUN_TTL - Duration::from_secs(1);
        }
        assert_eq!(
            guard.check_request_detail(Some(&first), "registry.npmjs.org", 443),
            ProxyDecision::Unauthenticated
        );
        assert!(guard.snapshot().0.is_empty());

        // Registering a new run prunes the expired entry.
        let mut tokens = Vec::with_capacity(MAX_RUNS + 1);
        for _ in 0..=MAX_RUNS {
            tokens.push(guard.register(Some("demo"), None, None, None, None));
        }
        {
            let st = guard.state.lock().unwrap();
            assert_eq!(st.runs.len(), MAX_RUNS);
        }
        // Oldest live token beyond MAX_RUNS was evicted; the newest MAX_RUNS remain valid.
        assert_eq!(
            guard.check_request_detail(Some(&tokens[0]), "registry.npmjs.org", 443),
            ProxyDecision::Unauthenticated
        );
        assert_eq!(
            guard.check_request_detail(Some(&tokens[1]), "registry.npmjs.org", 443),
            ProxyDecision::Allow
        );
        assert_eq!(
            guard.check_request_detail(Some(&tokens[MAX_RUNS]), "registry.npmjs.org", 443),
            ProxyDecision::Allow
        );

        // revoke_all immediately invalidates all issued tokens.
        guard.revoke_all();
        assert_eq!(
            guard.check_request_detail(Some(&tokens[MAX_RUNS]), "registry.npmjs.org", 443),
            ProxyDecision::Unauthenticated
        );
    }
}
