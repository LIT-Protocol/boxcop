//! Reversible user `.npmrc` routing. Never changes scoped registries or credentials.

use crate::fs_util::{
    atomic_write, current_uid, flock_exclusive, flock_unlock, fstat_fd, lstat_path, open_lock_file,
    open_readonly_nofollow, private_directory,
};
use crate::json_util::canonical;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::LazyLock;

pub const BEGIN: &str = "# BEGIN BOXCOP PACKAGE PROTECTION";
pub const END: &str = "# END BOXCOP PACKAGE PROTECTION";
/// Legacy fixed-port registry URL. `PackageRuntime::default()` now binds an ephemeral
/// loopback port (`0`) and writes `block_for_port(port)` instead.
pub const REGISTRY: &str = "http://127.0.0.1:8794/npm/";
/// Legacy fixed-port managed block kept for migration and backwards-compatible helpers.
pub const BLOCK: &str = "# BEGIN BOXCOP PACKAGE PROTECTION\nregistry=http://127.0.0.1:8794/npm/\n# END BOXCOP PACKAGE PROTECTION\n";
const MANUAL_REVIEW: &str = "Existing BoxCop routing needs manual review";
pub const SCOPE: &str = "User npm/pnpm defaults; project settings, environment overrides, caches and direct URLs can bypass";

static REGISTRY_LINE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^\s*registry\s*=\s*(.*?)\s*$").unwrap());
static REPLACE_REGISTRY_HOST_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^\s*replace-registry-host\s*=\s*(.*?)\s*$").unwrap());
static UNSCOPED_CRED_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^\s*(?:_auth|_authToken|_password)\s*=").unwrap());
static MANAGED_BLOCK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?m)^{}\nregistry=http://127\.0\.0\.1:([1-9][0-9]{{0,4}})/npm/\n{}\n",
        regex::escape(BEGIN),
        regex::escape(END)
    ))
    .unwrap()
});

pub fn registry_url(port: u16) -> String {
    format!("http://127.0.0.1:{port}/npm/")
}

pub fn block_for_port(port: u16) -> String {
    format!("{BEGIN}\nregistry=http://127.0.0.1:{port}/npm/\n{END}\n")
}

/// Extract the single valid managed block and its port, if present and unedited.
fn single_managed_block(text: &str) -> Option<(&str, u16)> {
    if text.matches(BEGIN).count() != 1 || text.matches(END).count() != 1 {
        return None;
    }
    let mut caps = MANAGED_BLOCK_RE.captures_iter(text);
    let cap = caps.next()?;
    if caps.next().is_some() {
        return None;
    }
    let port: u16 = cap.get(1)?.as_str().parse().ok().filter(|&p| p > 0)?;
    Some((cap.get(0)?.as_str(), port))
}

/// Return the port recorded in BoxCop's single managed `.npmrc` block, if valid.
pub fn managed_port(text: &str) -> Option<u16> {
    single_managed_block(text).map(|(_, port)| port)
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RoutingReceipt {
    created: bool,
    added_newline: bool,
    #[serde(default)]
    port: Option<u16>,
}

/// Serialize `.npmrc` read-modify-write transactions across both registry routing
/// (`package-protection`) and install-script routing (`script-protection`).
/// Always acquired after any per-service `control.lock` and never while calling back
/// into runtime state.
pub(crate) fn with_npmrc_lock<T>(
    state: &Path,
    f: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    let uid = current_uid();
    let parent_ok = state
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .and_then(|p| {
            let st = match lstat_path(p) {
                Ok(st) => st,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    private_directory(p).ok()?;
                    lstat_path(p).ok()?
                }
                Err(_) => return None,
            };
            (st.is_dir() && st.uid == uid && !st.is_sticky() && (st.permissions() & 0o022) == 0)
                .then_some(p)
        });
    let lock_dir = if let Some(p) = parent_ok {
        p
    } else {
        private_directory(state).map_err(|e| e.to_string())?;
        state
    };
    let lock_path = lock_dir.join(".npmrc-routing.lock");
    let lock_file = open_lock_file(&lock_path).map_err(|e| e.to_string())?;
    let lock_stat = fstat_fd(&lock_file).map_err(|e| e.to_string())?;
    if !lock_stat.is_reg() || lock_stat.uid != uid {
        return Err("BoxCop routing lock file is not an owned regular file".into());
    }
    if lock_stat.permissions() != 0o600 {
        lock_file
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
    }
    loop {
        match flock_exclusive(&lock_file, false) {
            Ok(()) => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    let res = f();
    flock_unlock(&lock_file);
    res
}

fn read_receipt(receipt: &Path) -> Result<(RoutingReceipt, Vec<u8>), String> {
    let file = open_readonly_nofollow(receipt).map_err(|_| MANUAL_REVIEW.to_string())?;
    let st = fstat_fd(&file).map_err(|_| MANUAL_REVIEW.to_string())?;
    if !st.is_reg() {
        return Err(MANUAL_REVIEW.into());
    }
    let mut bytes = Vec::new();
    file.take(64 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| MANUAL_REVIEW.to_string())?;
    if bytes.len() > 64 * 1024 {
        return Err(MANUAL_REVIEW.into());
    }
    let parsed: RoutingReceipt =
        serde_json::from_slice(&bytes).map_err(|_| MANUAL_REVIEW.to_string())?;
    if parsed.port == Some(0) {
        return Err(MANUAL_REVIEW.into());
    }
    Ok((parsed, bytes))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoutingStatus {
    pub configured: bool,
    pub managed: bool,
    pub scope: String,
}

pub fn read_config(path: &Path) -> Result<String, String> {
    match lstat_path(path) {
        Ok(st) => {
            if st.is_symlink() {
                return Err("Symlinked npm configuration requires manual setup".into());
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(String::new()),
        Err(e) => return Err(e.to_string()),
    }
    let file = File::open(path).map_err(|e| e.to_string())?;
    let mut text = String::new();
    file.take(1024 * 1024 + 1)
        .read_to_string(&mut text)
        .map_err(|e| e.to_string())?;
    if text.len() > 1024 * 1024 {
        return Err("npm configuration is too large".into());
    }
    Ok(text)
}

pub fn default_registry(text: &str) -> String {
    REGISTRY_LINE_RE
        .captures_iter(text)
        .last()
        .and_then(|c| c.get(1))
        .map(|m| {
            m.as_str()
                .trim_matches(|ch| ch == '"' || ch == '\'')
                .to_string()
        })
        .unwrap_or_else(|| "https://registry.npmjs.org/".to_string())
}

pub fn replace_registry_host(text: &str) -> Option<String> {
    REPLACE_REGISTRY_HOST_RE
        .captures_iter(text)
        .last()
        .and_then(|c| c.get(1))
        .map(|m| {
            m.as_str()
                .trim_matches(|ch| ch == '"' || ch == '\'')
                .to_string()
        })
}

pub fn enable(home: &Path, state: &Path) -> Result<(), String> {
    enable_for_port(home, state, 8794)
}

/// Enable or atomically update BoxCop's managed `~/.npmrc` block to point at `127.0.0.1:port`.
/// Migrates legacy `8794` and prior ephemeral-port managed blocks in place while preserving
/// unrelated user settings and the original `created` / `added_newline` receipt flags.
pub fn enable_for_port(home: &Path, state: &Path, port: u16) -> Result<(), String> {
    if port == 0 {
        return Err("Invalid registry proxy port".into());
    }
    with_npmrc_lock(state, || enable_for_port_locked(home, state, port))
}

fn enable_for_port_locked(home: &Path, state: &Path, port: u16) -> Result<(), String> {
    let path = home.join(".npmrc");
    let receipt = state.join("npm-routing.json");
    let text = read_config(&path)?;
    let target_block = block_for_port(port);
    if text.contains(BEGIN) || text.contains(END) {
        let Some((existing_block, existing_port)) = single_managed_block(&text) else {
            return Err(MANUAL_REVIEW.into());
        };
        let (existing_receipt, old_receipt_bytes) = read_receipt(&receipt)?;
        match existing_receipt.port {
            Some(recorded) if recorded == existing_port => {}
            None if existing_port == 8794 => {}
            _ => return Err(MANUAL_REVIEW.into()),
        }
        if default_registry(&text) != registry_url(existing_port) {
            return Err("Another registry setting overrides BoxCop routing".into());
        }
        if UNSCOPED_CRED_RE.is_match(&text) {
            return Err(
                "Scope npm credentials to their registry before enabling protection".into(),
            );
        }
        if replace_registry_host(&text)
            .as_deref()
            .is_some_and(|v| v.eq_ignore_ascii_case("always"))
        {
            return Err(
                "Remove replace-registry-host=always from ~/.npmrc before enabling protection so private registries are not redirected to BoxCop"
                    .into(),
            );
        }
        let receipt_updated = existing_receipt.port != Some(port);
        if receipt_updated {
            let receipt_bytes = canonical(&json!({
                "created": existing_receipt.created,
                "added_newline": existing_receipt.added_newline,
                "port": port,
            }))?;
            atomic_write(&receipt, &receipt_bytes).map_err(|e| e.to_string())?;
        }
        if existing_port != port {
            let updated = text.replacen(existing_block, &target_block, 1);
            if let Err(err) = atomic_write(&path, updated.as_bytes()) {
                if receipt_updated {
                    let _ = atomic_write(&receipt, &old_receipt_bytes);
                }
                return Err(err.to_string());
            }
        }
        return Ok(());
    }
    if default_registry(&text).trim_end_matches('/') != "https://registry.npmjs.org" {
        return Err("Existing custom registry preserved; configure public routing manually".into());
    }
    if UNSCOPED_CRED_RE.is_match(&text) {
        return Err("Scope npm credentials to their registry before enabling protection".into());
    }
    if replace_registry_host(&text)
        .as_deref()
        .is_some_and(|v| v.eq_ignore_ascii_case("always"))
    {
        return Err(
            "Remove replace-registry-host=always from ~/.npmrc before enabling protection so private registries are not redirected to BoxCop"
                .into(),
        );
    }
    let newline = !text.is_empty() && !text.ends_with('\n');
    let receipt_bytes = canonical(&json!({
        "created": !path.exists(),
        "added_newline": newline,
        "port": port,
    }))?;
    atomic_write(&receipt, &receipt_bytes).map_err(|e| e.to_string())?;
    let mut updated = text;
    if newline {
        updated.push('\n');
    }
    updated.push_str(&target_block);
    if let Err(err) = atomic_write(&path, updated.as_bytes()) {
        let _ = fs::remove_file(&receipt);
        return Err(err.to_string());
    }
    Ok(())
}

pub fn disable(home: &Path, state: &Path) -> Result<(), String> {
    with_npmrc_lock(state, || disable_locked(home, state))
}

fn disable_locked(home: &Path, state: &Path) -> Result<(), String> {
    let path = home.join(".npmrc");
    let receipt = state.join("npm-routing.json");
    let text = read_config(&path)?;
    if !text.contains(BEGIN) && !text.contains(END) {
        let _ = fs::remove_file(&receipt);
        return Ok(());
    }
    let Some((existing_block, _)) = single_managed_block(&text) else {
        return Err(
            "BoxCop routing was edited; remove the marked block manually before stopping the service"
                .into(),
        );
    };
    let value = match lstat_path(&receipt) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => RoutingReceipt::default(),
        Err(_) => return Err(MANUAL_REVIEW.into()),
        Ok(_) => read_receipt(&receipt)?.0,
    };
    let suffix = text.ends_with(existing_block);
    let mut restored = text.replacen(existing_block, "", 1);
    if suffix && value.added_newline && restored.ends_with('\n') {
        restored.pop();
    }
    if restored.is_empty() && value.created {
        fs::remove_file(&path).map_err(|e| e.to_string())?;
    } else {
        atomic_write(&path, restored.as_bytes()).map_err(|e| e.to_string())?;
    }
    let _ = fs::remove_file(&receipt);
    Ok(())
}

pub fn status(home: &Path) -> Result<RoutingStatus, String> {
    let text = read_config(&home.join(".npmrc"))?;
    let managed = text.contains(BEGIN) || text.contains(END);
    let configured = single_managed_block(&text)
        .is_some_and(|(_, port)| default_registry(&text) == registry_url(port));
    Ok(RoutingStatus {
        configured,
        managed,
        scope: SCOPE.to_string(),
    })
}

pub fn status_for_port(home: &Path, expected_port: u16) -> Result<RoutingStatus, String> {
    let text = read_config(&home.join(".npmrc"))?;
    let managed = text.contains(BEGIN) || text.contains(END);
    let configured = expected_port != 0
        && single_managed_block(&text).is_some_and(|(_, port)| {
            port == expected_port && default_registry(&text) == registry_url(port)
        });
    Ok(RoutingStatus {
        configured,
        managed,
        scope: SCOPE.to_string(),
    })
}
