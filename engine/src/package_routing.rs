//! Reversible user `.npmrc` routing. Never changes scoped registries or credentials.

use crate::fs_util::{atomic_write, fstat_fd, lstat_path, open_readonly_nofollow};
use crate::json_util::canonical;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::sync::LazyLock;

pub const BEGIN: &str = "# BEGIN BOXCOP PACKAGE PROTECTION";
pub const END: &str = "# END BOXCOP PACKAGE PROTECTION";
pub const REGISTRY: &str = "http://127.0.0.1:8794/npm/";
pub const BLOCK: &str = "# BEGIN BOXCOP PACKAGE PROTECTION\nregistry=http://127.0.0.1:8794/npm/\n# END BOXCOP PACKAGE PROTECTION\n";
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

fn read_receipt(receipt: &Path) -> Result<Value, String> {
    let file = open_readonly_nofollow(receipt).map_err(|e| e.to_string())?;
    let st = fstat_fd(&file).map_err(|e| e.to_string())?;
    if !st.is_reg() {
        return Err("BoxCop routing receipt is not a regular file".into());
    }
    let mut bytes = Vec::new();
    file.take(64 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > 64 * 1024 {
        return Err("BoxCop routing receipt is too large".into());
    }
    serde_json::from_slice(&bytes).map_err(|e| e.to_string())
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
    let path = home.join(".npmrc");
    let receipt = state.join("npm-routing.json");
    let text = read_config(&path)?;
    let target_block = block_for_port(port);
    if text.contains(BEGIN) || text.contains(END) {
        let Some((existing_block, existing_port)) = single_managed_block(&text) else {
            return Err("Existing BoxCop routing needs manual review".into());
        };
        if !receipt.exists() {
            return Err("Existing BoxCop routing needs manual review".into());
        }
        if default_registry(&text) != registry_url(existing_port) {
            return Err("Another registry setting overrides BoxCop routing".into());
        }
        let existing_receipt = read_receipt(&receipt)?;
        let created = existing_receipt
            .get("created")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let added_newline = existing_receipt
            .get("added_newline")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let receipt_port = existing_receipt.get("port").and_then(|v| v.as_u64());
        if receipt_port != Some(u64::from(port)) {
            let receipt_bytes = canonical(&json!({
                "created": created,
                "added_newline": added_newline,
                "port": port,
            }))?;
            atomic_write(&receipt, &receipt_bytes).map_err(|e| e.to_string())?;
        }
        if existing_port != port {
            let updated = text.replacen(existing_block, &target_block, 1);
            atomic_write(&path, updated.as_bytes()).map_err(|e| e.to_string())?;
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
    atomic_write(&path, updated.as_bytes()).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn disable(home: &Path, state: &Path) -> Result<(), String> {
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
    let value: Value = if receipt.exists() {
        read_receipt(&receipt)?
    } else {
        json!({})
    };
    let suffix = text.ends_with(existing_block);
    let mut restored = text.replacen(existing_block, "", 1);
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
