//! Reversible user `.npmrc` routing. Never changes scoped registries or credentials.

use crate::fs_util::{atomic_write, lstat_path};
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
    let path = home.join(".npmrc");
    let receipt = state.join("npm-routing.json");
    let text = read_config(&path)?;
    if text.contains(BEGIN) || text.contains(END) {
        if !text.contains(BLOCK) || !receipt.exists() {
            return Err("Existing BoxCop routing needs manual review".into());
        }
        if default_registry(&text) != REGISTRY {
            return Err("Another registry setting overrides BoxCop routing".into());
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
    }))?;
    atomic_write(&receipt, &receipt_bytes).map_err(|e| e.to_string())?;
    let mut updated = text;
    if newline {
        updated.push('\n');
    }
    updated.push_str(BLOCK);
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
    if text.matches(BLOCK).count() != 1
        || text.matches(BEGIN).count() != 1
        || text.matches(END).count() != 1
    {
        return Err(
            "BoxCop routing was edited; remove the marked block manually before stopping the service"
                .into(),
        );
    }
    let value: Value = if receipt.exists() {
        let bytes = fs::read(&receipt).map_err(|e| e.to_string())?;
        serde_json::from_slice(&bytes).map_err(|e| e.to_string())?
    } else {
        json!({})
    };
    let suffix = text.ends_with(BLOCK);
    let mut restored = text.replacen(BLOCK, "", 1);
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
    Ok(RoutingStatus {
        configured: text.contains(BLOCK) && default_registry(&text) == REGISTRY,
        managed: text.contains(BEGIN) || text.contains(END),
        scope: SCOPE.to_string(),
    })
}
