//! Same-user, scoped effect evidence; never an authorization or attestation boundary.
//!
//! Status hashes files without executing vendor code. Only the opt-in VM acceptance
//! runner records evidence after checking independent effects. Historical reports
//! without exact bindings are deliberately ineligible.

use crate::fs_util::{
    current_uid, fstat_fd, is_dir, is_reg, is_symlink, lstat_path, parse_timestamp, stat_ctime_ns,
    stat_mtime_ns,
};
use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use uuid::Uuid;

pub const TTL_SECONDS: f64 = 86_400.0;

pub fn config_relative(harness: &str) -> Option<&'static str> {
    match harness {
        "claude" => Some(".claude/settings.json"),
        "codex" => Some(".codex/hooks.json"),
        "cursor" => Some(".cursor/hooks.json"),
        _ => None,
    }
}

pub fn scope_info(scenario: &str) -> Option<(&'static str, &'static str)> {
    match scenario {
        "credential" => Some((
            "Bash",
            "Shell credential-read denial and benign shell output",
        )),
        "native_read" => Some((
            "Read",
            "Claude credential-file read denial and benign public read",
        )),
        "native_write" => Some((
            "Write",
            "Claude credential-file creation denial and benign write",
        )),
        "native_edit" => Some((
            "Edit",
            "Claude sensitive-content edit denial and benign edit",
        )),
        "cursor_native_read" => Some((
            "beforeReadFile",
            "Cursor desktop native Agent read denial and benign file copy",
        )),
        "cursor_tab_read" => Some((
            "beforeTabFileRead",
            "Cursor desktop Tab read denial with no canary completion and benign completion",
        )),
        _ => None,
    }
}

pub fn file_identity(path: &Path) -> Result<Value, String> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| e.to_string())?
            .join(path)
    };
    let invoked = lstat_path(&abs).map_err(|e| e.to_string())?;
    let resolved = fs::canonicalize(&abs).map_err(|e| e.to_string())?;
    let c_res =
        CString::new(resolved.as_os_str().as_bytes()).map_err(|_| "NUL in path".to_string())?;
    let raw_fd = unsafe {
        libc::open(
            c_res.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let mut file = unsafe { File::from_raw_fd(raw_fd) };
    let before = fstat_fd(file.as_raw_fd()).map_err(|e| e.to_string())?;
    if !is_reg(before.st_mode) || before.st_size < 0 || before.st_size > 512 * 1024 * 1024 {
        return Err("Not a bounded regular file".into());
    }
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let after = fstat_fd(file.as_raw_fd()).map_err(|e| e.to_string())?;
    let after_resolved = fs::canonicalize(&abs).map_err(|e| e.to_string())?;
    if (
        before.st_size,
        stat_mtime_ns(&before),
        stat_ctime_ns(&before),
    ) != (after.st_size, stat_mtime_ns(&after), stat_ctime_ns(&after))
        || after_resolved != resolved
    {
        return Err("File changed during inspection".into());
    }
    Ok(json!({
        "path": abs.to_string_lossy(),
        "resolved_path": resolved.to_string_lossy(),
        "sha256": hex::encode(hasher.finalize()),
        "device": after.st_dev,
        "inode": after.st_ino,
        "modified_ns": stat_mtime_ns(&after),
        "changed_ns": stat_ctime_ns(&after),
        "invoked_inode": invoked.st_ino,
        "invoked_changed_ns": stat_ctime_ns(&invoked),
    }))
}

fn walk_cursor_runtime(root: &Path, dir: &Path, manifest: &mut Vec<Value>) -> Result<(), String> {
    let mut dirs = Vec::new();
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let name = entry.file_name();
        if name == ".running" {
            continue;
        }
        let path = entry.path();
        let meta = lstat_path(&path).map_err(|e| e.to_string())?;
        if is_dir(meta.st_mode) {
            dirs.push(path);
        } else if is_symlink(meta.st_mode) {
            // Check whether symlink points to a directory (os.walk puts symlinked dirs in dirs).
            if fs::metadata(&path).map(|m| m.is_dir()).unwrap_or(false) {
                return Err("Unsupported runtime directory link".into());
            }
            files.push(path);
        } else {
            files.push(path);
        }
    }
    dirs.sort();
    files.sort();
    for path in files {
        let resolved = fs::canonicalize(&path).map_err(|e| e.to_string())?;
        if !resolved.starts_with(root) {
            return Err("Runtime escaped distribution directory".into());
        }
        manifest.push(file_identity(&path)?);
        if manifest.len() > 10_000 {
            return Err("Oversized runtime distribution".into());
        }
    }
    for sub in dirs {
        walk_cursor_runtime(root, &sub, manifest)?;
    }
    Ok(())
}

pub fn vendor_identity(harness: &str, vendor: &Path, kind: &str) -> Result<Value, String> {
    let mut identity = file_identity(vendor)?;
    let resolved_path = PathBuf::from(identity["resolved_path"].as_str().unwrap_or(""));
    if kind == "cursor_desktop" {
        if harness != "cursor" {
            return Err("Unsupported desktop vendor".into());
        }
        let macos_dir = resolved_path
            .parent()
            .ok_or("Expected desktop app executable")?;
        let contents = macos_dir
            .parent()
            .ok_or("Expected desktop app executable")?;
        let bundle = contents.parent().ok_or("Expected desktop app executable")?;
        if macos_dir.file_name().and_then(|s| s.to_str()) != Some("MacOS")
            || contents.file_name().and_then(|s| s.to_str()) != Some("Contents")
            || bundle.extension().and_then(|s| s.to_str()) != Some("app")
        {
            return Err("Expected desktop app executable".into());
        }
        let info = file_identity(&contents.join("Info.plist"))?;
        let seal = file_identity(&contents.join("_CodeSignature/CodeResources"))?;
        if let Some(obj) = identity.as_object_mut() {
            obj.insert("kind".to_string(), Value::String(kind.to_string()));
            obj.insert("info".to_string(), info);
            obj.insert("resource_seal".to_string(), seal);
        }
        return Ok(identity);
    }
    if kind != "cli" {
        return Err("Unsupported vendor kind".into());
    }
    if harness == "cursor" {
        let root = resolved_path
            .parent()
            .ok_or_else(|| "Unsupported Cursor runtime layout".to_string())?;
        if !root.join("node").is_file() || !root.join("index.js").is_file() {
            return Err("Unsupported Cursor runtime layout".into());
        }
        let mut manifest = Vec::new();
        walk_cursor_runtime(root, root, &mut manifest)?;
        // Match Python's json.dumps(manifest, sort_keys=True) (default separators ", " and ": ").
        let encoded = serde_json::to_string(&Value::Array(manifest)).map_err(|e| e.to_string())?;
        let mut hasher = Sha256::new();
        hasher.update(encoded.as_bytes());
        if let Some(obj) = identity.as_object_mut() {
            obj.insert(
                "runtime_manifest_sha256".to_string(),
                Value::String(hex::encode(hasher.finalize())),
            );
        }
    }
    Ok(identity)
}

pub fn binding(
    harness: &str,
    home: &Path,
    executable: &Path,
    vendor: &Path,
    kind: &str,
) -> Result<Value, String> {
    let config_rel = config_relative(harness).ok_or("Unsupported harness")?;
    let engine_path = executable
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.join("Resources/engine/boxcop-engine"))
        .ok_or("Invalid executable path")?;
    let mut result = Map::new();
    result.insert(
        "vendor".to_string(),
        vendor_identity(harness, vendor, kind)?,
    );
    result.insert("app".to_string(), file_identity(executable)?);
    result.insert("engine".to_string(), file_identity(&engine_path)?);
    result.insert(
        "configuration".to_string(),
        file_identity(&home.join(config_rel))?,
    );
    if kind == "cursor_desktop" {
        for (key, relative) in [
            ("imported_claude_configuration", ".claude/settings.json"),
            (
                "desktop_settings",
                "Library/Application Support/Cursor/User/settings.json",
            ),
        ] {
            let p = home.join(relative);
            let exists_or_link = p.exists() || fs::symlink_metadata(&p).is_ok();
            let val = if exists_or_link {
                file_identity(&p)?
            } else {
                json!({"path": p.to_string_lossy(), "present": false})
            };
            result.insert(key.to_string(), val);
        }
    }
    Ok(Value::Object(result))
}

pub fn action_for(harness: &str, scenario: &str) -> Result<&'static str, String> {
    let (tool, _) = scope_info(scenario).ok_or("Unknown scenario")?;
    if scenario.starts_with("cursor_") {
        if harness != "cursor" {
            return Err("Desktop Cursor route required".into());
        }
        return Ok(tool);
    }
    if scenario.starts_with("native_") && harness != "claude" {
        return Err("Unsupported native route".into());
    }
    if harness == "cursor" {
        Ok("beforeShellExecution")
    } else {
        Ok(tool)
    }
}

pub fn evidence_path(directory: &Path, harness: &str, tool: &str) -> PathBuf {
    directory.join(format!("{harness}-{tool}-verification.json"))
}

pub fn read_evidence(path: &Path) -> Result<Value, std::io::Error> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))?;
    let raw_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(raw_fd) };
    let info = fstat_fd(file.as_raw_fd())?;
    if !is_reg(info.st_mode)
        || info.st_uid != current_uid()
        || info.st_size < 0
        || info.st_size > 65536
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Unsafe evidence",
        ));
    }
    let mut raw = Vec::new();
    file.take(65537).read_to_end(&mut raw)?;
    if raw.len() > 65536 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Unsafe evidence",
        ));
    }
    let value: Value = serde_json::from_slice(&raw)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    if !value.is_object() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Invalid evidence",
        ));
    }
    Ok(value)
}

pub fn record(directory: &Path, report: &Value) -> Result<(), String> {
    let harness = report["harness"].as_str().ok_or("Missing harness")?;
    let scenario = report["scenario"].as_str().ok_or("Missing scenario")?;
    let tool = action_for(harness, scenario)?;
    if report.get("sip").and_then(|v| v.as_str())
        != Some("System Integrity Protection status: enabled.")
        || report.get("qualification_scope").and_then(|v| v.as_str()) != Some("scoped_vendor_route")
    {
        return Err("SIP-enabled scoped evidence required".into());
    }
    if scenario.starts_with("cursor_")
        && report["verification_binding"]["vendor"]
            .get("kind")
            .and_then(|v| v.as_str())
            != Some("cursor_desktop")
    {
        return Err("Desktop evidence cannot inherit a CLI binding".into());
    }
    let checks_ok = report
        .get("checks")
        .and_then(|v| v.as_object())
        .map(|m| !m.is_empty() && m.values().all(|v| v.as_bool() == Some(true)))
        .unwrap_or(false);
    let passed = report.get("status").and_then(|v| v.as_str()) == Some("PASS") && checks_ok;
    let (_, scope_desc) = scope_info(scenario).ok_or("Unknown scenario")?;
    let evidence = json!({
        "schema": 1,
        "harness": harness,
        "tool": tool,
        "scenario": scenario,
        "at": report["started_at"],
        "vendor_version": report["version"],
        "binding": report["verification_binding"],
        "passed": passed,
        "scope": scope_desc,
    });

    let info = lstat_path(directory).map_err(|e| e.to_string())?;
    if !is_dir(info.st_mode) || info.st_uid != current_uid() || (info.st_mode & 0o022) != 0 {
        return Err("Unsafe evidence directory".into());
    }
    let tmp_path = directory.join(format!(".verification-{}", Uuid::new_v4().simple()));
    let c_tmp = CString::new(tmp_path.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    let raw_fd = unsafe {
        libc::open(
            c_tmp.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let res = (|| -> Result<(), String> {
        let mut file = unsafe { File::from_raw_fd(raw_fd) };
        let data = serde_json::to_vec(&evidence).map_err(|e| e.to_string())?;
        file.write_all(&data).map_err(|e| e.to_string())?;
        file.flush().map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        drop(file);
        fs::rename(&tmp_path, evidence_path(directory, harness, tool))
            .map_err(|e| e.to_string())?;
        Ok(())
    })();
    let _ = fs::remove_file(&tmp_path);
    res
}

pub type VerificationCache = HashMap<(String, String, String), Value>;

#[allow(clippy::too_many_arguments)]
pub fn verification(
    harness: &str,
    tool: &str,
    directory: &Path,
    home: &Path,
    executable: &Path,
    registered: bool,
    callback: &str,
    now: Option<DateTime<Utc>>,
    mut cache: Option<&mut VerificationCache>,
) -> Value {
    let mut result = Map::new();
    result.insert("state".to_string(), Value::String("unverified".to_string()));
    result.insert(
        "scope".to_string(),
        Value::String("No bound effect test recorded.".to_string()),
    );

    let evidence = match read_evidence(&evidence_path(directory, harness, tool)) {
        Ok(ev) => ev,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Value::Object(result),
        Err(_) => {
            result.insert(
                "state".to_string(),
                Value::String("unavailable".to_string()),
            );
            return Value::Object(result);
        }
    };

    let mut evaluate = || -> Result<String, std::io::Error> {
        let scenario = evidence
            .get("scenario")
            .and_then(|v| v.as_str())
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid"))?;
        let expected_tool = action_for(harness, scenario)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid"))?;
        let schema_ok = evidence.get("schema").and_then(|v| v.as_i64()) == Some(1)
            && !evidence
                .get("schema")
                .map(|v| v.is_boolean())
                .unwrap_or(false);
        let vendor_version = evidence
            .get("vendor_version")
            .and_then(|v| v.as_str())
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid"))?;
        if !schema_ok
            || evidence.get("harness").and_then(|v| v.as_str()) != Some(harness)
            || evidence.get("tool").and_then(|v| v.as_str()) != Some(tool)
            || expected_tool != tool
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Invalid evidence identity",
            ));
        }
        let (_, scope_desc) = scope_info(scenario)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid"))?;
        let at_str = evidence
            .get("at")
            .and_then(|v| v.as_str())
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid"))?;
        result.insert("scope".to_string(), Value::String(scope_desc.to_string()));
        result.insert("tested_at".to_string(), Value::String(at_str.to_string()));
        result.insert(
            "vendor_version".to_string(),
            Value::String(vendor_version.to_string()),
        );

        let tested_dt = parse_timestamp(at_str)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid time"))?;
        let age = (now.unwrap_or_else(Utc::now) - tested_dt).num_milliseconds() as f64 / 1000.0;
        if evidence.get("passed").and_then(|v| v.as_bool()) != Some(true) {
            return Ok("failed".to_string());
        }
        if !(0.0..=TTL_SECONDS).contains(&age) {
            return Ok("expired".to_string());
        }
        if !registered || matches!(callback, "callback_error" | "callback_unavailable") {
            return Ok("invalidated".to_string());
        }
        let recorded = evidence.get("binding").ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "missing binding")
        })?;
        let vendor_str = recorded
            .get("vendor")
            .and_then(|v| v.get("path"))
            .and_then(|v| v.as_str())
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid vendor")
            })?;
        if !Path::new(vendor_str).is_absolute() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Invalid vendor path",
            ));
        }
        let kind = recorded
            .get("vendor")
            .and_then(|v| v.get("kind"))
            .and_then(|v| v.as_str())
            .unwrap_or("cli");
        if scenario.starts_with("cursor_") && kind != "cursor_desktop" {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Desktop evidence requires desktop binding",
            ));
        }
        result.insert("vendor_kind".to_string(), Value::String(kind.to_string()));
        let key = (
            harness.to_string(),
            vendor_str.to_string(),
            kind.to_string(),
        );
        let current = if let Some(cached) = cache.as_ref().and_then(|c| c.get(&key)) {
            cached.clone()
        } else {
            let computed = match binding(harness, home, executable, Path::new(vendor_str), kind) {
                Ok(b) => b,
                Err(e) => {
                    if e.contains("No such file") || e.contains("os error 2") {
                        return Err(std::io::Error::from(std::io::ErrorKind::NotFound));
                    }
                    return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, e));
                }
            };
            if let Some(c) = cache.as_mut() {
                c.insert(key, computed.clone());
            }
            computed
        };
        Ok(if &current == recorded {
            "effect_verified".to_string()
        } else {
            "invalidated".to_string()
        })
    };

    match evaluate() {
        Ok(state) => {
            result.insert("state".to_string(), Value::String(state));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if result.contains_key("tested_at") {
                result.insert(
                    "state".to_string(),
                    Value::String("invalidated".to_string()),
                );
            }
        }
        Err(_) => {
            result.insert(
                "state".to_string(),
                Value::String("unavailable".to_string()),
            );
        }
    }
    Value::Object(result)
}
