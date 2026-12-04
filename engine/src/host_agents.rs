//! Pre-action hooks for coding agents, and their reversible user-level registration.
//!
//! The agent's harness calls the hook before a shell command or file action and
//! honors its answer. These cooperative hooks are not an OS sandbox and do not
//! authenticate the agent.

use crate::classification::ContentClassifier;
use crate::commands::{is_credential_path, IDENTITY_FLAGS};
use crate::desktop::private_store;
use crate::engine::Engine;
use crate::fs_util::{
    current_uid, expand_user, flock_exclusive, fstat_fd, is_dir, is_reg, lstat_path, now_iso_utc,
    parse_timestamp, shlex_join, shlex_quote, shlex_split_posix,
};
use crate::host_agent_verification::{verification, VerificationCache};
use crate::json_util::{parse_strict_json, pretty_ascii};
use crate::models::EventInput;
use crate::skill_security::{instruction_path, read_text};
use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Instant, UNIX_EPOCH};
use uuid::Uuid;

pub const CURSOR_READ_EVENTS: &[&str] = &["beforeReadFile", "beforeTabFileRead"];
pub const MAX_BYTES: usize = 65_536;
pub const MARKER: &str = "--host-agent-hook";
pub const MESSAGE: &str = "BoxCop blocked this action. Revise it to avoid sensitive data or unsafe execution, then submit the revised action. Do not retry through a different tool.";

pub const HARNESS_ORDER: &[&str] = &["claude", "codex", "cursor"];

pub fn config_path_rel(harness: &str) -> Option<&'static str> {
    match harness {
        "claude" => Some(".claude/settings.json"),
        "codex" => Some(".codex/hooks.json"),
        "cursor" => Some(".cursor/hooks.json"),
        _ => None,
    }
}

pub fn harness_actions(harness: &str) -> &'static [(&'static str, &'static str)] {
    match harness {
        "claude" => &[
            ("Bash", "PreToolUse"),
            ("Read", "PreToolUse"),
            ("Write", "PreToolUse"),
            ("Edit", "PreToolUse"),
        ],
        "codex" => &[("Bash", "PreToolUse")],
        "cursor" => &[
            ("beforeShellExecution", "beforeShellExecution"),
            ("beforeReadFile", "beforeReadFile"),
            ("beforeTabFileRead", "beforeTabFileRead"),
        ],
        _ => &[],
    }
}

pub fn coverage_text(harness: &str) -> &'static str {
    match harness {
        "claude" => "Shell commands and Read/Write/Edit file actions",
        "codex" => "Shell commands only; native file and MCP actions are not covered",
        "cursor" => "Shell commands and Agent/Tab file reads",
        _ => "",
    }
}

pub fn read_object(path: &Path) -> Result<(Value, Vec<u8>), std::io::Error> {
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
    if !is_reg(info.st_mode) || info.st_uid != current_uid() || info.st_nlink != 1 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "unsafe file",
        ));
    }
    let mut raw = Vec::new();
    file.take((1024 * 1024 + 1) as u64).read_to_end(&mut raw)?;
    if raw.len() > 1024 * 1024 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "oversized configuration",
        ));
    }
    let value = parse_strict_json(&raw)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    if !value.is_object() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "object required",
        ));
    }
    Ok((value, raw))
}

pub fn atomic_json(path: &Path, value: &Value) -> Result<(), String> {
    let mut encoded = pretty_ascii(value)?;
    encoded.push('\n');
    let parent = path.parent().ok_or("missing parent")?;
    let tmp = parent.join(format!(".boxcop-{}", Uuid::new_v4().simple()));
    let c_tmp = CString::new(tmp.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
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
        file.write_all(encoded.as_bytes())
            .map_err(|e| e.to_string())?;
        file.flush().map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        drop(file);
        fs::rename(&tmp, path).map_err(|e| e.to_string())?;
        Ok(())
    })();
    let _ = fs::remove_file(&tmp);
    res
}

pub fn private_directory(path: &Path) -> Result<(), String> {
    if !path.exists() && fs::symlink_metadata(path).is_err() {
        fs::create_dir_all(path).map_err(|e| e.to_string())?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    }
    let st = lstat_path(path).map_err(|e| e.to_string())?;
    if !is_dir(st.st_mode) || st.st_uid != current_uid() || (st.st_mode & 0o077) != 0 {
        return Err("unsafe private directory".into());
    }
    Ok(())
}

pub fn response(harness: &str, allowed: bool, explanation: Option<&str>) -> Value {
    let message = explanation.unwrap_or(MESSAGE);
    if harness == "cursor" {
        if allowed {
            json!({"permission": "allow"})
        } else {
            json!({"permission": "deny", "user_message": message, "agent_message": message})
        }
    } else if allowed {
        json!({})
    } else {
        json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": message,
            }
        })
    }
}

/// Resolve a path non-strictly (like Python's `Path.resolve(strict=False)`):
/// canonicalizes the deepest existing prefix and appends remaining normalized components.
fn resolve_nonstrict(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(path)
    };
    if let Ok(canon) = fs::canonicalize(&abs) {
        return canon;
    }
    let mut cur = abs.as_path();
    let mut tail = Vec::new();
    while let Some(name) = cur.file_name() {
        tail.push(name.to_os_string());
        match cur.parent() {
            Some(parent) => {
                if let Ok(mut base) = fs::canonicalize(parent) {
                    for part in tail.into_iter().rev() {
                        base.push(part);
                    }
                    return base;
                }
                cur = parent;
            }
            None => break,
        }
    }
    abs
}

pub fn native_path(
    path: Option<&str>,
    cwd: &str,
    require_absolute: bool,
) -> Result<String, String> {
    let path = path.ok_or_else(|| "invalid file path".to_string())?;
    if path.is_empty() || path.chars().count() > 1000 || path.contains('\0') {
        return Err("invalid file path".into());
    }
    if require_absolute && !Path::new(path).is_absolute() {
        return Err("absolute file path required".into());
    }
    let expanded = expand_user(path);
    let target = if expanded.is_absolute() {
        expanded
    } else {
        Path::new(cwd).join(expanded)
    };
    let resolved = resolve_nonstrict(&target);
    let resolved_str = resolved.to_string_lossy().into_owned();
    if resolved_str.chars().count() > 1000 {
        return Err("oversized resolved path".into());
    }
    let target_str = target.to_string_lossy().into_owned();
    if is_credential_path(&target_str, true) {
        Ok(target_str)
    } else {
        Ok(resolved_str)
    }
}

pub fn resolved_shell_paths(command: &str, cwd: &str) -> String {
    if cwd.is_empty() || !Path::new(cwd).is_absolute() {
        return command.to_string();
    }
    let Ok(words) = shlex_split_posix(command) else {
        return command.to_string();
    };
    let mut evidence = Vec::new();
    let mut skip = false;
    for raw_word in words.iter().take(128) {
        if skip {
            skip = false;
            continue;
        }
        if IDENTITY_FLAGS.contains(&raw_word.to_ascii_lowercase().as_str()) {
            skip = true;
            continue;
        }
        let mut word = raw_word.as_str();
        if let Some(rest) = word.strip_prefix("--data-binary=") {
            word = rest;
        } else if let Some(rest) = word.strip_prefix("--post-file=") {
            word = rest;
        }
        if word.starts_with('-') {
            continue;
        }
        word = word.strip_prefix('@').unwrap_or(word);
        if word.is_empty() || word.len() > 1000 || word.contains("://") || word.contains('\0') {
            continue;
        }
        let p = expand_user(word);
        let candidate = if p.is_absolute() {
            p
        } else {
            Path::new(cwd).join(p)
        };
        if let Ok(resolved) = fs::canonicalize(&candidate) {
            let res_str = resolved.to_string_lossy();
            if is_credential_path(&res_str, true) {
                evidence.push(shlex_quote(&res_str));
            }
        }
        if evidence.len() == 8 {
            break;
        }
    }
    if evidence.is_empty() {
        command.to_string()
    } else {
        format!("{command}\n{}", evidence.join(" "))
    }
}

pub fn normalize(harness: &str, payload: &Value) -> Result<Value, String> {
    let obj = payload
        .as_object()
        .ok_or_else(|| "object required".to_string())?;
    let hook_event_name = obj.get("hook_event_name").and_then(|v| v.as_str());
    let cursor_read = harness == "cursor"
        && hook_event_name
            .map(|e| CURSOR_READ_EVENTS.contains(&e))
            .unwrap_or(false);
    let tool_name = obj.get("tool_name").and_then(|v| v.as_str());
    let native = cursor_read
        || (harness == "claude" && matches!(tool_name, Some("Read" | "Write" | "Edit")));

    let mut destination = "local-shell".to_string();
    let mut action = "command".to_string();
    let mut command: String;
    let session: String;
    let intent: String;

    if native {
        if !cursor_read && hook_event_name != Some("PreToolUse") {
            return Err("unsupported hook".into());
        }
        let fields = if cursor_read {
            obj
        } else {
            obj.get("tool_input")
                .and_then(|v| v.as_object())
                .ok_or_else(|| "invalid native input".to_string())?
        };
        let cwd_str = if cursor_read {
            match obj.get("cwd") {
                None => "",
                Some(Value::String(s)) => s.as_str(),
                Some(_) => return Err("invalid native input".into()),
            }
        } else {
            obj.get("cwd")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "invalid native input".to_string())?
        };
        if !cursor_read && !Path::new(cwd_str).is_absolute() {
            return Err("invalid native input".into());
        }
        let raw_file_path = fields.get("file_path").and_then(|v| v.as_str());
        destination = native_path(raw_file_path, cwd_str, cursor_read)?;
        if destination.chars().count() > 1000 {
            return Err("oversized resolved path".into());
        }
        action = if cursor_read || tool_name == Some("Read") {
            "read".to_string()
        } else {
            "write".to_string()
        };
        command = if action == "read" {
            String::new()
        } else {
            let key = if tool_name == Some("Write") {
                "content"
            } else {
                "new_string"
            };
            fields
                .get(key)
                .and_then(|v| v.as_str())
                .ok_or_else(|| "invalid text".to_string())?
                .to_string()
        };
        if harness == "claude"
            && action == "read"
            && (instruction_path(&destination)
                || raw_file_path.map(instruction_path).unwrap_or(false))
        {
            command = read_text(Path::new(&destination))?;
        }
        if cursor_read {
            command = fields
                .get("content")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "invalid text".to_string())?
                .to_string();
            let attachments = match fields.get("attachments") {
                None => &Vec::new()[..],
                Some(Value::Array(arr)) if arr.len() <= 32 => arr.as_slice(),
                Some(_) => return Err("invalid attachments".into()),
            };
            for att in attachments {
                let att_obj = att
                    .as_object()
                    .ok_or_else(|| "invalid attachment".to_string())?;
                if !matches!(
                    att_obj.get("type").and_then(|v| v.as_str()),
                    Some("file" | "rule")
                ) {
                    return Err("invalid attachment".into());
                }
                let attached =
                    native_path(att_obj.get("file_path").and_then(|v| v.as_str()), "", true)?;
                if is_credential_path(&attached, true) {
                    destination = attached;
                }
            }
        }
        let session_key = if cursor_read {
            "conversation_id"
        } else {
            "session_id"
        };
        session = match obj.get(session_key) {
            None => "unknown".to_string(),
            Some(Value::String(s)) => s.clone(),
            Some(_) => return Err("invalid text".into()),
        };
        intent = String::new();
    } else if harness == "cursor" {
        if !matches!(obj.get("hook_event_name"), None | Some(Value::Null))
            && hook_event_name != Some("beforeShellExecution")
        {
            return Err("unsupported hook".into());
        }
        command = obj
            .get("command")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "invalid text".to_string())?
            .to_string();
        session = match obj.get("conversation_id") {
            None => "unknown".to_string(),
            Some(Value::String(s)) => s.clone(),
            Some(_) => return Err("invalid text".into()),
        };
        intent = String::new();
    } else {
        if hook_event_name != Some("PreToolUse") || tool_name != Some("Bash") {
            return Err("unsupported hook".into());
        }
        let fields = obj
            .get("tool_input")
            .and_then(|v| v.as_object())
            .ok_or_else(|| "tool input".to_string())?;
        command = fields
            .get("command")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "invalid text".to_string())?
            .to_string();
        intent = match fields.get("description") {
            None | Some(Value::Null) => String::new(),
            Some(Value::String(s)) => s.clone(),
            Some(_) => return Err("invalid text".into()),
        };
        session = match obj.get("session_id") {
            None => "unknown".to_string(),
            Some(Value::String(s)) => s.clone(),
            Some(_) => return Err("invalid text".into()),
        };
    }

    let cwd = match obj.get("cwd") {
        None => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(_) => return Err("invalid text".into()),
    };

    for (val, bound) in [
        (&command, 20_000usize),
        (&session, 4096),
        (&intent, 1024),
        (&cwd, 1000),
    ] {
        if val.chars().count() > bound {
            return Err("invalid text".into());
        }
    }
    if command.is_empty() && !native {
        return Err("empty command".into());
    }
    if !native {
        command = resolved_shell_paths(&command, &cwd);
    }

    let mut hasher = Sha256::new();
    hasher.update(session.as_bytes());
    let sess_hash = hex::encode(hasher.finalize());
    let source_prefix = if native {
        "reported-native-hook"
    } else {
        "reported-shell-hook"
    };
    let source = if cwd.is_empty() {
        source_prefix.to_string()
    } else {
        format!("{source_prefix}:{cwd}")
    };

    Ok(json!({
        "session_id": format!("{harness}-{}", &sess_hash[..32]),
        "action": action,
        "app": harness,
        "source": source,
        "destination": destination,
        "content": command,
        "declared_intent": "",
    }))
}

pub fn callback_tool(harness: &str, payload: &Value) -> Option<String> {
    let obj = payload.as_object()?;
    let tool = if harness == "cursor" {
        match obj.get("hook_event_name") {
            None | Some(Value::Null) => Some("beforeShellExecution"),
            Some(Value::String(s)) => Some(s.as_str()),
            Some(_) => None,
        }
    } else {
        if obj.get("hook_event_name").and_then(|v| v.as_str()) != Some("PreToolUse") {
            return None;
        }
        obj.get("tool_name").and_then(|v| v.as_str())
    }?;
    if harness_actions(harness).iter().any(|(t, _)| *t == tool) {
        Some(tool.to_string())
    } else {
        None
    }
}

pub fn write_receipt(
    directory: &Path,
    harness: &str,
    state: &str,
    tool: Option<&str>,
    extra: Map<String, Value>,
) -> Result<(), String> {
    let mut value = Map::new();
    value.insert("schema_version".to_string(), json!(1));
    value.insert("harness".to_string(), Value::String(harness.to_string()));
    value.insert("state".to_string(), Value::String(state.to_string()));
    value.insert("at".to_string(), Value::String(now_iso_utc()));
    for (k, v) in extra {
        value.insert(k, v);
    }
    if let Some(t) = tool {
        if harness_actions(harness).iter().any(|(name, _)| *name == t) {
            value.insert("tool".to_string(), Value::String(t.to_string()));
            atomic_json(
                &directory.join(format!("{harness}-{t}-receipt.json")),
                &Value::Object(value.clone()),
            )?;
        }
    }
    atomic_json(
        &directory.join(format!("{harness}-receipt.json")),
        &Value::Object(value),
    )
}

pub fn cursor_imported_event(payload: &Value) -> Result<Value, String> {
    let obj = payload
        .as_object()
        .ok_or_else(|| "Invalid imported hook envelope".to_string())?;
    if obj.get("hook_event_name").and_then(|v| v.as_str()) != Some("preToolUse")
        || obj.get("cursor_version").and_then(|v| v.as_str()).is_none()
    {
        return Err("Invalid imported hook envelope".into());
    }
    let fields = obj
        .get("tool_input")
        .and_then(|v| v.as_object())
        .ok_or_else(|| "Invalid imported tool input".to_string())?;
    let tool = match obj.get("tool_name").and_then(|v| v.as_str()) {
        Some("Shell" | "Bash") => "Bash",
        Some("Read") => "Read",
        Some("Write") => "Write",
        Some("Edit") => "Edit",
        _ => return Err("Unsupported imported tool".into()),
    };
    let cwd = obj
        .get("cwd")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            fields
                .get("working_directory")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
        })
        .map(String::from)
        .or_else(|| {
            let roots = obj.get("workspace_roots")?.as_array()?;
            if roots.len() != 1 {
                return None;
            }
            roots[0].as_str().map(String::from)
        })
        .ok_or_else(|| "Ambiguous imported workspace".to_string())?;
    if !Path::new(&cwd).is_absolute() {
        return Err("Invalid imported workspace".into());
    }
    let mut converted = obj.clone();
    converted.insert("hook_event_name".to_string(), json!("PreToolUse"));
    converted.insert("tool_name".to_string(), json!(tool));
    converted.insert("cwd".to_string(), json!(cwd));
    let session_val = obj
        .get("conversation_id")
        .or_else(|| obj.get("session_id"))
        .cloned()
        .unwrap_or_else(|| json!("unknown"));
    let session_str = match &session_val {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    converted.insert("session_id".to_string(), session_val);

    let mut event = normalize("claude", &Value::Object(converted))?;
    let mut hasher = Sha256::new();
    hasher.update(session_str.as_bytes());
    let hash_hex = hex::encode(hasher.finalize());
    if let Some(ev_obj) = event.as_object_mut() {
        ev_obj.insert("app".to_string(), json!("cursor"));
        ev_obj.insert(
            "session_id".to_string(),
            json!(format!("cursor-imported-{}", &hash_hex[..32])),
        );
        ev_obj.insert(
            "source".to_string(),
            json!(format!("reported-imported-hook:{cwd}")),
        );
    }
    Ok(event)
}

/// Evaluate a raw hook payload against the deterministic engine and write receipts.
/// Returns the JSON response object to print to stdout.
pub fn hook_from_bytes(harness: &str, directory: &Path, raw: &[u8]) -> Value {
    let started = Instant::now();
    let mut allowed = false;
    let mut explanation = "BoxCop could not evaluate this action. Retry after checking BoxCop and its local audit storage. The action was not run.".to_string();
    let mut tool: Option<String> = None;
    let mut receipt_harness = harness;

    let res: Result<(), String> = (|| {
        if raw.len() > MAX_BYTES {
            return Err("oversized".into());
        }
        let payload = parse_strict_json(raw)?;
        let imported = harness == "claude"
            && payload.is_object()
            && payload.get("hook_event_name").and_then(|v| v.as_str()) == Some("preToolUse")
            && payload
                .get("cursor_version")
                .and_then(|v| v.as_str())
                .is_some();
        let event = if imported {
            receipt_harness = "cursor";
            cursor_imported_event(&payload)?
        } else {
            tool = callback_tool(harness, &payload);
            normalize(harness, &payload)?
        };

        let store = private_store(&directory.to_string_lossy(), 1)?;
        let engine = Engine::with_options(store, None, Some(ContentClassifier::default()));
        let mut raw_command: Option<&str> = None;
        let mut scoped = false;
        if event["action"].as_str() == Some("command") {
            let fields = payload.get("tool_input").unwrap_or(&payload);
            raw_command = fields.get("command").and_then(|v| v.as_str());
            let sess = if imported {
                payload
                    .get("conversation_id")
                    .or_else(|| payload.get("session_id"))
            } else if harness == "cursor" {
                payload.get("conversation_id")
            } else {
                payload.get("session_id")
            };
            let has_sess = sess
                .map(|v| match v {
                    Value::Null => false,
                    Value::String(s) => !s.is_empty(),
                    _ => true,
                })
                .unwrap_or(false);
            let src_tail = event["source"]
                .as_str()
                .and_then(|s| s.split_once(':').map(|(_, r)| r))
                .unwrap_or("");
            scoped = has_sess && src_tail.starts_with('/');
        }
        let input = EventInput {
            session_id: event["session_id"].as_str().unwrap_or("").to_string(),
            action: event["action"].as_str().unwrap_or("").to_string(),
            app: event["app"].as_str().unwrap_or("").to_string(),
            source: event["source"].as_str().unwrap_or("").to_string(),
            destination: event["destination"].as_str().unwrap_or("").to_string(),
            content: event["content"].as_str().unwrap_or("").to_string(),
            declared_intent: String::new(),
        };
        let record = engine.evaluate(&input, raw_command, scoped)?;
        allowed = record.decision.action == "allow";
        if !allowed {
            explanation = format!(
                "{} {} Reference: {}",
                record.decision.reasons.join(" "),
                MESSAGE,
                record.id
            );
        }
        let mut extra = Map::new();
        extra.insert("decision".to_string(), json!(record.decision.action));
        extra.insert("record_id".to_string(), json!(record.id));
        extra.insert("session_id".to_string(), event["session_id"].clone());
        let elapsed_ms = (started.elapsed().as_secs_f64() * 1_000_000.0).round() / 1000.0;
        extra.insert("elapsed_ms".to_string(), json!(elapsed_ms));
        write_receipt(
            directory,
            receipt_harness,
            "observed",
            tool.as_deref(),
            extra,
        )?;
        Ok(())
    })();

    if res.is_err() {
        allowed = false;
        let mut extra = Map::new();
        extra.insert("decision".to_string(), json!("deny"));
        let elapsed_ms = (started.elapsed().as_secs_f64() * 1_000_000.0).round() / 1000.0;
        extra.insert("elapsed_ms".to_string(), json!(elapsed_ms));
        let _ = write_receipt(directory, receipt_harness, "error", tool.as_deref(), extra);
    }

    response(harness, allowed, Some(&explanation))
}

pub fn hook(harness: &str, directory: &Path) -> i32 {
    let mut raw = Vec::new();
    let _ = io::stdin()
        .take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut raw);
    let resp = hook_from_bytes(harness, directory, &raw);
    println!(
        "{}",
        serde_json::to_string(&resp).unwrap_or_else(|_| "{}".to_string())
    );
    0
}

pub fn registration(harness: &str, executable: &Path) -> (&'static str, Value) {
    let command = shlex_join(&[executable.to_string_lossy().as_ref(), MARKER, harness]);
    if harness == "cursor" {
        (
            "beforeShellExecution",
            json!({"command": command, "timeout": 5, "failClosed": true}),
        )
    } else {
        let matcher = if harness == "claude" {
            "^(Bash|Read|Write|Edit)$"
        } else {
            "^Bash$"
        };
        (
            "PreToolUse",
            json!({
                "matcher": matcher,
                "hooks": [{"type": "command", "command": command, "timeout": 5}],
            }),
        )
    }
}

pub fn registered_commands(group: &Value, harness: &str) -> Vec<String> {
    let Some(obj) = group.as_object() else {
        return Vec::new();
    };
    if harness == "cursor" {
        return obj
            .get("command")
            .and_then(|v| v.as_str())
            .map(|s| vec![s.to_string()])
            .unwrap_or_default();
    }
    obj.get("hooks")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|h| h.as_object()?.get("command")?.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

pub fn callback_state(
    last: &Value,
    configured_at: f64,
    now: Option<DateTime<Utc>>,
) -> &'static str {
    let Some(at_str) = last.get("at").and_then(|v| v.as_str()) else {
        return "callback_stale";
    };
    let Ok(observed) = parse_timestamp(at_str) else {
        return "callback_stale";
    };
    let now_dt = now.unwrap_or_else(Utc::now);
    let age = (now_dt - observed).num_milliseconds() as f64 / 1000.0;
    if !(0.0..=86_400.0).contains(&age) {
        return "callback_stale";
    }
    let obs_ts = observed.timestamp() as f64 + (observed.timestamp_subsec_nanos() as f64 / 1e9);
    if obs_ts < configured_at {
        return "callback_before_configuration";
    }
    if last.get("state").and_then(|v| v.as_str()) == Some("observed") {
        "callback_observed"
    } else {
        "callback_error"
    }
}

pub fn action_details(
    harness: &str,
    directory: &Path,
    row: &Value,
    configured_at: f64,
) -> Map<String, Value> {
    let mut details = Map::new();
    for (tool, event) in harness_actions(harness) {
        let registered = row
            .get("registered_events")
            .and_then(|v| v.get(*event))
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let mut state = if registered {
            "configured_not_observed".to_string()
        } else {
            row.get("state")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string()
        };
        let mut last: Option<Value> = None;
        if registered {
            let path = directory.join(format!("{harness}-{tool}-receipt.json"));
            match read_object(&path) {
                Ok((val, _)) => {
                    let valid = val.get("schema_version").and_then(|v| v.as_i64()) == Some(1)
                        && val.get("harness").and_then(|v| v.as_str()) == Some(harness)
                        && val.get("tool").and_then(|v| v.as_str()) == Some(*tool)
                        && matches!(
                            val.get("state").and_then(|v| v.as_str()),
                            Some("observed" | "error")
                        );
                    if valid {
                        state = callback_state(&val, configured_at, None).to_string();
                        last = Some(val);
                    } else {
                        state = "callback_unavailable".to_string();
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => {
                    state = "callback_unavailable".to_string();
                }
            }
            let sup_path = directory.join(format!("{harness}-supervisor-receipt.json"));
            match read_object(&sup_path) {
                Ok((failure, _)) => {
                    let valid = failure.get("schema_version").and_then(|v| v.as_i64()) == Some(1)
                        && failure.get("harness").and_then(|v| v.as_str()) == Some(harness)
                        && failure.get("state").and_then(|v| v.as_str()) == Some("error")
                        && failure.get("source").and_then(|v| v.as_str())
                            == Some("native_supervisor");
                    if !valid {
                        state = "callback_unavailable".to_string();
                    } else if callback_state(&failure, configured_at, None) == "callback_error" {
                        let fail_at = failure
                            .get("at")
                            .and_then(|v| v.as_str())
                            .and_then(|s| parse_timestamp(s).ok());
                        let last_at = last
                            .as_ref()
                            .and_then(|l| l.get("at"))
                            .and_then(|v| v.as_str())
                            .and_then(|s| parse_timestamp(s).ok());
                        match (fail_at, last_at) {
                            (Some(_), None) => state = "callback_error".to_string(),
                            (Some(f), Some(l)) if f > l => state = "callback_error".to_string(),
                            (None, _) => state = "callback_unavailable".to_string(),
                            _ => {}
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => {
                    state = "callback_unavailable".to_string();
                }
            }
        }
        details.insert(
            (*tool).to_string(),
            json!({
                "registered": registered,
                "state": state,
                "last_callback": last.unwrap_or(Value::Null),
                "enforcement": "unverified",
            }),
        );
    }
    details
}

fn guidance_for(state: &str) -> &'static str {
    match state {
        "not_detected" => "No supported configuration directory found. Open the tool once, then install hooks.",
        "not_configured" => "Install or repair hooks.",
        "disable_setting_unverified" => "Cannot verify that Cursor honors disableAllHooks; existing hooks may still run. Use Remove BoxCop agent hooks to opt out. Settings were preserved.",
        "disabled_by_harness" => "Hooks are disabled in the tool settings. Review those settings before reconnecting.",
        "configuration_conflict" => "Configuration could not be read safely. Repair its format or permissions; existing settings were preserved.",
        "configured_not_observed" => "Perform a harmless action in the tool to check callback delivery. Restart the tool if no callback appears.",
        "callback_before_configuration" => "Configuration changed since the last callback. Check a fresh action.",
        "callback_stale" => "No recent callback evidence (within 24 hours). Run a harmless action in a fresh session and recheck.",
        "callback_error" => "The last callback could not evaluate an action. Check the installed app and local audit storage.",
        "callback_unavailable" => "Callback evidence could not be read safely. Recheck after a fresh harmless action.",
        "callback_observed" => "A callback reached BoxCop recently. This does not verify every tool event or prove the tool honored a denial.",
        _ => "Recheck the integration.",
    }
}

pub fn connection_details(harness: &str, row: &mut Map<String, Value>, now: Option<DateTime<Utc>>) {
    let now_dt = now.unwrap_or_else(Utc::now);
    let mut state = row
        .get("state")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if matches!(state.as_str(), "callback_observed" | "callback_error") {
        let last = row
            .get("last_callback")
            .cloned()
            .unwrap_or_else(|| json!({}));
        state = callback_state(&last, 0.0, Some(now_dt)).to_string();
        row.insert("state".to_string(), Value::String(state.clone()));
    }
    if let Some(actions) = row.get_mut("actions").and_then(|v| v.as_object_mut()) {
        for detail in actions.values_mut() {
            if let Some(d_obj) = detail.as_object_mut() {
                let d_state = d_obj.get("state").and_then(|v| v.as_str()).unwrap_or("");
                d_obj.insert(
                    "next_step".to_string(),
                    Value::String(guidance_for(d_state).to_string()),
                );
            }
        }
    }
    row.insert(
        "coverage".to_string(),
        Value::String(coverage_text(harness).to_string()),
    );
    let mut next_step = guidance_for(&state).to_string();
    if harness == "codex" {
        next_step.push_str(" Review and trust BoxCop in /hooks before starting a fresh session.");
    }
    row.insert("next_step".to_string(), Value::String(next_step));
    row.insert(
        "compatibility".to_string(),
        Value::String(
            "Effect evidence applies only to the recorded CLI binary and tested action; updates require a fresh effect test."
                .to_string(),
        ),
    );
}

fn file_mtime_secs(path: &Path) -> f64 {
    fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

pub fn integrations(
    mode: &str,
    home: &Path,
    directory: &Path,
    executable: &Path,
) -> Result<Value, String> {
    private_directory(directory)?;
    let state_path = directory.join("agent-integrations.json");
    let lock_path = directory.join("agent-integrations.lock");
    let c_lock = CString::new(lock_path.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    let lock_fd = unsafe {
        libc::open(
            c_lock.as_ptr(),
            libc::O_CREAT | libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if lock_fd < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let _lock_file = unsafe { File::from_raw_fd(lock_fd) };
    flock_exclusive(_lock_file.as_raw_fd(), false).map_err(|e| e.to_string())?;

    let previous = if state_path.exists() {
        read_object(&state_path).map_err(|e| e.to_string())?.0
    } else {
        json!({})
    };
    if mode == "auto" && previous.get("disabled").and_then(|v| v.as_bool()) == Some(true) {
        return Ok(json!({
            "summary": "Agent hooks: removed by user; automatic registration paused.",
            "disabled": true,
        }));
    }

    let mut harnesses = Map::new();
    for &harness in HARNESS_ORDER {
        let relative = config_path_rel(harness).unwrap();
        let path = home.join(relative);
        let (event_name, entry) = registration(harness, executable);
        let mut entries: Vec<(&str, Value)> = vec![(event_name, entry.clone())];
        if harness == "cursor" {
            for &ev in CURSOR_READ_EVENTS {
                entries.push((ev, entry.clone()));
            }
        }

        let parent_path = path.parent().unwrap();
        let parent_stat = match lstat_path(parent_path) {
            Ok(st) => st,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                harnesses.insert(harness.to_string(), json!({"state": "not_detected"}));
                continue;
            }
            Err(_) => {
                let mut conflict = json!({"state": "configuration_conflict"});
                if mode == "remove" {
                    let prev_cmd = previous
                        .get("harnesses")
                        .and_then(|h| h.get(harness))
                        .and_then(|r| r.get("command"))
                        .cloned()
                        .unwrap_or(Value::Null);
                    conflict
                        .as_object_mut()
                        .unwrap()
                        .insert("command".to_string(), prev_cmd);
                }
                harnesses.insert(harness.to_string(), conflict);
                continue;
            }
        };

        let harness_res: Result<Value, String> = (|| {
            if !is_dir(parent_stat.st_mode)
                || parent_stat.st_uid != current_uid()
                || (parent_stat.st_mode & 0o022) != 0
            {
                return Err("unsafe config directory".into());
            }
            let exists_or_link = path.exists() || fs::symlink_metadata(&path).is_ok();
            let (mut config_val, original) = if exists_or_link {
                let (obj, raw) = read_object(&path).map_err(|e| e.to_string())?;
                (obj, Some(raw))
            } else {
                (json!({}), None)
            };
            let config = config_val
                .as_object_mut()
                .ok_or_else(|| "object required".to_string())?;
            let disable_all = config.get("disableAllHooks").and_then(|v| v.as_bool()) == Some(true);
            let disable_uncertain = harness == "cursor" && disable_all;
            let read_only = mode == "status" || (disable_uncertain && mode != "remove");
            if disable_all && harness != "cursor" && mode != "remove" {
                return Ok(json!({"state": "disabled_by_harness"}));
            }
            if !config.contains_key("hooks") {
                config.insert("hooks".to_string(), json!({}));
            }
            let hooks = config
                .get_mut("hooks")
                .and_then(|v| v.as_object_mut())
                .ok_or_else(|| "unsupported config shape".to_string())?;
            let owned = previous
                .get("harnesses")
                .and_then(|h| h.get(harness))
                .and_then(|r| r.get("command"))
                .and_then(|v| v.as_str())
                .map(String::from);
            let current = registered_commands(&entry, harness)
                .into_iter()
                .next()
                .unwrap_or_default();
            let mut owned_commands: HashSet<String> = HashSet::new();
            if let Some(o) = owned {
                owned_commands.insert(o);
            }
            owned_commands.insert(current.clone());

            let mut coverage = Map::new();
            let mut removed = false;
            for (ev_name, ev_entry) in &entries {
                let groups = match hooks.get(*ev_name) {
                    None => Vec::new(),
                    Some(Value::Array(arr)) => arr.clone(),
                    Some(_) => return Err("unsupported config shape".into()),
                };
                coverage.insert(
                    (*ev_name).to_string(),
                    Value::Bool(groups.contains(ev_entry)),
                );
                let mut filtered = Vec::new();
                for group in &groups {
                    let g_obj = group
                        .as_object()
                        .ok_or_else(|| "unsupported hook group".to_string())?;
                    if harness == "cursor" {
                        let cmd = g_obj.get("command").and_then(|v| v.as_str());
                        if !cmd.map(|c| owned_commands.contains(c)).unwrap_or(false) {
                            filtered.push(group.clone());
                        }
                    } else {
                        let g_hooks = match g_obj.get("hooks") {
                            None => Vec::new(),
                            Some(Value::Array(arr)) => arr.clone(),
                            Some(_) => return Err("unsupported hook group".into()),
                        };
                        let kept: Vec<Value> = g_hooks
                            .iter()
                            .filter(|h| {
                                !h.as_object()
                                    .and_then(|o| o.get("command"))
                                    .and_then(|v| v.as_str())
                                    .map(|c| owned_commands.contains(c))
                                    .unwrap_or(false)
                            })
                            .cloned()
                            .collect();
                        if !kept.is_empty() || g_hooks.is_empty() {
                            if !g_hooks.is_empty() {
                                let mut cloned = g_obj.clone();
                                cloned.insert("hooks".to_string(), Value::Array(kept));
                                filtered.push(Value::Object(cloned));
                            } else {
                                filtered.push(group.clone());
                            }
                        }
                    }
                }
                if mode == "remove" {
                    if filtered == groups {
                        continue;
                    }
                    removed = true;
                }
                if !read_only {
                    if mode != "remove" {
                        filtered.push(ev_entry.clone());
                    }
                    hooks.insert((*ev_name).to_string(), Value::Array(filtered));
                    coverage.insert((*ev_name).to_string(), Value::Bool(mode != "remove"));
                }
            }

            let mut present = coverage.values().all(|v| v.as_bool() == Some(true));
            if !read_only && (mode != "remove" || removed) {
                if harness == "cursor" && mode != "remove" && !config.contains_key("version") {
                    config.insert("version".to_string(), json!(1));
                }
                let mut encoded_str = pretty_ascii(&config_val)?;
                encoded_str.push('\n');
                let encoded = encoded_str.into_bytes();
                if original.as_deref() != Some(encoded.as_slice()) {
                    if let Some(ref orig_bytes) = original {
                        let mut hasher = Sha256::new();
                        hasher.update(orig_bytes);
                        let bhex = hex::encode(hasher.finalize());
                        let backup =
                            directory.join(format!("{harness}-{}.config-backup.json", &bhex[..16]));
                        if !backup.exists() {
                            let c_bak = CString::new(backup.as_os_str().as_bytes())
                                .map_err(|e| e.to_string())?;
                            let fd = unsafe {
                                libc::open(
                                    c_bak.as_ptr(),
                                    libc::O_CREAT
                                        | libc::O_EXCL
                                        | libc::O_WRONLY
                                        | libc::O_NOFOLLOW
                                        | libc::O_CLOEXEC,
                                    0o600 as libc::c_uint,
                                )
                            };
                            // Never rewrite a user's config without a recoverable copy.
                            if fd < 0 {
                                return Err("config backup failed".into());
                            }
                            let mut f = unsafe { File::from_raw_fd(fd) };
                            f.write_all(orig_bytes).map_err(|e| e.to_string())?;
                            f.flush().map_err(|e| e.to_string())?;
                            f.sync_all().map_err(|e| e.to_string())?;
                        }
                    }
                    let current_raw = if path.exists() || fs::symlink_metadata(&path).is_ok() {
                        Some(read_object(&path).map_err(|e| e.to_string())?.1)
                    } else {
                        None
                    };
                    if current_raw != original {
                        return Err("config changed during install".into());
                    }
                    atomic_json(&path, &config_val)?;
                }
                present = mode != "remove";
            }

            let mut state = if present {
                "configured_not_observed".to_string()
            } else {
                "not_configured".to_string()
            };
            let mut last: Option<Value> = None;
            let rp = directory.join(format!("{harness}-receipt.json"));
            if present {
                match read_object(&rp) {
                    Ok((val, _)) => {
                        let valid = val.get("schema_version").and_then(|v| v.as_i64()) == Some(1)
                            && val.get("harness").and_then(|v| v.as_str()) == Some(harness)
                            && matches!(
                                val.get("state").and_then(|v| v.as_str()),
                                Some("observed" | "error")
                            );
                        if valid {
                            state = callback_state(&val, file_mtime_secs(&path), None).to_string();
                            last = Some(val);
                        } else {
                            state = "callback_unavailable".to_string();
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(_) => {
                        state = "callback_unavailable".to_string();
                    }
                }
            }

            let mut row = json!({
                "state": state,
                "command": current,
                "last_callback": last.unwrap_or(Value::Null),
                "requires_harness_trust": harness == "codex",
                "registered_events": Value::Object(coverage),
            });
            let mtime = if path.exists() {
                file_mtime_secs(&path)
            } else {
                0.0
            };
            let actions = action_details(harness, directory, &row, mtime);
            row.as_object_mut()
                .unwrap()
                .insert("actions".to_string(), Value::Object(actions));
            if disable_uncertain && mode != "remove" {
                row.as_object_mut().unwrap().insert(
                    "state".to_string(),
                    Value::String("disable_setting_unverified".to_string()),
                );
            }
            Ok(row)
        })();

        match harness_res {
            Ok(row) => {
                harnesses.insert(harness.to_string(), row);
            }
            Err(_) => {
                let mut conflict = json!({"state": "configuration_conflict"});
                if mode == "remove" {
                    let prev_cmd = previous
                        .get("harnesses")
                        .and_then(|h| h.get(harness))
                        .and_then(|r| r.get("command"))
                        .cloned()
                        .unwrap_or(Value::Null);
                    conflict
                        .as_object_mut()
                        .unwrap()
                        .insert("command".to_string(), prev_cmd);
                }
                harnesses.insert(harness.to_string(), conflict);
            }
        }
    }

    let mut verification_cache: VerificationCache = HashMap::new();
    for &harness in HARNESS_ORDER {
        if let Some(row_val) = harnesses.get_mut(harness) {
            if let Some(row) = row_val.as_object_mut() {
                if !row.contains_key("actions") {
                    let acts = action_details(harness, directory, &Value::Object(row.clone()), 0.0);
                    row.insert("actions".to_string(), Value::Object(acts));
                }
                if let Some(actions) = row.get_mut("actions").and_then(|v| v.as_object_mut()) {
                    for (tool, detail) in actions.iter_mut() {
                        if let Some(d_obj) = detail.as_object_mut() {
                            let registered = d_obj
                                .get("registered")
                                .and_then(|v| v.as_bool())
                                .unwrap_or(false);
                            let cb_state = d_obj
                                .get("state")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            let ver = verification(
                                harness,
                                tool,
                                directory,
                                home,
                                executable,
                                registered,
                                &cb_state,
                                None,
                                Some(&mut verification_cache),
                            );
                            let enf = ver
                                .get("state")
                                .and_then(|v| v.as_str())
                                .unwrap_or("unverified")
                                .to_string();
                            d_obj.insert("verification".to_string(), ver);
                            d_obj.insert("enforcement".to_string(), Value::String(enf));
                        }
                    }
                }
                connection_details(harness, row, None);
            }
        }
    }

    let parts: Vec<String> = HARNESS_ORDER
        .iter()
        .filter_map(|&k| {
            let st = harnesses.get(k)?.get("state")?.as_str()?.replace('_', " ");
            Some(format!("{k} {st}"))
        })
        .collect();
    let mut summary = format!("Agent action hooks: {}", parts.join(" · "));
    if harnesses
        .get("codex")
        .and_then(|v| v.get("state"))
        .and_then(|v| v.as_str())
        == Some("configured_not_observed")
    {
        summary.push_str(". Codex: review BoxCop in /hooks, then start a new session.");
    }
    summary.push_str(" Observed callbacks are historical, not a guarantee of current coverage.");

    let result = json!({
        "schema_version": 1,
        "disabled": mode == "remove",
        "harnesses": Value::Object(harnesses),
        "summary": summary,
    });
    if mode != "status" {
        atomic_json(&state_path, &result)?;
    }
    Ok(result)
}

pub fn main(args: &[String]) -> i32 {
    if args.len() == 4
        && args[0] == "--host-agent-hook"
        && config_path_rel(&args[1]).is_some()
        && args[2] == "--data-dir"
    {
        println!(
            "{}",
            serde_json::to_string(&response(&args[1], true, None)).unwrap()
        );
        return 0;
    }
    if args.len() == 8
        && args[0] == "--host-agent-integrations"
        && matches!(args[1].as_str(), "auto" | "install" | "status" | "remove")
        && args[2] == "--home"
        && args[4] == "--data-dir"
        && args[6] == "--executable"
    {
        if args[1] != "remove" {
            println!(
                "{}",
                json!({"disabled": true, "summary": "Agent hooks are disabled in this build."})
            );
            return 0;
        }
        match integrations(
            "remove",
            Path::new(&args[3]),
            Path::new(&args[5]),
            Path::new(&args[7]),
        ) {
            Ok(result) => {
                println!("{}", serde_json::to_string(&result).unwrap());
                let has_conflict = result
                    .get("harnesses")
                    .and_then(|v| v.as_object())
                    .map(|m| {
                        m.values().any(|row| {
                            row.get("state").and_then(|v| v.as_str())
                                == Some("configuration_conflict")
                        })
                    })
                    .unwrap_or(false);
                return if has_conflict { 1 } else { 0 };
            }
            Err(_) => {
                println!(
                    "{}",
                    json!({"summary": "Agent hooks: configuration unavailable; no protection claim."})
                );
                return 1;
            }
        }
    }
    2
}
