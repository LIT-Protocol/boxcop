//! The BoxCop engine entry point: one-shot argv modes and the app's pipe service.

use crate::containment;
use crate::engine::Engine;
use crate::fs_util::{current_uid, fstat_fd, fstatat_nofollow, is_dir, is_reg, openat_raw};
use crate::host_agents;
use crate::json_util::{as_exact_i64, compact_ascii, parse_strict_json};
use crate::local_package_policy::state_directory as package_state_directory;
use crate::model_files::remove_model;
use crate::package_runtime::PackageRuntime;
use crate::package_scripts::{self, ScriptRuntime};
use crate::package_service;
use crate::security_events::security_events;
use crate::self_test;
use crate::software_inventory;
use crate::software_remediation;
use crate::store::Store;
use crate::workflow_context::validate_context;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use std::ffi::CString;
use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Component, Path};
use std::sync::{Arc, LazyLock};

pub const MAX_LINE_BYTES: usize = 262_144; // Includes the terminating LF, on both pipes.

static REQUEST_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_-]{1,64}$").unwrap());

fn error_message(code: &str) -> &'static str {
    match code {
        "invalid_request" => "Invalid request.",
        "line_too_large" => "Request line too large.",
        _ => "Internal engine error.",
    }
}

pub fn make_error(code: &str, identifier: Option<&str>) -> Value {
    json!({
        "version": 1,
        "id": identifier,
        "ok": false,
        "error": {
            "code": code,
            "message": error_message(code),
        },
    })
}

fn request_id(request: &Value) -> Option<String> {
    let val = request.as_object()?.get("id")?.as_str()?;
    if REQUEST_ID_RE.is_match(val) {
        Some(val.to_string())
    } else {
        None
    }
}

fn validate_request(request: &Value) -> Result<(), String> {
    let obj = request
        .as_object()
        .ok_or_else(|| "Invalid envelope".to_string())?;
    if request_id(request).is_none() {
        return Err("Invalid envelope".into());
    }
    if obj.get("version").and_then(as_exact_i64) != Some(1) {
        return Err("Invalid version".into());
    }
    let operation = obj
        .get("op")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Invalid operation".to_string())?;

    let mut expected: HashSet<&'static str> = ["version", "id", "op"].into_iter().collect();
    match operation {
        "status" | "shutdown" => {}
        "package_protection" => {
            expected.insert("action");
        }
        "script_protection" => {
            expected.insert("action");
            expected.insert("package");
            expected.insert("host");
        }
        "security_events" => {
            expected.insert("limit");
        }
        "approve_command" => {
            expected.insert("event_id");
        }
        "workflow_context" => {
            expected.insert("context");
        }
        "workflow_clear" => {}
        _ => return Err("Invalid operation".into()),
    }

    let release = operation == "package_protection"
        && matches!(
            obj.get("action").and_then(|v| v.as_str()),
            Some("allow" | "revoke")
        );
    if release {
        expected.insert("ecosystem");
        expected.insert("package");
        expected.insert("package_version");
    }
    if operation == "workflow_clear" && obj.contains_key("remove_model") {
        expected.insert("remove_model");
        if obj.get("remove_model").and_then(|v| v.as_bool()).is_none() {
            return Err("Invalid model removal flag".into());
        }
    }

    let actual: HashSet<&str> = obj.keys().map(|k| k.as_str()).collect();
    if actual != expected {
        return Err("Invalid fields".into());
    }

    if operation == "package_protection" {
        let action = obj
            .get("action")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Invalid package action".to_string())?;
        if !release && !matches!(action, "status" | "enable" | "disable") {
            return Err("Invalid package action".into());
        }
        if release {
            let eco = obj
                .get("ecosystem")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Invalid ecosystem".to_string())?;
            if !matches!(eco, "npm" | "PyPI") {
                return Err("Invalid ecosystem".into());
            }
            let pkg = obj
                .get("package")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Invalid release".to_string())?;
            let ver = obj
                .get("package_version")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Invalid release".to_string())?;
            let pkg_len = pkg.chars().count();
            let ver_len = ver.chars().count();
            if pkg_len == 0 || pkg_len > 214 || ver_len == 0 || ver_len > 128 {
                return Err("Invalid release".into());
            }
        }
    } else if operation == "script_protection" {
        let action = obj
            .get("action")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Invalid install-script action".to_string())?;
        if !matches!(action, "status" | "enable" | "disable" | "allow" | "revoke") {
            return Err("Invalid install-script action".into());
        }
        for key in ["package", "host"] {
            let val = obj
                .get(key)
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Invalid install-script rule".to_string())?;
            if val.chars().count() > 255 {
                return Err("Invalid install-script rule".into());
            }
        }
    } else if operation == "workflow_context" {
        let ctx = obj
            .get("context")
            .ok_or_else(|| "Invalid context".to_string())?;
        validate_context(ctx)?;
    } else if operation == "approve_command" {
        let event_id = obj
            .get("event_id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Invalid event id".to_string())?;
        if event_id.chars().count() != 36 {
            return Err("Invalid event id".into());
        }
    } else if operation == "security_events" {
        let limit = obj
            .get("limit")
            .and_then(as_exact_i64)
            .ok_or_else(|| "Invalid limit".to_string())?;
        if !(1..=200).contains(&limit) {
            return Err("Invalid limit".into());
        }
    }
    Ok(())
}

fn ensure_package_runtime(engine: &Engine) -> Arc<PackageRuntime> {
    let mut guard = engine.package_runtime.lock().unwrap();
    if let Some(ref rt) = *guard {
        return rt.clone();
    }
    let rt = Arc::new(PackageRuntime::default());
    *guard = Some(rt.clone());
    rt
}

fn ensure_script_runtime(engine: &Engine) -> Arc<ScriptRuntime> {
    let mut guard = engine.script_runtime.lock().unwrap();
    if let Some(ref rt) = *guard {
        return rt.clone();
    }
    let rt = Arc::new(ScriptRuntime::default());
    *guard = Some(rt.clone());
    rt
}

fn dispatch(request: &Value, engine: &Engine) -> Result<Value, String> {
    let operation = request["op"].as_str().unwrap_or("");
    match operation {
        "package_protection" => {
            let rt = ensure_package_runtime(engine);
            let res = rt.command(
                request["action"].as_str().unwrap_or(""),
                request.get("ecosystem").and_then(|v| v.as_str()),
                request.get("package").and_then(|v| v.as_str()),
                request.get("package_version").and_then(|v| v.as_str()),
            );
            Ok(json!({"packageProtection": res}))
        }
        "script_protection" => {
            let rt = ensure_script_runtime(engine);
            let res = rt.command(
                request["action"].as_str().unwrap_or(""),
                request["package"].as_str().unwrap_or(""),
                request["host"].as_str().unwrap_or(""),
            );
            Ok(json!({"scriptProtection": res}))
        }
        "approve_command" => {
            let approved = engine
                .store
                .approve_command(request["event_id"].as_str().unwrap_or(""))?;
            Ok(json!({"commandApproved": approved}))
        }
        "security_events" => {
            let limit = request["limit"].as_u64().unwrap_or(50) as usize;
            let pkg_dir = engine
                .package_runtime
                .lock()
                .unwrap()
                .as_ref()
                .map(|r| r.directory.clone())
                .unwrap_or_else(package_state_directory);
            let script_dir = engine
                .script_runtime
                .lock()
                .unwrap()
                .as_ref()
                .map(|r| r.directory.clone())
                .unwrap_or_else(package_scripts::state_directory);
            let events = security_events(limit, &engine.store, &pkg_dir, &script_dir)?;
            Ok(json!({"events": events}))
        }
        "workflow_clear" => {
            engine.workflow_context.clear();
            engine.classifier.clear();
            if request.get("remove_model").and_then(|v| v.as_bool()) != Some(true) {
                return Ok(json!({"workflowCleared": true}));
            }
            let freed =
                remove_model(engine.model_directory.as_deref(), 5.0).map_err(|e| e.to_string())?;
            Ok(json!({
                "workflowCleared": true,
                "modelRemoved": freed.is_some(),
                "freedBytes": freed.unwrap_or(0),
            }))
        }
        "workflow_context" => {
            let wf = engine
                .workflow_context
                .accept(&request["context"], &engine.classifier)?;
            Ok(json!({"workflow": wf}))
        }
        "status" => {
            let registry = engine
                .package_runtime
                .lock()
                .unwrap()
                .as_ref()
                .map(|r| r.has_server())
                .unwrap_or(false);
            let scripts = engine
                .script_runtime
                .lock()
                .unwrap()
                .as_ref()
                .map(|r| r.has_proxy())
                .unwrap_or(false);
            let mut obj = Map::new();
            obj.insert("ready".to_string(), json!(true));
            obj.insert("protocol".to_string(), json!(1));
            obj.insert("engine".to_string(), json!("rules"));
            obj.insert("monitoring".to_string(), json!(false));
            obj.insert("network_listener".to_string(), json!(registry || scripts));
            if registry {
                obj.insert("package_registry_listener".to_string(), json!(true));
            }
            if scripts {
                obj.insert("install_script_listener".to_string(), json!(true));
            }
            Ok(Value::Object(obj))
        }
        _ => Ok(json!({"stopped": true})),
    }
}

pub fn handle_line(line: &[u8], engine: &Engine) -> (Value, bool) {
    let mut identifier: Option<String> = None;
    let parsed = (|| -> Result<Value, String> {
        if !line.ends_with(b"\n") {
            return Err("Incomplete frame".into());
        }
        let req = parse_strict_json(line)?;
        identifier = request_id(&req);
        validate_request(&req)?;
        Ok(req)
    })();

    let request = match parsed {
        Ok(req) => req,
        Err(_) => return (make_error("invalid_request", identifier.as_deref()), false),
    };

    match dispatch(&request, engine) {
        Ok(result) => {
            let stopped = request["op"].as_str() == Some("shutdown");
            (
                json!({
                    "version": 1,
                    "id": identifier,
                    "ok": true,
                    "result": result,
                }),
                stopped,
            )
        }
        Err(_) => (make_error("internal_error", identifier.as_deref()), false),
    }
}

fn encode_frame(response: &Value) -> Vec<u8> {
    let fallback = || {
        let id = response.get("id").and_then(|v| v.as_str());
        let mut wire = compact_ascii(&make_error("internal_error", id))
            .unwrap_or_else(|_| b"{\"version\":1,\"id\":null,\"ok\":false,\"error\":{\"code\":\"internal_error\",\"message\":\"Internal engine error.\"}}".to_vec());
        wire.push(b'\n');
        wire
    };
    match compact_ascii(response) {
        Ok(mut wire) => {
            wire.push(b'\n');
            if wire.len() > MAX_LINE_BYTES {
                fallback()
            } else {
                wire
            }
        }
        Err(_) => fallback(),
    }
}

fn write_raw_fd(fd: RawFd, data: &[u8]) -> io::Result<()> {
    let mut offset = 0;
    while offset < data.len() {
        let n = unsafe {
            libc::write(
                fd,
                data[offset..].as_ptr() as *const libc::c_void,
                data.len() - offset,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "Response pipe closed",
            ));
        }
        offset += n as usize;
    }
    Ok(())
}

fn check_directory(info: &libc::stat, final_dir: bool) -> Result<(), String> {
    let mode = info.st_mode & 0o7777;
    if !is_dir(info.st_mode) {
        return Err("Not a directory".into());
    }
    let uid = current_uid();
    if final_dir {
        if info.st_uid != uid || mode != 0o700 {
            return Err("Data directory is not private and owned".into());
        }
    } else if (info.st_uid != 0 && info.st_uid != uid)
        || ((mode & 0o022) != 0
            && !(info.st_uid == 0 && (mode & (libc::S_ISVTX as libc::mode_t)) != 0))
    {
        return Err("Untrusted parent directory".into());
    }
    Ok(())
}

fn check_database_files(directory_fd: RawFd) -> Result<(), String> {
    let uid = current_uid();
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let name = format!("events.sqlite3{suffix}");
        let mut stable = false;
        for _ in 0..3 {
            let info = match fstatat_nofollow(directory_fd, &name) {
                Ok(st) => st,
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    stable = true;
                    break;
                }
                Err(e) => return Err(e.to_string()),
            };
            if !is_reg(info.st_mode) || info.st_uid != uid || (info.st_mode & 0o7777) != 0o600 {
                return Err("Unsafe database file".into());
            }
            if info.st_nlink == 1 {
                stable = true;
                break;
            }
            if suffix.is_empty() || info.st_nlink != 0 {
                return Err("Unsafe database file".into());
            }
        }
        if !stable {
            return Err("Unstable database file".into());
        }
    }
    Ok(())
}

pub fn private_store(raw_path: &str, timeout_secs: u64) -> Result<Store, String> {
    let path = Path::new(raw_path);
    if !path.is_absolute() || !raw_path.starts_with('/') {
        return Err("An absolute private data directory is required".into());
    }
    let mut parts: Vec<String> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(p) => {
                let s = p.to_str().ok_or_else(|| "Invalid UTF-8 path".to_string())?;
                parts.push(s.to_string());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::Prefix(_) => {
                return Err("An absolute private data directory is required".into());
            }
        }
    }
    if parts.is_empty() {
        return Err("An absolute private data directory is required".into());
    }

    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let c_root = CString::new("/").unwrap();
    let root_raw = unsafe { libc::open(c_root.as_ptr(), flags) };
    if root_raw < 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    let mut dir_fd = unsafe { OwnedFd::from_raw_fd(root_raw) };
    check_directory(
        &fstat_fd(dir_fd.as_raw_fd()).map_err(|e| e.to_string())?,
        false,
    )?;

    let total = parts.len();
    for (idx, part) in parts.iter().enumerate() {
        let c_part = CString::new(part.as_bytes()).map_err(|e| e.to_string())?;
        let mk_rc = unsafe { libc::mkdirat(dir_fd.as_raw_fd(), c_part.as_ptr(), 0o700) };
        if mk_rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::AlreadyExists {
                return Err(err.to_string());
            }
        }
        let next_fd = openat_raw(dir_fd.as_raw_fd(), part, flags, 0).map_err(|e| e.to_string())?;
        dir_fd = next_fd;
        let info = fstat_fd(dir_fd.as_raw_fd()).map_err(|e| e.to_string())?;
        check_directory(&info, idx + 1 == total)?;
    }

    check_database_files(dir_fd.as_raw_fd())?;
    match openat_raw(
        dir_fd.as_raw_fd(),
        "events.sqlite3",
        libc::O_CREAT | libc::O_EXCL | libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0o600,
    ) {
        Ok(_created) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.to_string()),
    }
    check_database_files(dir_fd.as_raw_fd())?;
    let store = Store::open(path.join("events.sqlite3"), timeout_secs as f64)?;
    check_database_files(dir_fd.as_raw_fd())?;
    Ok(store)
}

/// Read a single bounded line (at most `MAX_LINE_BYTES + 1` bytes) without draining unbounded input.
fn read_bounded_line<R: BufRead>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    while buf.len() <= MAX_LINE_BYTES {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            break;
        }
        let remaining = (MAX_LINE_BYTES + 1) - buf.len();
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let take = (pos + 1).min(remaining);
            buf.extend_from_slice(&avail[..take]);
            reader.consume(take);
            if pos < remaining {
                break;
            }
        } else {
            let take = avail.len().min(remaining);
            buf.extend_from_slice(&avail[..take]);
            reader.consume(take);
        }
    }
    Ok(buf)
}

pub fn serve<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
    engine: &Engine,
) -> io::Result<i32> {
    loop {
        let line = read_bounded_line(&mut reader)?;
        if line.is_empty() {
            return Ok(0);
        }
        if line.len() > MAX_LINE_BYTES {
            let frame = encode_frame(&make_error("line_too_large", None));
            writer.write_all(&frame)?;
            writer.flush()?;
            return Ok(2);
        }
        let (response, stopped) = handle_line(&line, engine);
        drop(line);
        let frame = encode_frame(&response);
        writer.write_all(&frame)?;
        writer.flush()?;
        if stopped {
            return Ok(0);
        }
    }
}

struct RawFdWriter(RawFd);
impl Write for RawFdWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        write_raw_fd(self.0, buf)?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn main_with_args(arguments: &[String]) -> i32 {
    if arguments.first().map(|s| s.as_str()) == Some("--package-setup") {
        return package_service::management_main(&arguments[1..]);
    }
    if arguments.len() == 1 && arguments[0] == "--self-test" {
        return self_test::main();
    }
    if arguments.first().map(|s| s.as_str()) == Some("--protection-status") {
        return self_test::protection_status(&arguments[1..]);
    }
    if arguments.first().map(|s| s.as_str()) == Some("--contain") {
        return containment::main_args(&arguments[1..]);
    }
    if arguments.first().map(|s| s.as_str()) == Some("--software-remediation") {
        return software_remediation::main(&arguments[1..]);
    }
    if arguments.first().map(|s| s.as_str()) == Some("--software-inventory") {
        return software_inventory::main(&arguments[1..]);
    }
    if matches!(
        arguments.first().map(|s| s.as_str()),
        Some("--host-agent-hook" | "--host-agent-integrations")
    ) {
        return host_agents::main(arguments);
    }

    let previous_mask = unsafe { libc::umask(0o077) };
    let code = (|| {
        if arguments.len() != 2 || arguments[0] != "--data-dir" {
            let _ = io::stderr().write_all(b"BoxCop engine could not start.\n");
            return 2;
        }
        let store = match private_store(&arguments[1], 10) {
            Ok(s) => s,
            Err(_) => {
                let _ = io::stderr().write_all(b"BoxCop engine could not start.\n");
                return 2;
            }
        };
        let engine = Engine::new(store);
        let stdin = io::stdin();
        let reader = BufReader::new(stdin.lock());
        let writer = RawFdWriter(libc::STDOUT_FILENO);
        let exit_code = serve(reader, writer, &engine).unwrap_or(1);
        if let Some(pkg) = engine.package_runtime.lock().unwrap().as_ref() {
            pkg.close();
        }
        if let Some(scr) = engine.script_runtime.lock().unwrap().as_ref() {
            scr.close();
        }
        exit_code
    })();
    unsafe {
        libc::umask(previous_mask);
    }
    code
}

pub fn main_entry() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    main_with_args(&args)
}
