//! Explicit, user-selected software updates. Inventory itself never executes software.
//!
//! Only reviewed adapters generate argv. Client input selects IDs and approves a plan
//! fingerprint; it never supplies executable paths, package names, or commands.

use crate::exposure_advisories::{findings, numeric3};
use crate::fs_util::{
    current_uid, flock_exclusive, fstat_fd, home_dir, is_reg, now_iso_utc, open_root, openat_raw,
    shlex_join,
};
use crate::json_util::canonical;
use crate::remediation_console::ConsoleLog;
use crate::software_inventory::Scan;
use regex::Regex;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::CString;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};
use tempfile::Builder;
use uuid::Uuid;

pub const SCHEMA: &str = "boxcop.software-remediation.v1";
pub const BREW_NAMES: &[&str] = &["brotli", "cloudflared", "node", "ruby"];
pub const CLEAR: &[&str] = &["fixed_for_advisory", "not_applicable_architecture"];

static ACTIVE_CONSOLE: Mutex<Option<ConsoleLog>> = Mutex::new(None);

static PYENV_VER_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d+\.\d+\.\d+$").unwrap());
static PYTHON_DIR_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^python\d+\.\d+$").unwrap());
static ANSI_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\x1b\[[0-?]*[ -/]*[@-~]").unwrap());
static URL_CRED_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(https?://)[^/\s@]+@").unwrap());
static QUERY_SECRET_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)([?&](?:token|key|password|secret|signature|credential)[^=\s]*=)[^&\s]+")
        .unwrap()
});
static SHA256_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-f0-9]{64}$").unwrap());
static ID24_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-f0-9]{24}$").unwrap());

#[derive(Debug, Clone)]
pub struct UpdateError {
    pub message: String,
    pub returncode: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub category: String,
}

impl UpdateError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            returncode: None,
            stdout: String::new(),
            stderr: String::new(),
            category: "needs_review".to_string(),
        }
    }

    pub fn with_category(mut self, category: impl Into<String>) -> Self {
        self.category = category.into();
        self
    }

    pub fn with_io(
        mut self,
        returncode: Option<i32>,
        stdout: impl Into<String>,
        stderr: impl Into<String>,
    ) -> Self {
        self.returncode = returncode;
        self.stdout = stdout.into();
        self.stderr = stderr.into();
        self
    }

    pub fn diagnostics(&self) -> String {
        let combined = format!("{}\n{}", self.stdout, self.stderr);
        let redacted = redact(combined.trim());
        let char_count = redacted.chars().count();
        if char_count <= 6000 {
            redacted
        } else {
            redacted.chars().skip(char_count - 6000).collect()
        }
    }
}

impl std::fmt::Display for UpdateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for UpdateError {}

pub fn digest(value: &Value) -> String {
    let bytes = canonical(value).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    hex::encode(hasher.finalize())
}

pub fn needs_review(record: &Value) -> bool {
    record
        .get("advisories")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter().any(|a| {
                !a.get("state")
                    .and_then(|s| s.as_str())
                    .map(|s| CLEAR.contains(&s))
                    .unwrap_or(false)
            })
        })
        .unwrap_or(false)
}

pub fn installation(record: &Value) -> String {
    let raw_path = record.get("path").and_then(|v| v.as_str()).unwrap_or("");
    let path = Path::new(raw_path);
    for prefix in ["/opt/homebrew", "/usr/local"] {
        let root = Path::new(prefix).join("Cellar");
        if let Ok(rel) = path.strip_prefix(&root) {
            let parts: Vec<&str> = rel
                .components()
                .filter_map(|c| c.as_os_str().to_str())
                .collect();
            if (parts.len() == 2 || (parts.len() == 3 && parts[2] == "INSTALL_RECEIPT.json"))
                && !parts.is_empty()
            {
                return root.join(parts[0]).to_string_lossy().into_owned();
            }
        }
    }
    raw_path.to_string()
}

pub fn fixed(name: &str, version: &str) -> bool {
    let rows = findings(name, version, "unknown", "unknown");
    !rows.is_empty()
        && rows.iter().all(|a| {
            a.get("state")
                .and_then(|s| s.as_str())
                .map(|s| CLEAR.contains(&s))
                .unwrap_or(false)
        })
}

pub fn items(report: &Value) -> Vec<Value> {
    items_for_home(report, &home_dir())
}

pub fn items_for_home(report: &Value, home: &Path) -> Vec<Value> {
    let all_records = report
        .get("records")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let mut groups: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for record in &all_records {
        if needs_review(record) {
            groups
                .entry(installation(record))
                .or_default()
                .push(record.clone());
        }
    }

    let prev_results = report
        .get("remediation_results")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();

    let mut result = Vec::new();
    for (location, records) in groups {
        let first = &records[0];
        let name = first
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let mut adapter = "review".to_string();
        let mut detail =
            "Review vendor guidance; no verified automatic update handler is available."
                .to_string();
        let path = Path::new(&location);

        if BREW_NAMES.contains(&name.as_str())
            && (location == format!("/opt/homebrew/Cellar/{name}")
                || location == format!("/usr/local/Cellar/{name}"))
        {
            let has_receipt = records.iter().any(|r| {
                r.get("kind").and_then(|v| v.as_str()) == Some("package_metadata")
                    && Path::new(r.get("path").and_then(|v| v.as_str()).unwrap_or(""))
                        .file_name()
                        .and_then(|s| s.to_str())
                        == Some("INSTALL_RECEIPT.json")
            });
            if has_receipt {
                adapter = "homebrew".to_string();
                detail = "Update this Homebrew formula. Preview includes dependency changes. Running consumers need a restart.".to_string();
                let has_fixed = all_records.iter().any(|r| {
                    installation(r) == location
                        && fixed(
                            r.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                            r.get("version").and_then(|v| v.as_str()).unwrap_or(""),
                        )
                });
                if has_fixed {
                    adapter = "homebrew_cleanup".to_string();
                    detail = "A fixed version is installed, but old affected copies remain. Preview removal of old versions with Homebrew.".to_string();
                }
            }
        } else if name == "pillow" {
            let pyenv_root = home.join(".pyenv/versions");
            if let Ok(rel) = path.strip_prefix(&pyenv_root) {
                let parts: Vec<&str> = rel
                    .components()
                    .filter_map(|c| c.as_os_str().to_str())
                    .collect();
                if parts.len() == 6
                    && PYENV_VER_RE.is_match(parts[0])
                    && parts[1] == "lib"
                    && PYTHON_DIR_RE.is_match(parts[2])
                    && parts[3] == "site-packages"
                    && parts[4].to_ascii_lowercase().starts_with("pillow-")
                    && parts[4].ends_with(".dist-info")
                    && parts[5] == "METADATA"
                {
                    adapter = "pillow".to_string();
                    detail = "Resolve a fixed Pillow wheel for this Python environment. Review compatibility before applying.".to_string();
                }
            }
        }

        if name == "node" && location.contains("/.nvm/") {
            detail = "Migration needed: choose a patched release, migrate project pins and global packages, then remove unused old versions. Installing another Node does not remove this copy.".to_string();
        } else if matches!(
            name.as_str(),
            "claude-browser" | "cursor-browser" | "codex-browser" | "vscode-browser"
        ) {
            detail = "Vendor verification needed: this advisory has no verified desktop-version cutoff. Updating alone cannot clear it.".to_string();
        } else if name == "lm-studio" {
            detail = "Use the vendor updater and relaunch. Also review unexpected plugins and previous model downloads; an update does not remove existing persistence.".to_string();
        }

        let has_non_actionable_state = records.iter().any(|r| {
            r.get("advisories")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter().any(|a| {
                        let s = a.get("state").and_then(|v| v.as_str()).unwrap_or("");
                        !CLEAR.contains(&s) && !matches!(s, "affected_version" | "update_available")
                    })
                })
                .unwrap_or(false)
        });
        if has_non_actionable_state {
            adapter = "review".to_string();
        }

        let item_id = digest(&Value::String(location.clone()))[..24].to_string();
        let previous = prev_results
            .iter()
            .find(|r| r.get("id").and_then(|v| v.as_str()) == Some(item_id.as_str()));

        let mut state = if adapter == "homebrew_cleanup" {
            "cleanup_needed".to_string()
        } else if adapter != "review" {
            "update_needed".to_string()
        } else {
            "review_needed".to_string()
        };

        let mut sorted_records = records.clone();
        sorted_records.sort_by(|a, b| {
            a.get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .cmp(b.get("id").and_then(|v| v.as_str()).unwrap_or(""))
        });
        let evidence_rows: Vec<Value> = sorted_records
            .iter()
            .map(|r| {
                json!([
                    r.get("id").cloned().unwrap_or(Value::Null),
                    r.get("version").cloned().unwrap_or(Value::Null),
                    r.get("metadata_sha256").cloned().unwrap_or(Value::Null),
                ])
            })
            .collect();
        let key = digest(&json!(["planner-v2", evidence_rows]));

        if let Some(prev) = previous {
            if prev.get("evidence_key").and_then(|v| v.as_str()) == Some(key.as_str()) {
                let prev_status = prev.get("status").and_then(|v| v.as_str()).unwrap_or("");
                if prev_status == "migration_needed" {
                    adapter = "review".to_string();
                    state = "migration_needed".to_string();
                    detail = prev
                        .get("detail")
                        .and_then(|v| v.as_str())
                        .unwrap_or(&detail)
                        .to_string();
                } else if matches!(prev_status, "failed" | "in_progress" | "unverified")
                    && state != "cleanup_needed"
                {
                    state = prev_status.to_string();
                }
            }
        }

        let versions_set: BTreeSet<&str> = records
            .iter()
            .filter_map(|r| r.get("version").and_then(|v| v.as_str()))
            .collect();
        let versions = versions_set.into_iter().collect::<Vec<_>>().join(", ");
        let mut obs_ids: Vec<&str> = records
            .iter()
            .filter_map(|r| r.get("id").and_then(|v| v.as_str()))
            .collect();
        obs_ids.sort_unstable();

        result.push(json!({
            "id": item_id,
            "name": name,
            "state": state,
            "evidence_key": key,
            "versions": versions,
            "location": location,
            "adapter": adapter,
            "detail": detail,
            "observation_ids": obs_ids,
        }));
    }
    result
}

pub fn redact(text: &str) -> String {
    let step1 = ANSI_RE.replace_all(text, "");
    let step2 = URL_CRED_RE.replace_all(&step1, "${1}[redacted]@");
    QUERY_SECRET_RE
        .replace_all(&step2, "${1}[redacted]")
        .into_owned()
}

pub fn log_failure(argv: &[String], error: &UpdateError) {
    let _ = log_failure_in(
        &home_dir().join("Library/Application Support/BoxCop"),
        argv,
        error,
    );
}

pub fn log_failure_in(base_dir: &Path, argv: &[String], error: &UpdateError) -> Result<(), String> {
    let dir = open_root(base_dir).map_err(|e| e.to_string())?;
    let info = fstat_fd(dir.as_raw_fd()).map_err(|e| e.to_string())?;
    if info.st_uid != current_uid() || (info.st_mode & 0o7777) != 0o700 {
        return Ok(());
    }
    let fd = openat_raw(
        dir.as_raw_fd(),
        "software-remediation.jsonl",
        libc::O_WRONLY
            | libc::O_APPEND
            | libc::O_CREAT
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | libc::O_CLOEXEC,
        0o600,
    )
    .map_err(|e| e.to_string())?;
    drop(dir);

    let mut file = File::from(fd);
    let finfo = fstat_fd(file.as_raw_fd()).map_err(|e| e.to_string())?;
    if !is_reg(finfo.st_mode) || finfo.st_uid != current_uid() || finfo.st_nlink != 1 {
        return Ok(());
    }
    let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    let cmd_redacted: Vec<String> = argv.iter().map(|a| redact(a)).collect();
    let entry_val = json!({
        "at": now_iso_utc(),
        "command": cmd_redacted,
        "exit_code": error.returncode,
        "message": error.message,
        "output": error.diagnostics(),
    });
    let mut entry = serde_json::to_vec(&entry_val).map_err(|e| e.to_string())?;
    entry.push(b'\n');
    if (finfo.st_size.max(0) as usize) + entry.len() > 256 * 1024 {
        let _ = file.set_len(0);
    }
    file.write_all(&entry).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn run(argv: &[String], timeout_secs: Option<f64>) -> Result<String, UpdateError> {
    if argv.is_empty() {
        return Err(UpdateError::new("Empty command"));
    }
    if let Some(console) = ACTIVE_CONSOLE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_mut()
    {
        console.append(&format!("\n$ {}\n", shlex_join(argv)));
        console.publish(true);
    }

    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .current_dir("/")
        .env_clear()
        .env("HOME", home_dir())
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LANG", "en_US.UTF-8")
        .env("HOMEBREW_NO_AUTO_UPDATE", "1")
        .env("HOMEBREW_NO_INSTALL_CLEANUP", "1")
        .env("HOMEBREW_NO_ANALYTICS", "1")
        .env("HOMEBREW_NO_ENV_HINTS", "1")
        .env("PIP_DISABLE_PIP_VERSION_CHECK", "1");
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = cmd.spawn().map_err(|e| {
        let err = UpdateError::new(format!("Could not start package manager: {e}"));
        log_failure(argv, &err);
        err
    })?;
    let pid = child.id() as libc::pid_t;
    let mut stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| UpdateError::new("Could not capture package manager output."))?;
    let mut stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| UpdateError::new("Could not capture package manager output."))?;
    let mut out_open = true;
    let mut err_open = true;
    let out_fd = stdout_pipe.as_raw_fd();
    let err_fd = stderr_pipe.as_raw_fd();

    let deadline = timeout_secs.map(|s| Instant::now() + Duration::from_secs_f64(s.max(0.0)));
    let limit: usize = 2 * 1024 * 1024;
    let mut out_buf: Vec<u8> = Vec::new();
    let mut err_buf: Vec<u8> = Vec::new();
    let mut read_buf = [0u8; 65536];
    let mut exit_status: Option<std::process::ExitStatus> = None;

    let run_result: Result<String, UpdateError> = (|| {
        while out_open || err_open || exit_status.is_none() {
            if let Some(dl) = deadline {
                if Instant::now() > dl {
                    return Err(UpdateError::new(
                        "Updater exceeded its time or output limit. Recheck before retrying.",
                    ));
                }
            }
            let mut pfds: Vec<libc::pollfd> = Vec::with_capacity(2);
            let mut tags: Vec<&str> = Vec::with_capacity(2);
            if out_open {
                pfds.push(libc::pollfd {
                    fd: out_fd,
                    events: libc::POLLIN,
                    revents: 0,
                });
                tags.push("stdout");
            }
            if err_open {
                pfds.push(libc::pollfd {
                    fd: err_fd,
                    events: libc::POLLIN,
                    revents: 0,
                });
                tags.push("stderr");
            }

            if !pfds.is_empty() {
                let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, 100) };
                if rc > 0 {
                    for (idx, pfd) in pfds.iter().enumerate() {
                        if pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                            let read_res = if tags[idx] == "stdout" {
                                stdout_pipe.read(&mut read_buf)
                            } else {
                                stderr_pipe.read(&mut read_buf)
                            };
                            let n = match read_res {
                                Ok(0) => {
                                    if tags[idx] == "stdout" {
                                        out_open = false;
                                    } else {
                                        err_open = false;
                                    }
                                    continue;
                                }
                                Ok(n) => n,
                                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                Err(_) => {
                                    if tags[idx] == "stdout" {
                                        out_open = false;
                                    } else {
                                        err_open = false;
                                    }
                                    continue;
                                }
                            };
                            let chunk = &read_buf[..n];
                            if let Some(console) = ACTIVE_CONSOLE
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .as_mut()
                            {
                                console.feed(tags[idx], chunk);
                            }
                            let target_buf = if tags[idx] == "stdout" {
                                &mut out_buf
                            } else {
                                &mut err_buf
                            };
                            target_buf.extend_from_slice(chunk);
                            if target_buf.len() > limit {
                                if timeout_secs.is_some() {
                                    return Err(UpdateError::new(
                                        "Updater output exceeded its limit.",
                                    ));
                                }
                                let drop_n = target_buf.len() - limit;
                                target_buf.drain(..drop_n);
                            }
                        }
                    }
                }
            } else {
                std::thread::sleep(Duration::from_millis(20));
            }

            if let Some(console) = ACTIVE_CONSOLE
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .as_mut()
            {
                console.publish(false);
            }
            if exit_status.is_none() {
                if let Ok(Some(st)) = child.try_wait() {
                    exit_status = Some(st);
                }
            }
        }

        let code = exit_status.and_then(|s| s.code()).unwrap_or(-1);
        if let Some(console) = ACTIVE_CONSOLE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_mut()
        {
            console.append(&format!("\n[Command exited with code {code}]\n"));
            console.publish(true);
        }
        let stdout_str = String::from_utf8_lossy(&out_buf).into_owned();
        let stderr_str = String::from_utf8_lossy(&err_buf).into_owned();
        if code != 0 {
            return Err(UpdateError::new(format!(
                "Package manager exited with code {code}. Expand command details for the reported error."
            ))
            .with_io(Some(code), stdout_str, stderr_str));
        }
        Ok(stdout_str)
    })();

    if exit_status.is_none() {
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
        let _ = child.wait();
    }
    drop(stdout_pipe);
    drop(stderr_pipe);

    match run_result {
        Ok(out) => Ok(out),
        Err(mut error) => {
            if error.stdout.is_empty() && error.stderr.is_empty() {
                error.stdout = String::from_utf8_lossy(&out_buf).into_owned();
                error.stderr = String::from_utf8_lossy(&err_buf).into_owned();
            }
            log_failure(argv, &error);
            Err(error)
        }
    }
}

pub fn checked_executable(path: &Path, root: &Path) -> Result<String, UpdateError> {
    let resolved = fs::canonicalize(path)
        .map_err(|_| UpdateError::new("Expected package manager or interpreter is unavailable."))?;
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let under_root = resolved.starts_with(root) || resolved.starts_with(&canon_root);
    let c_res = CString::new(resolved.as_os_str().as_bytes())
        .map_err(|_| UpdateError::new("Expected package manager or interpreter is unavailable."))?;
    let is_exec = unsafe { libc::access(c_res.as_ptr(), libc::X_OK) == 0 };
    if !under_root || !resolved.is_file() || !is_exec {
        return Err(UpdateError::new(
            "Expected package manager or interpreter is unavailable.",
        ));
    }
    Ok(resolved.to_string_lossy().into_owned())
}

pub fn pillow_command(python: &str, requirement: &str) -> Vec<String> {
    vec![
        python.to_string(),
        "-I".to_string(),
        "-m".to_string(),
        "pip".to_string(),
        "--isolated".to_string(),
        "install".to_string(),
        "--disable-pip-version-check".to_string(),
        "--no-input".to_string(),
        "--index-url".to_string(),
        "https://pypi.org/simple".to_string(),
        "--only-binary=:all:".to_string(),
        "--upgrade".to_string(),
        requirement.to_string(),
    ]
}

/// The approved hash is appended as the URL fragment, so the reported URL must not
/// already carry a fragment, query or other syntax that could supply a competing
/// `sha256=` value or be re-parsed by pip as something other than one wheel path.
pub fn official_wheel_url(url: &str) -> bool {
    url.starts_with("https://files.pythonhosted.org/packages/")
        && url.ends_with(".whl")
        && url.len() <= 2048
        && url
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b':' | b'.' | b'-' | b'_'))
        && url.matches(':').count() == 1
        && !url.contains("/../")
}

pub fn pillow_dependency_script(target: &str) -> String {
    let quoted = serde_json::to_string(target).unwrap_or_else(|_| "\"\"".to_string());
    format!(
        "import importlib.metadata as m, json\n\
from pip._vendor.packaging.requirements import Requirement\n\
from pip._vendor.packaging.utils import canonicalize_name\n\
conflicts=[]\n\
for d in m.distributions():\n\
 for raw in d.requires or []:\n\
  r=Requirement(raw)\n\
  if canonicalize_name(r.name)=='pillow' and (r.marker is None or r.marker.evaluate({{'extra': ''}})) and not r.specifier.contains({quoted}): conflicts.append(d.metadata['Name'])\n\
print(json.dumps(conflicts))"
    )
}

/// Injectable execution context for testing remediation flows offline without spawning real managers.
pub trait RemediationOps {
    fn home(&self) -> PathBuf {
        home_dir()
    }
    fn run_cmd(&self, argv: &[String], timeout_secs: Option<f64>) -> Result<String, UpdateError> {
        run(argv, timeout_secs)
    }
    fn check_executable(&self, path: &Path, root: &Path) -> Result<String, UpdateError> {
        checked_executable(path, root)
    }
}

pub struct RealOps;
impl RemediationOps for RealOps {}

pub fn dependency_issues_with(
    ops: &dyn RemediationOps,
    python: &str,
) -> Result<HashSet<String>, UpdateError> {
    let argv = vec![
        python.to_string(),
        "-I".to_string(),
        "-m".to_string(),
        "pip".to_string(),
        "--isolated".to_string(),
        "check".to_string(),
    ];
    match ops.run_cmd(&argv, Some(120.0)) {
        Ok(_) => Ok(HashSet::new()),
        Err(error) => {
            if error.returncode != Some(1) || error.stdout.trim().is_empty() {
                return Err(error);
            }
            Ok(error.stdout.trim().lines().map(|s| s.to_string()).collect())
        }
    }
}

pub fn dependency_issues(python: &str) -> Result<HashSet<String>, UpdateError> {
    dependency_issues_with(&RealOps, python)
}

pub fn prepare(item: &Value, report: &Value) -> Value {
    prepare_with(&RealOps, item, report)
}

pub fn prepare_with(ops: &dyn RemediationOps, item: &Value, report: &Value) -> Value {
    let mut base = item.as_object().cloned().unwrap_or_default();
    base.insert("ready".to_string(), Value::Bool(false));
    base.insert("target".to_string(), Value::String(String::new()));
    base.insert("impact".to_string(), Value::String(String::new()));
    base.insert("fingerprint".to_string(), Value::String(String::new()));

    let adapter = item
        .get("adapter")
        .and_then(|v| v.as_str())
        .unwrap_or("review");
    if adapter == "review" {
        let detail = item
            .get("detail")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        base.insert("impact".to_string(), Value::String(detail));
        return Value::Object(base);
    }

    let step: Result<(), UpdateError> = (|| {
        if report
            .get("incomplete")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        {
            return Err(UpdateError::new(
                "Scan has coverage gaps. Resolve them and recheck before updating.",
            ));
        }
        let obs_ids: HashSet<&str> = item
            .get("observation_ids")
            .and_then(|v| v.as_array())
            .map(|a| a.iter().filter_map(|v| v.as_str()).collect())
            .unwrap_or_default();
        let mut records: Vec<Value> = report
            .get("records")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter(|r| {
                        r.get("id")
                            .and_then(|v| v.as_str())
                            .map(|id| obs_ids.contains(id))
                            .unwrap_or(false)
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        records.sort_by(|a, b| {
            a.get("id")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .cmp(b.get("id").and_then(|v| v.as_str()).unwrap_or(""))
        });
        let mut evidence: Vec<Value> = records
            .iter()
            .map(|r| {
                json!({
                    "id": r.get("id").cloned().unwrap_or(Value::Null),
                    "version": r.get("version").cloned().unwrap_or(Value::Null),
                    "metadata_sha256": r.get("metadata_sha256").cloned().unwrap_or(Value::Null),
                    "identity": r.get("identity").cloned().unwrap_or(Value::Null),
                })
            })
            .collect();

        let item_name = item.get("name").and_then(|v| v.as_str()).unwrap_or("");
        let item_location = item.get("location").and_then(|v| v.as_str()).unwrap_or("");

        if matches!(adapter, "homebrew" | "homebrew_cleanup") {
            let prefix = Path::new(item_location)
                .parent()
                .and_then(|p| p.parent())
                .ok_or_else(|| UpdateError::new("Invalid Homebrew location."))?;
            let brew = ops.check_executable(&prefix.join("bin/brew"), prefix)?;
            let raw_info = ops.run_cmd(
                &[
                    brew.clone(),
                    "info".to_string(),
                    "--json=v2".to_string(),
                    "--formula".to_string(),
                    item_name.to_string(),
                ],
                Some(120.0),
            )?;
            let parsed_info: Value = serde_json::from_str(&raw_info).map_err(|_| {
                UpdateError::new(
                    "Could not verify the update plan. Recheck the package manager and retry.",
                )
            })?;
            let formulae = parsed_info
                .get("formulae")
                .and_then(|v| v.as_array())
                .ok_or_else(|| {
                    UpdateError::new("Only the official Homebrew formula is supported.")
                })?;
            if formulae.len() != 1
                || formulae[0].get("name").and_then(|v| v.as_str()) != Some(item_name)
                || formulae[0].get("tap").and_then(|v| v.as_str()) != Some("homebrew/core")
            {
                return Err(UpdateError::new(
                    "Only the official Homebrew formula is supported.",
                ));
            }
            let formula = &formulae[0];
            if formula
                .get("pinned")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
                || formula
                    .get("deprecated")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                || formula
                    .get("disabled")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
            {
                return Err(
                    UpdateError::new("Pinned or unavailable formula needs manual review.")
                        .with_category("migration_needed"),
                );
            }

            if adapter == "homebrew_cleanup" {
                let installed = formula
                    .get("installed")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                let Some(active_str) =
                    formula
                        .get("linked_keg")
                        .and_then(|v| v.as_str())
                        .filter(|act| {
                            !act.is_empty()
                                && installed.iter().any(|r| {
                                    let ver =
                                        r.get("version").and_then(|v| v.as_str()).unwrap_or("");
                                    ver == *act
                                        && fixed(item_name, ver.split('_').next().unwrap_or(ver))
                                })
                        })
                else {
                    return Err(UpdateError::new(
                        "A fixed active Homebrew version must be verified before cleanup.",
                    ));
                };
                let preview = ops
                    .run_cmd(
                        &[
                            brew,
                            "cleanup".to_string(),
                            "--dry-run".to_string(),
                            item_name.to_string(),
                        ],
                        Some(120.0),
                    )?
                    .trim()
                    .to_string();
                if preview.is_empty() {
                    return Err(UpdateError::new(
                        "Homebrew did not propose cleanup. Review old copies manually.",
                    ));
                }
                base.insert("target".to_string(), Value::String(active_str.to_string()));
                base.insert(
                    "impact".to_string(),
                    Value::String(format!(
                        "Remove old installed versions for this formula. Homebrew may also remove its stale downloads. This is not reversible without reinstalling; restart old consumers first.\n{preview}"
                    )),
                );
                evidence.push(formula.clone());
                base.insert("ready".to_string(), Value::Bool(true));
                let fp = compute_fingerprint(&base, &evidence);
                base.insert("fingerprint".to_string(), Value::String(fp));
                return Ok(());
            }

            let target = formula
                .get("versions")
                .and_then(|v| v.get("stable"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let Some((target_major, _, _)) = numeric3(target) else {
                return Err(UpdateError::new(
                    "Homebrew does not currently offer a verified fixed release in its local catalog. Refresh Homebrew and try again.",
                ));
            };
            if !fixed(item_name, target) {
                return Err(UpdateError::new(
                    "Homebrew does not currently offer a verified fixed release in its local catalog. Refresh Homebrew and try again.",
                ));
            }
            if matches!(item_name, "node" | "ruby") {
                let major_change = records.iter().any(|r| {
                    let cur = r.get("version").and_then(|v| v.as_str()).unwrap_or("");
                    match numeric3(cur) {
                        None => true,
                        Some(v) => v.0 != target_major,
                    }
                });
                if major_change {
                    return Err(UpdateError::new(
                        "This upgrade changes runtime major version. Review project compatibility and migrate explicitly.",
                    )
                    .with_category("migration_needed"));
                }
            }
            let preview = ops
                .run_cmd(
                    &[
                        brew,
                        "upgrade".to_string(),
                        "--dry-run".to_string(),
                        "--formula".to_string(),
                        item_name.to_string(),
                    ],
                    Some(120.0),
                )?
                .trim()
                .to_string();
            if preview.is_empty() {
                return Err(UpdateError::new(
                    "Homebrew did not propose an upgrade. Review retained old installations.",
                ));
            }
            let mut impact = format!(
                "Homebrew upgrade preview (dependencies may also change):\n{preview}\nAfter verifying a fixed active replacement, BoxCop will automatically run Homebrew cleanup for this formula if affected old copies remain. Cleanup removes old versions and may remove stale downloads; restoring them requires reinstalling. Restart affected apps or services afterward. Embedded copies are not updated."
            );
            let linked = formula
                .get("linked_keg")
                .and_then(|v| v.as_str())
                .map(|s| !s.is_empty())
                .unwrap_or(false);
            let keg_only = formula
                .get("keg_only")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if !linked && !keg_only {
                impact.push_str("\nThis formula is currently unlinked. Upgrading may link the replacement and change shell command resolution; review this before applying.");
            }
            base.insert("target".to_string(), Value::String(target.to_string()));
            base.insert("impact".to_string(), Value::String(impact));
            evidence.push(formula.clone());
        } else if adapter == "pillow" {
            let pyenv_root = ops.home().join(".pyenv/versions");
            let rel = Path::new(item_location)
                .strip_prefix(&pyenv_root)
                .map_err(|_| {
                    UpdateError::new(
                        "Could not verify the update plan. Recheck the package manager and retry.",
                    )
                })?;
            let first_part = rel
                .components()
                .next()
                .and_then(|c| c.as_os_str().to_str())
                .ok_or_else(|| UpdateError::new("Invalid pyenv path."))?;
            let environment = pyenv_root.join(first_part);
            let python = ops.check_executable(&environment.join("bin/python3"), &environment)?;
            let baseline = dependency_issues_with(ops, &python)?;
            let mut baseline_sorted: Vec<String> = baseline.into_iter().collect();
            baseline_sorted.sort();
            base.insert(
                "existing_issues".to_string(),
                Value::Array(baseline_sorted.iter().cloned().map(Value::String).collect()),
            );

            let tmp_dir = Builder::new()
                .prefix("boxcop-pillow-")
                .tempdir()
                .map_err(|_| {
                    UpdateError::new(
                        "Could not verify the update plan. Recheck the package manager and retry.",
                    )
                })?;
            let report_path = tmp_dir.path().join("resolution.json");
            let mut resolve_cmd = pillow_command(&python, "Pillow>=13.0.0,<14.0.0");
            resolve_cmd.push("--dry-run".to_string());
            resolve_cmd.push("--report".to_string());
            resolve_cmd.push(report_path.to_string_lossy().into_owned());
            if let Err(error) = ops.run_cmd(&resolve_cmd, Some(120.0)) {
                let cat = if error
                    .diagnostics()
                    .contains("No matching distribution found")
                {
                    "migration_needed"
                } else {
                    "needs_review"
                };
                return Err(UpdateError::new(
                    "No compatible fixed Pillow wheel could be resolved for this Python. Review command details; if no matching distribution exists, migrate this environment to a newer Python.",
                )
                .with_io(error.returncode, error.stdout, error.stderr)
                .with_category(cat));
            }
            let meta = fs::metadata(&report_path).map_err(|_| {
                UpdateError::new(
                    "Could not verify the update plan. Recheck the package manager and retry.",
                )
            })?;
            if meta.len() > 1024 * 1024 {
                return Err(UpdateError::new("Package resolution report is too large."));
            }
            let report_text = fs::read_to_string(&report_path).map_err(|_| {
                UpdateError::new(
                    "Could not verify the update plan. Recheck the package manager and retry.",
                )
            })?;
            let resolution_json: Value = serde_json::from_str(&report_text).map_err(|_| {
                UpdateError::new(
                    "Could not verify the update plan. Recheck the package manager and retry.",
                )
            })?;
            let install = resolution_json
                .get("install")
                .and_then(|v| v.as_array())
                .ok_or_else(|| {
                    UpdateError::new(
                        "Pillow needs additional dependency changes or no update was resolved. Review this environment.",
                    )
                })?;
            if install.len() != 1
                || install[0]
                    .get("metadata")
                    .and_then(|m| m.get("name"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_ascii_lowercase())
                    .as_deref()
                    != Some("pillow")
            {
                return Err(UpdateError::new(
                    "Pillow needs additional dependency changes or no update was resolved. Review this environment.",
                ));
            }
            let pkg = &install[0];
            let target = pkg
                .get("metadata")
                .and_then(|m| m.get("version"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if numeric3(target).is_none() || !fixed("pillow", target) {
                return Err(UpdateError::new(
                    "No compatible verified fixed Pillow release was found.",
                ));
            }
            let url = pkg
                .get("download_info")
                .and_then(|d| d.get("url"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !official_wheel_url(url) {
                return Err(UpdateError::new("Only official PyPI wheels are supported."));
            }
            let sha = pkg
                .get("download_info")
                .and_then(|d| d.get("archive_info"))
                .and_then(|a| a.get("hashes"))
                .and_then(|h| h.get("sha256"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if !SHA256_RE.is_match(sha) {
                return Err(UpdateError::new("Resolved wheel has no valid SHA-256."));
            }
            let script = pillow_dependency_script(target);
            let conflicts_raw = ops.run_cmd(
                &[python, "-I".to_string(), "-c".to_string(), script],
                Some(120.0),
            )?;
            let conflicts: Value = serde_json::from_str(&conflicts_raw).map_err(|_| {
                UpdateError::new(
                    "Could not verify the update plan. Recheck the package manager and retry.",
                )
            })?;
            if conflicts.as_array().is_none_or(|a| !a.is_empty()) {
                return Err(UpdateError::new(
                    "Installed packages constrain Pillow to an incompatible version. Migrate this environment first.",
                )
                .with_category("migration_needed"));
            }
            let mut impact = format!(
                "Install Pillow {target} into {}. This may be a major upgrade; application behavior still needs testing. Restart Python consumers afterward.",
                environment.display()
            );
            if !baseline_sorted.is_empty() {
                let _ = write!(
                    impact,
                    " This environment already has {} dependency issue(s); unrelated existing issues do not block this update.",
                    baseline_sorted.len()
                );
                let diag = redact(&format!(
                    "Existing dependency issues (before updating):\n{}",
                    baseline_sorted.join("\n")
                ));
                let truncated: String = diag.chars().take(6000).collect();
                base.insert("diagnostics".to_string(), Value::String(truncated));
            }
            base.insert("target".to_string(), Value::String(target.to_string()));
            base.insert("impact".to_string(), Value::String(impact));
            base.insert(
                "artifact".to_string(),
                Value::String(format!("{url}#sha256={sha}")),
            );
            evidence.push(json!({"wheel": url, "sha256": sha}));
        }

        base.insert("ready".to_string(), Value::Bool(true));
        let fp = compute_fingerprint(&base, &evidence);
        base.insert("fingerprint".to_string(), Value::String(fp));
        Ok(())
    })();

    if let Err(error) = step {
        base.insert("impact".to_string(), Value::String(error.message.clone()));
        base.insert(
            "diagnostics".to_string(),
            Value::String(error.diagnostics()),
        );
        base.insert(
            "blocked_status".to_string(),
            Value::String(error.category.clone()),
        );
    }

    Value::Object(base)
}

fn compute_fingerprint(base: &Map<String, Value>, evidence: &[Value]) -> String {
    let mut item_without_state = Map::new();
    for (k, v) in base {
        if k != "state" {
            item_without_state.insert(k.clone(), v.clone());
        }
    }
    digest(&json!({
        "item": Value::Object(item_without_state),
        "evidence": evidence,
    }))
}

pub fn apply<F>(item_id: &str, fingerprint: &str, scan: F) -> Value
where
    F: FnMut() -> Value,
{
    apply_with(&RealOps, item_id, fingerprint, scan)
}

pub fn apply_with<F>(
    ops: &dyn RemediationOps,
    item_id: &str,
    fingerprint: &str,
    mut scan: F,
) -> Value
where
    F: FnMut() -> Value,
{
    let home = ops.home();
    let report = scan();
    let item = items_for_home(&report, &home)
        .into_iter()
        .find(|i| i.get("id").and_then(|v| v.as_str()) == Some(item_id));
    let Some(item) = item else {
        return json!({
            "id": item_id,
            "status": "needs_review",
            "detail": "Installation changed or is no longer flagged. Recheck software.",
        });
    };
    let plan = prepare_with(ops, &item, &report);
    if plan.get("ready").and_then(|v| v.as_bool()) != Some(true)
        || plan.get("fingerprint").and_then(|v| v.as_str()) != Some(fingerprint)
    {
        return json!({
            "id": item_id,
            "status": "needs_review",
            "detail": "Update plan changed or is unavailable. Preview again before applying.",
        });
    }

    let adapter = item.get("adapter").and_then(|v| v.as_str()).unwrap_or("");
    let item_name = item.get("name").and_then(|v| v.as_str()).unwrap_or("");
    let item_location = item.get("location").and_then(|v| v.as_str()).unwrap_or("");

    let exec_result: Result<Value, UpdateError> = (|| {
        let executable: String;
        if matches!(adapter, "homebrew" | "homebrew_cleanup") {
            let prefix = Path::new(item_location)
                .parent()
                .and_then(|p| p.parent())
                .ok_or_else(|| UpdateError::new("Invalid Homebrew location."))?;
            executable = ops.check_executable(&prefix.join("bin/brew"), prefix)?;
            let command = if adapter == "homebrew_cleanup" {
                vec![
                    executable.clone(),
                    "cleanup".to_string(),
                    item_name.to_string(),
                ]
            } else {
                vec![
                    executable.clone(),
                    "upgrade".to_string(),
                    "--formula".to_string(),
                    item_name.to_string(),
                ]
            };
            ops.run_cmd(&command, None)?;
        } else {
            let pyenv_root = home.join(".pyenv/versions");
            let rel = Path::new(item_location)
                .strip_prefix(&pyenv_root)
                .map_err(|_| UpdateError::new("Invalid pyenv path."))?;
            let first_part = rel
                .components()
                .next()
                .and_then(|c| c.as_os_str().to_str())
                .ok_or_else(|| UpdateError::new("Invalid pyenv path."))?;
            let root = pyenv_root.join(first_part);
            executable = ops.check_executable(&root.join("bin/python3"), &root)?;
            let artifact = plan.get("artifact").and_then(|v| v.as_str()).unwrap_or("");
            let mut cmd = pillow_command(&executable, artifact);
            cmd.push("--no-deps".to_string());
            ops.run_cmd(&cmd, None)?;
            let existing: HashSet<String> = plan
                .get("existing_issues")
                .and_then(|v| v.as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let now_issues = dependency_issues_with(ops, &executable)?;
            let mut added: Vec<String> = now_issues.difference(&existing).cloned().collect();
            added.sort();
            if !added.is_empty() {
                return Err(UpdateError::new(
                    "Pillow updated, but new dependency issues were detected. Review this environment before using it.",
                )
                .with_io(None, added.join("\n"), ""));
            }
        }

        let mut after = scan();
        let match_records = |rep: &Value| -> Vec<Value> {
            let loc_parent2 = Path::new(item_location).parent().and_then(|p| p.parent());
            rep.get("records")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter(|r| {
                            if matches!(adapter, "homebrew" | "homebrew_cleanup") {
                                installation(r) == item_location
                            } else {
                                r.get("name").and_then(|v| v.as_str()) == Some("pillow")
                                    && Path::new(
                                        r.get("path").and_then(|v| v.as_str()).unwrap_or(""),
                                    )
                                    .parent()
                                    .and_then(|p| p.parent())
                                        == loc_parent2
                            }
                        })
                        .cloned()
                        .collect()
                })
                .unwrap_or_default()
        };

        let mut matching = match_records(&after);
        let after_incomplete = |rep: &Value| {
            rep.get("incomplete")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
        };
        let has_mixed = |rows: &[Value]| {
            let any_fixed = rows.iter().any(|r| {
                fixed(
                    r.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                    r.get("version").and_then(|v| v.as_str()).unwrap_or(""),
                )
            });
            let any_unfixed = rows.iter().any(|r| {
                !fixed(
                    r.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                    r.get("version").and_then(|v| v.as_str()).unwrap_or(""),
                )
            });
            any_fixed && any_unfixed
        };

        if !after_incomplete(&after) && !matching.is_empty() && has_mixed(&matching) {
            if adapter == "homebrew" {
                let cleanup = items_for_home(&after, &home).into_iter().find(|i| {
                    i.get("id").and_then(|v| v.as_str()) == Some(item_id)
                        && i.get("adapter").and_then(|v| v.as_str()) == Some("homebrew_cleanup")
                });
                let cleanup_plan = cleanup.as_ref().map(|c| prepare_with(ops, c, &after));
                let ready = cleanup_plan
                    .as_ref()
                    .and_then(|p| p.get("ready"))
                    .and_then(|v| v.as_bool())
                    == Some(true);
                if !ready {
                    let impact = cleanup_plan
                        .as_ref()
                        .and_then(|p| p.get("impact"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("Review retained old copies.");
                    return Ok(json!({
                        "id": item_id,
                        "status": "cleanup_needed",
                        "detail": format!("Upgrade succeeded, but automatic cleanup could not be verified. {impact}"),
                    }));
                }
                if let Err(err) = ops.run_cmd(
                    &[executable, "cleanup".to_string(), item_name.to_string()],
                    None,
                ) {
                    return Ok(json!({
                        "id": item_id,
                        "status": "cleanup_needed",
                        "detail": "Upgrade succeeded, but automatic old-version cleanup failed. Retry cleanup.",
                        "diagnostics": err.diagnostics(),
                    }));
                }
                after = scan();
                matching = match_records(&after);
                if !after_incomplete(&after) && !matching.is_empty() && has_mixed(&matching) {
                    return Ok(json!({
                        "id": item_id,
                        "status": "cleanup_needed",
                        "detail": "Upgrade succeeded, but Homebrew cleanup left affected old copies. Review retained versions.",
                    }));
                }
            } else {
                return Ok(json!({
                    "id": item_id,
                    "status": "cleanup_needed",
                    "detail": "Cleanup left affected old copies. Review retained versions.",
                }));
            }
        }

        let any_unfixed = matching.iter().any(|r| {
            !fixed(
                r.get("name").and_then(|v| v.as_str()).unwrap_or(""),
                r.get("version").and_then(|v| v.as_str()).unwrap_or(""),
            )
        });
        if after_incomplete(&after) || matching.is_empty() || any_unfixed {
            return Ok(json!({
                "id": item_id,
                "status": "unverified",
                "detail": "Updater completed, but the rescan could not verify every installed copy. Review retained versions and scan coverage.",
            }));
        }
        Ok(json!({
            "id": item_id,
            "status": "restart_needed",
            "detail": "Fixed installed version verified. Restart affected apps or services; running and embedded copies remain unverified.",
        }))
    })();

    match exec_result {
        Ok(val) => val,
        Err(error) => json!({
            "id": item_id,
            "status": "failed",
            "detail": error.message,
            "diagnostics": error.diagnostics(),
        }),
    }
}

pub fn load_results() -> Vec<Value> {
    load_results_in(&home_dir().join("Library/Application Support/BoxCop"))
}

pub fn load_results_in(base_dir: &Path) -> Vec<Value> {
    let Ok(dir) = open_root(base_dir) else {
        return Vec::new();
    };
    let Ok(fd) = openat_raw(
        dir.as_raw_fd(),
        "software-remediation-results.json",
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        0,
    ) else {
        return Vec::new();
    };
    drop(dir);

    let mut file = File::from(fd);
    let Ok(info) = fstat_fd(file.as_raw_fd()) else {
        return Vec::new();
    };
    if !is_reg(info.st_mode)
        || info.st_uid != current_uid()
        || (info.st_mode & 0o077) != 0
        || info.st_size < 0
        || info.st_size > 2 * 1024 * 1024
    {
        return Vec::new();
    }
    let mut raw = Vec::new();
    if file.read_to_end(&mut raw).is_err() {
        return Vec::new();
    }
    let Ok(Value::Array(rows)) = serde_json::from_slice::<Value>(&raw) else {
        return Vec::new();
    };
    if rows.len() > 128 {
        return Vec::new();
    }
    let valid = rows.iter().all(|r| {
        r.as_object()
            .map(|o| {
                ["id", "status", "detail"]
                    .iter()
                    .all(|k| o.get(*k).and_then(|v| v.as_str()).is_some())
            })
            .unwrap_or(false)
    });
    if valid {
        rows
    } else {
        Vec::new()
    }
}

pub fn save_result(result: &Value) -> Result<Value, String> {
    save_result_in(
        &home_dir().join("Library/Application Support/BoxCop"),
        result,
    )
}

pub fn save_result_in(base_dir: &Path, result: &Value) -> Result<Value, String> {
    let mut row = result.as_object().cloned().unwrap_or_default();
    row.insert("attempted_at".to_string(), Value::String(now_iso_utc()));
    let row_id = row
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let row_val = Value::Object(row);

    let mut rows = vec![row_val.clone()];
    for existing in load_results_in(base_dir) {
        if existing.get("id").and_then(|v| v.as_str()) != Some(row_id.as_str()) {
            rows.push(existing);
        }
    }
    rows.truncate(128);
    let data = serde_json::to_vec(&rows).map_err(|e| e.to_string())?;
    if data.len() > 2 * 1024 * 1024 {
        return Err("Result history too large".into());
    }

    let dir = open_root(base_dir).map_err(|e| e.to_string())?;
    let info = fstat_fd(dir.as_raw_fd()).map_err(|e| e.to_string())?;
    if info.st_uid != current_uid() || (info.st_mode & 0o7777) != 0o700 {
        return Err("Private data directory required".into());
    }
    let tmp_name = format!(".remediation-{}", Uuid::new_v4().simple());
    let c_tmp = CString::new(tmp_name.as_bytes()).map_err(|e| e.to_string())?;
    let write_res = (|| -> Result<(), String> {
        let out_fd = openat_raw(
            dir.as_raw_fd(),
            &tmp_name,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
        .map_err(|e| e.to_string())?;
        let mut file = File::from(out_fd);
        file.write_all(&data).map_err(|e| e.to_string())?;
        file.flush().map_err(|e| e.to_string())?;
        file.sync_all().map_err(|e| e.to_string())?;
        drop(file);
        let rc = unsafe {
            libc::renameat(
                dir.as_raw_fd(),
                c_tmp.as_ptr(),
                dir.as_raw_fd(),
                c"software-remediation-results.json".as_ptr(),
            )
        };
        if rc < 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        Ok(())
    })();
    unsafe {
        libc::unlinkat(dir.as_raw_fd(), c_tmp.as_ptr(), 0);
    }
    write_res?;
    Ok(row_val)
}

pub fn main(argv: &[String]) -> i32 {
    if argv.len() != 1 || !matches!(argv[0].as_str(), "prepare" | "apply") {
        eprintln!("usage: --software-remediation {{prepare,apply}}");
        return 2;
    }
    let operation = argv[0].as_str();
    let outcome: Result<Value, String> = (|| {
        let mut raw = Vec::new();
        io::stdin()
            .take(16385)
            .read_to_end(&mut raw)
            .map_err(|e| e.to_string())?;
        if raw.len() > 16384 {
            return Err("Request too large".into());
        }
        let request: Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
        let req_obj = request
            .as_object()
            .ok_or_else(|| "Invalid request".to_string())?;

        let directory = home_dir().join("Library/Application Support/BoxCop");
        let dir_fd = open_root(&directory).map_err(|e| e.to_string())?;
        let dir_info = fstat_fd(dir_fd.as_raw_fd()).map_err(|e| e.to_string())?;
        if dir_info.st_uid != current_uid() || (dir_info.st_mode & 0o7777) != 0o700 {
            return Err("Application data directory must be private and owned".into());
        }
        let lock_fd = openat_raw(
            dir_fd.as_raw_fd(),
            "software-remediation.lock",
            libc::O_CREAT | libc::O_RDWR | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            0o600,
        )
        .map_err(|e| e.to_string())?;
        drop(dir_fd);

        let lock_info = fstat_fd(lock_fd.as_raw_fd()).map_err(|e| e.to_string())?;
        if !is_reg(lock_info.st_mode)
            || lock_info.st_uid != current_uid()
            || lock_info.st_nlink != 1
        {
            return Err("Invalid update lock".into());
        }
        flock_exclusive(lock_fd.as_raw_fd(), true).map_err(|e| e.to_string())?;

        let result = if operation == "prepare" {
            let ids = req_obj
                .get("ids")
                .and_then(|v| v.as_array())
                .ok_or_else(|| "Invalid selection".to_string())?;
            if ids.is_empty() || ids.len() > 128 {
                return Err("Invalid selection".into());
            }
            let mut seen_ids = HashSet::new();
            let mut ordered_ids = Vec::new();
            for item in ids {
                let s = item
                    .as_str()
                    .ok_or_else(|| "Invalid selection".to_string())?;
                if seen_ids.insert(s.to_string()) {
                    ordered_ids.push(s.to_string());
                }
            }
            let mut report = Scan::new().run(None);
            if let Some(obj) = report.as_object_mut() {
                obj.insert(
                    "remediation_results".to_string(),
                    Value::Array(load_results()),
                );
            }
            let candidates: std::collections::HashMap<String, Value> = items(&report)
                .into_iter()
                .filter_map(|i| {
                    let id = i.get("id").and_then(|v| v.as_str())?.to_string();
                    Some((id, i))
                })
                .collect();
            let mut plans = Vec::new();
            for id in ordered_ids {
                if let Some(cand) = candidates.get(&id) {
                    plans.push(prepare(cand, &report));
                }
            }
            for plan in &plans {
                let ready = plan.get("ready").and_then(|v| v.as_bool()).unwrap_or(false);
                let adapter = plan.get("adapter").and_then(|v| v.as_str()).unwrap_or("");
                if !ready && adapter != "review" {
                    let _ = save_result(&json!({
                        "id": plan.get("id").cloned().unwrap_or(Value::Null),
                        "name": plan.get("name").cloned().unwrap_or(Value::Null),
                        "versions": plan.get("versions").cloned().unwrap_or(Value::Null),
                        "evidence_key": plan.get("evidence_key").cloned().unwrap_or(Value::Null),
                        "status": plan.get("blocked_status").and_then(|v| v.as_str()).unwrap_or("needs_review"),
                        "detail": plan.get("impact").cloned().unwrap_or(Value::Null),
                        "diagnostics": plan.get("diagnostics").and_then(|v| v.as_str()).unwrap_or(""),
                    }));
                }
            }
            json!({
                "schema": SCHEMA,
                "plans": plans,
                "results": load_results(),
            })
        } else {
            let id = req_obj
                .get("id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Invalid approval".to_string())?;
            let fp = req_obj
                .get("fingerprint")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Invalid approval".to_string())?;
            if !ID24_RE.is_match(id) || !SHA256_RE.is_match(fp) {
                return Err("Invalid approval".into());
            }
            let report = Scan::new().run(None);
            let selected = items(&report)
                .into_iter()
                .find(|i| i.get("id").and_then(|v| v.as_str()) == Some(id));
            let mut context = Map::new();
            if let Some(sel) = selected {
                for key in ["name", "versions", "evidence_key"] {
                    if let Some(val) = sel.get(key) {
                        context.insert(key.to_string(), val.clone());
                    }
                }
            }
            let mut in_prog = context.clone();
            in_prog.insert("id".to_string(), Value::String(id.to_string()));
            in_prog.insert(
                "status".to_string(),
                Value::String("in_progress".to_string()),
            );
            in_prog.insert(
                "detail".to_string(),
                Value::String(
                    "Update started; completion has not been recorded. Recheck before retrying."
                        .to_string(),
                ),
            );
            save_result(&Value::Object(in_prog))?;

            let console = ConsoleLog::new(id, redact)?;
            *ACTIVE_CONSOLE.lock().unwrap_or_else(|e| e.into_inner()) = Some(console);
            let outcome = apply(id, fp, || Scan::new().run(None));
            if let Some(mut c) = ACTIVE_CONSOLE
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take()
            {
                let st = outcome
                    .get("status")
                    .and_then(|v| v.as_str())
                    .unwrap_or("failed");
                let dt = outcome.get("detail").and_then(|v| v.as_str()).unwrap_or("");
                c.finish(st, dt);
            }
            let mut saved_obj = outcome.as_object().cloned().unwrap_or_default();
            for (k, v) in context {
                saved_obj.insert(k, v);
            }
            let saved = save_result(&Value::Object(saved_obj))?;
            json!({
                "schema": SCHEMA,
                "plans": [],
                "results": [saved],
            })
        };
        drop(lock_fd);
        Ok(result)
    })();

    match outcome {
        Ok(val) => {
            println!(
                "{}",
                serde_json::to_string(&val).unwrap_or_else(|_| "{}".to_string())
            );
            0
        }
        Err(_) => {
            let err_val = json!({
                "schema": SCHEMA,
                "plans": [],
                "results": [],
                "error": "Update request unavailable or another update is in progress. Recheck and retry.",
            });
            println!("{err_val}");
            1
        }
    }
}
