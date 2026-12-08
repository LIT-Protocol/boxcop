//! Bounded offline inventory, automatic defaults and explicit-root test support.
//!
//! Descriptor-relative traversal never follows symlinks (including root ancestors).
//! Only metadata is parsed; no package, interpreter, helper or installer is executed.

use crate::deployment_metadata;
use crate::exposure_advisories::{self, REVIEWED_AT};
use crate::feed_advisories::{self, REVIEWED_AT as FEED_REVIEWED_AT};
use crate::fs_util::{
    current_uid, fstat_fd, fstatat_nofollow, home_dir, is_dir, is_reg, is_symlink, now_iso_utc,
    open_root as fs_open_root, openat_raw, stat_ctime_ns, stat_mtime_ns,
};
use crate::inventory_metadata;
use crate::november_advisories::REVIEWED_AT as NOVEMBER_REVIEWED_AT;
use crate::software_findings::{agent_prompt, findings_report};
use crate::software_remediation::{items as remediation_items, load_results};
use crate::supply_chain::assess;
use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::io::{Cursor, Write};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, Instant};
use uuid::Uuid;

pub const MAX_RECORDS: usize = 128;

pub const REVIEWED_NAMES: &[&str] = &[
    "php",
    "node",
    "nodejs",
    "brotli",
    "pillow",
    "ruby",
    "wasmtime",
    "wasmtime-cli",
    "electrum",
    "litellm",
    "@subql/common",
    "tailscale",
    "headscale",
    "teamviewer",
];

pub fn app_id_product(bundle_id: &str) -> Option<&'static str> {
    match bundle_id {
        "com.google.Chrome" => Some("chrome"),
        "org.mozilla.firefox" => Some("firefox"),
        "com.teamviewer.TeamViewer" | "com.teamviewer.TeamViewerHost" => Some("teamviewer"),
        "io.tailscale.ipn.macos" | "io.tailscale.ipn.macsys" => Some("tailscale"),
        "org.electrum.electrum" => Some("electrum"),
        "ai.elementlabs.lmstudio" => Some("lm-studio"),
        "com.cloudflare.1dot1dot1dot1.macos" => Some("cloudflare-warp"),
        "com.todesktop.230313mzl4w4u92" => Some("cursor-browser"),
        "com.microsoft.VSCode" => Some("vscode-browser"),
        "com.anthropic.claudefordesktop" => Some("claude-browser"),
        "com.openai.codex" => Some("codex-browser"),
        _ => None,
    }
}

static SEP_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[-_.]+").unwrap());
static COMPOSER_V_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^v[0-9]+\.[0-9]+\.[0-9]+$").unwrap());
static RUNTIME_DIR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:python[0-9.]+|[0-9]+\.[0-9]+)$").unwrap());
static VERSION_DIR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^v?[0-9]+\.[0-9]+\.[0-9]+$").unwrap());
static XML_CTRL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[\x00-\x08\x0b\x0c\x0e-\x1f]").unwrap());

/// Accept stray XML control characters tolerated by macOS, in memory only.
///
/// Always try the original bytes first, including binary/other-encoding plists.
/// The fallback is limited to UTF-8 XML and preserves legal XML whitespace.
/// Callers retain the original bytes for metadata digests and identity.
pub fn parse_plist(data: &[u8]) -> Result<plist::Value, String> {
    if let Ok(val) = plist::Value::from_reader(Cursor::new(data)) {
        return Ok(val);
    }
    let raw_str = std::str::from_utf8(data).map_err(|e| format!("invalid plist utf-8: {e}"))?;
    let text = raw_str.strip_prefix('\u{feff}').unwrap_or(raw_str);
    let trimmed = text.trim_start();
    if !trimmed.starts_with("<?xml") && !trimmed.starts_with("<plist") {
        return Err("invalid plist".into());
    }
    let cleaned = XML_CTRL_RE.replace_all(text, "");
    if cleaned.as_ref() == text {
        return Err("invalid xml plist".into());
    }
    plist::Value::from_reader(Cursor::new(cleaned.as_bytes()))
        .map_err(|e| format!("invalid cleaned plist: {e}"))
}

fn default_roots(home: Option<&Path>) -> Vec<(PathBuf, &'static str)> {
    let home = home.map(PathBuf::from).unwrap_or_else(home_dir);
    vec![
        (PathBuf::from("/Applications"), "apps"),
        (home.join("Applications"), "apps"),
        (PathBuf::from("/opt/homebrew/Cellar"), "cellar"),
        (PathBuf::from("/usr/local/Cellar"), "cellar"),
        (home.join(".pyenv/versions"), "versions"),
        (home.join(".local/share/uv/python"), "versions"),
        (home.join(".asdf/installs"), "managers"),
        (home.join(".local/share/mise/installs"), "managers"),
        (home.join(".nvm/versions/node"), "versions"),
        (home.join(".rbenv/versions"), "versions"),
        (home.join("Library/Python"), "runtime"),
        (home.join(".wasmtime"), "wasmtime"),
        (PathBuf::from("/Library/PrivilegedHelperTools"), "helpers"),
        (PathBuf::from("/Library/LaunchDaemons"), "helpers"),
        (PathBuf::from("/opt/homebrew/Caskroom"), "caskroom"),
        (PathBuf::from("/usr/local/Caskroom"), "caskroom"),
    ]
}

pub fn defaults(home: Option<&Path>) -> Vec<PathBuf> {
    default_roots(home).into_iter().map(|(p, _)| p).collect()
}

pub fn open_root(path: &Path) -> Result<OwnedFd, std::io::Error> {
    fs_open_root(path)
}

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Minimal RFC 822 / Python `BytesHeaderParser` header extractor for dist-info `METADATA`.
fn parse_metadata_headers(data: &[u8]) -> (String, String) {
    // Only inspect header section before blank line.
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut current_key: Option<String> = None;
    let mut current_val = String::new();

    let flush = |key: &mut Option<String>,
                 val: &mut String,
                 name: &mut Option<String>,
                 version: &mut Option<String>| {
        if let Some(k) = key.take() {
            let trimmed = val.trim().to_string();
            if k.eq_ignore_ascii_case("name") && name.is_none() {
                *name = Some(trimmed);
            } else if k.eq_ignore_ascii_case("version") && version.is_none() {
                *version = Some(trimmed);
            }
        }
        val.clear();
    };

    for raw_line in data.split(|&b| b == b'\n') {
        let line_bytes = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line_bytes.is_empty() {
            break;
        }
        // RFC 822 continuation line
        if matches!(line_bytes[0], b' ' | b'\t') {
            if current_key.is_some() {
                let text = String::from_utf8_lossy(line_bytes);
                current_val.push('\n');
                current_val.push_str(&text);
            }
            continue;
        }
        flush(&mut current_key, &mut current_val, &mut name, &mut version);
        if let Some(colon) = line_bytes.iter().position(|&b| b == b':') {
            let k = String::from_utf8_lossy(&line_bytes[..colon]).to_string();
            let v = String::from_utf8_lossy(&line_bytes[colon + 1..])
                .trim_start_matches([' ', '\t'])
                .to_string();
            current_key = Some(k);
            current_val = v;
        }
    }
    flush(&mut current_key, &mut current_val, &mut name, &mut version);
    (name.unwrap_or_default(), version.unwrap_or_default())
}

struct DirStream {
    ptr: *mut libc::DIR,
}

impl DirStream {
    fn from_dir_fd(fd: RawFd) -> Result<Self, std::io::Error> {
        let dup_fd = unsafe { libc::dup(fd) };
        if dup_fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let dir = unsafe { libc::fdopendir(dup_fd) };
        if dir.is_null() {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(dup_fd) };
            return Err(err);
        }
        Ok(Self { ptr: dir })
    }

    fn next_entry(&mut self) -> Result<Option<Vec<u8>>, std::io::Error> {
        loop {
            unsafe {
                // Reset errno before readdir so we can distinguish EOF from error.
                set_errno(0);
                let ent = libc::readdir(self.ptr);
                if ent.is_null() {
                    let e = std::io::Error::last_os_error();
                    if e.raw_os_error() == Some(0) {
                        return Ok(None);
                    }
                    return Err(e);
                }
                let name = CStr::from_ptr((*ent).d_name.as_ptr()).to_bytes();
                if name == b"." || name == b".." {
                    continue;
                }
                return Ok(Some(name.to_vec()));
            }
        }
    }
}

impl Drop for DirStream {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe { libc::closedir(self.ptr) };
        }
    }
}

#[cfg(target_os = "macos")]
unsafe fn set_errno(v: i32) {
    *libc::__error() = v;
}

#[cfg(target_os = "linux")]
unsafe fn set_errno(v: i32) {
    *libc::__errno_location() = v;
}

pub struct Scan {
    pub entries: usize,
    pub bytes: usize,
    pub max_entries: usize,
    pub max_bytes: usize,
    started: Instant,
    deadline: Instant,
    pub records: Vec<Value>,
    pub roots: Vec<Value>,
    pub issues: Vec<String>,
    pub limitations: Vec<String>,
    pub issue_details: Vec<Value>,
    pub issue_count: usize,
    root_entries: usize,
    root_entry_limit: usize,
    pub incomplete: bool,
    seen: HashSet<String>,
    npm_feed: HashSet<&'static str>,
    homebrew_feed: HashSet<&'static str>,
}

impl Default for Scan {
    fn default() -> Self {
        Self::new()
    }
}

impl Scan {
    pub fn new() -> Self {
        Self::with_limits(300_000, 5.0, 16 * 1024 * 1024)
    }

    pub fn with_limits(max_entries: usize, max_seconds: f64, max_bytes: usize) -> Self {
        let started = Instant::now();
        let dur = Duration::from_secs_f64(max_seconds.max(0.0));
        Self {
            entries: 0,
            bytes: 0,
            max_entries,
            max_bytes,
            started,
            deadline: started + dur,
            records: Vec::new(),
            roots: Vec::new(),
            issues: Vec::new(),
            limitations: Vec::new(),
            issue_details: Vec::new(),
            issue_count: 0,
            root_entries: 0,
            root_entry_limit: max_entries,
            incomplete: false,
            seen: HashSet::new(),
            npm_feed: feed_advisories::ecosystem_packages("npm"),
            homebrew_feed: feed_advisories::ecosystem_packages("homebrew"),
        }
    }

    pub fn issue(&mut self, reason: &str, path: Option<&Path>) {
        self.incomplete = true;
        self.issue_count += 1;
        if !self.issues.iter().any(|r| r == reason) {
            self.issues.push(reason.to_string());
        }
        if let Some(p) = path {
            if self.issue_details.len() < 64 {
                self.issue_details.push(json!({
                    "reason": reason,
                    "path": p.to_string_lossy(),
                }));
            }
        }
    }

    pub fn limitation(&mut self, reason: &str) {
        if !self.limitations.iter().any(|r| r == reason) {
            self.limitations.push(reason.to_string());
        }
    }

    pub fn available(&mut self) -> bool {
        if self.entries.saturating_sub(self.root_entries) >= self.root_entry_limit {
            let last_root = self
                .roots
                .last()
                .and_then(|r| r.get("path"))
                .and_then(|v| v.as_str())
                .map(PathBuf::from);
            self.issue("root_entry_limit", last_root.as_deref());
            return false;
        }
        if self.entries >= self.max_entries
            || self.bytes >= self.max_bytes
            || Instant::now() >= self.deadline
            || self.records.len() >= MAX_RECORDS
        {
            self.issue("scan_limit_reached", None);
            return false;
        }
        true
    }

    pub fn read(
        &mut self,
        fd: RawFd,
        name: &str,
        max_size: usize,
    ) -> Result<(Vec<u8>, libc::stat), String> {
        let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
        let child = openat_raw(fd, name, flags, 0).map_err(|e| e.to_string())?;
        let before = fstat_fd(child.as_raw_fd()).map_err(|e| e.to_string())?;
        if !is_reg(before.st_mode) || before.st_size < 0 || (before.st_size as usize) > max_size {
            return Err("not bounded regular metadata".into());
        }
        let mut data = Vec::with_capacity((before.st_size as usize).min(65536));
        let mut buf = [0u8; 65536];
        while data.len() <= max_size {
            if !self.available() {
                return Err("scan bound".into());
            }
            let want = 65536.min(max_size + 1 - data.len());
            let n = unsafe {
                libc::read(
                    child.as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    want,
                )
            };
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err.to_string());
            }
            if n == 0 {
                break;
            }
            let n = n as usize;
            data.extend_from_slice(&buf[..n]);
            self.bytes += n;
        }
        let after = fstat_fd(child.as_raw_fd()).map_err(|e| e.to_string())?;
        if data.len() > max_size
            || (
                before.st_dev,
                before.st_ino,
                before.st_size,
                stat_mtime_ns(&before),
                stat_ctime_ns(&before),
            ) != (
                after.st_dev,
                after.st_ino,
                after.st_size,
                stat_mtime_ns(&after),
                stat_ctime_ns(&after),
            )
        {
            return Err("metadata changed".into());
        }
        Ok((data, after))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &mut self,
        name: &str,
        version: &str,
        path: &Path,
        kind: &str,
        data: &[u8],
        info: Option<&libc::stat>,
        channel: &str,
    ) {
        if name.is_empty() || name.chars().count() > 128 || version.chars().count() > 128 {
            self.issue("invalid_metadata", None);
            return;
        }
        let path_str = path.to_string_lossy();
        let declaration = matches!(
            kind,
            "deployment_image_declaration" | "go_module_declaration" | "source_release_metadata"
        );
        let key = if declaration {
            format!("{path_str}#{name}@{version}")
        } else if matches!(kind, "composer_metadata" | "maven_archive_metadata") {
            format!("{path_str}#{name}")
        } else {
            path_str.to_string()
        };
        if self.seen.contains(&key) {
            return;
        }
        if self.records.len() >= MAX_RECORDS {
            self.issue("record_limit", None);
            return;
        }
        self.seen.insert(key.clone());

        let mut rows = exposure_advisories::findings(name, version, "unknown", channel);
        if declaration {
            for row in &mut rows {
                if let Some(obj) = row.as_object_mut() {
                    let orig_state = obj
                        .get("state")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    obj.insert(
                        "declared_version_state".to_string(),
                        Value::String(orig_state.clone()),
                    );
                    if orig_state == "fixed_for_advisory" {
                        obj.insert("state".to_string(), Value::String("unresolved".to_string()));
                    }
                    let prereq = obj
                        .get("prerequisites")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    obj.insert(
                        "prerequisites".to_string(),
                        Value::String(format!(
                            "{prereq} This is a local declaration/source tree, not verified installed or running code; fixed declarations remain unresolved until deployment is verified."
                        )),
                    );
                }
            }
        }
        let finding_val = assess(name, version, None)
            .map(|f| serde_json::to_value(f).unwrap_or(Value::Null))
            .unwrap_or(Value::Null);
        let needs_review = rows.iter().any(|r| {
            !matches!(
                r.get("state").and_then(|v| v.as_str()),
                Some("fixed_for_advisory" | "not_applicable_architecture")
            )
        });
        let identity_val = match info {
            Some(st) => json!({
                "device": st.st_dev,
                "inode": st.st_ino,
                "size": st.st_size,
                "mtime_ns": stat_mtime_ns(st),
                "owner_uid": st.st_uid,
            }),
            None => Value::Null,
        };
        let meta_sha = if data.is_empty() {
            Value::Null
        } else {
            Value::String(sha256_hex(data))
        };
        let record_id = &sha256_hex(key.as_bytes())[..24];
        self.records.push(json!({
            "id": record_id,
            "name": name,
            "version": if version.is_empty() { "unknown" } else { version },
            "path": path_str,
            "kind": kind,
            "metadata_sha256": meta_sha,
            "identity": identity_val,
            "trust": "metadata_only",
            "architecture": "unknown",
            "channel": channel,
            "finding": finding_val,
            "assessment": if needs_review { "review_required" } else { "no_snapshot_match" },
            "advisories": rows,
            "running_state": "unknown",
            "embedded_dependencies": "not_fully_enumerated",
            "configuration": "unknown",
            "remediation": "Review the advisory, update through the software vendor, then restart/rebuild consumers. No executable policy was changed.",
        }));
    }

    pub fn package(
        &mut self,
        package: &str,
        version: &str,
        ecosystem: &str,
        path: &Path,
        data: &[u8],
        info: Option<&libc::stat>,
    ) {
        let lower = package.to_ascii_lowercase();
        let normalized = if ecosystem == "python" {
            SEP_RE.replace_all(&lower, "-").into_owned()
        } else {
            lower.clone()
        };
        if feed_advisories::is_known_name(&normalized) {
            if !feed_advisories::ecosystem_packages(ecosystem).contains(normalized.as_str()) {
                return;
            }
            if version.is_empty() {
                self.issue("missing_package_version", Some(path));
            }
            let clean_version = if ecosystem == "composer" && COMPOSER_V_RE.is_match(version) {
                &version[1..]
            } else {
                version
            };
            let channel = if normalized == "jenkins-lts" {
                "lts"
            } else if normalized == "jenkins" {
                "weekly"
            } else {
                "unknown"
            };
            let kind = if ecosystem == "composer" {
                "composer_metadata"
            } else {
                "package_metadata"
            };
            self.record(&normalized, clean_version, path, kind, data, info, channel);
        } else if ecosystem != "composer" {
            let canon = SEP_RE.replace_all(&lower, "-");
            if REVIEWED_NAMES.contains(&canon.as_ref()) {
                self.record(
                    package,
                    version,
                    path,
                    "package_metadata",
                    data,
                    info,
                    "unknown",
                );
            }
        }
    }

    fn composer(&mut self, data: &[u8], info: &libc::stat, path: &Path) -> Result<(), String> {
        let row: Value = serde_json::from_slice(data).map_err(|e| e.to_string())?;
        let packages = match &row {
            Value::Object(map) => map
                .get("packages")
                .and_then(|v| v.as_array())
                .ok_or_else(|| "invalid Composer package list".to_string())?,
            Value::Array(arr) => arr,
            _ => return Err("invalid Composer package list".into()),
        };
        if packages.len() > 2000 {
            return Err("invalid Composer package list".into());
        }
        let mut names = HashSet::new();
        for pkg in packages {
            let Some(name) = pkg
                .as_object()
                .and_then(|m| m.get("name"))
                .and_then(|v| v.as_str())
            else {
                return Err("invalid Composer package".into());
            };
            let lower = name.to_ascii_lowercase();
            if !names.insert(lower) {
                return Err("duplicate Composer package".into());
            }
        }
        for pkg in packages {
            if !self.available() {
                return Ok(());
            }
            self.entries += 1;
            let obj = pkg.as_object().unwrap();
            let name = obj["name"].as_str().unwrap();
            match obj.get("version") {
                None => self.package(name, "", "composer", path, data, Some(info)),
                Some(Value::String(ver)) => {
                    self.package(name, ver, "composer", path, data, Some(info))
                }
                Some(_) => self.issue("invalid_metadata", None),
            }
        }
        Ok(())
    }

    fn app(&mut self, fd: RawFd, path: &Path) -> Result<(), std::io::Error> {
        let flags = libc::O_RDONLY
            | libc::O_DIRECTORY
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | libc::O_CLOEXEC;
        let contents = openat_raw(fd, "Contents", flags, 0)?;
        let (data, info) = self
            .read(contents.as_raw_fd(), "Info.plist", 262_144)
            .map_err(|e| {
                if e.contains("No such file") || e.contains("os error 2") {
                    std::io::Error::from(std::io::ErrorKind::NotFound)
                } else {
                    std::io::Error::new(std::io::ErrorKind::InvalidData, e)
                }
            })?;
        let parsed = parse_plist(&data)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        let dict = parsed.as_dictionary().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "plist not dict")
        })?;
        let bundle_id = dict.get("CFBundleIdentifier").and_then(|v| v.as_string());
        let version_val = dict.get("CFBundleShortVersionString");
        let version = match version_val {
            None => Some(""),
            Some(v) => v.as_string(),
        };
        let info_path = path.join("Contents/Info.plist");
        if let Some(name) = bundle_id.and_then(app_id_product) {
            if let Some(ver) = version {
                self.record(
                    name,
                    ver,
                    &info_path,
                    "app_bundle",
                    &data,
                    Some(&info),
                    "unknown",
                );
            } else {
                self.issue("invalid_metadata", None);
            }
        } else if path
            .file_name()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase().contains("popcorn"))
            .unwrap_or(false)
        {
            if let Some(ver) = version {
                self.record(
                    "time4popcorn",
                    ver,
                    &info_path,
                    "app_identity_candidate",
                    &data,
                    Some(&info),
                    "unknown",
                );
            } else {
                self.issue("invalid_metadata", None);
            }
        }
        Ok(())
    }

    fn child_mode(mode: &str, name: &str) -> Option<&'static str> {
        match mode {
            "apps" => Some("apps"),
            "caskroom" => (name == "clickhouse").then_some("cask"),
            "cask" => (name == ".metadata").then_some("metadata"),
            "cellar" => Some("formula"),
            "formula" => Some("runtime"),
            "versions" => Some("runtime"),
            "managers" => Some("versions"),
            "wasmtime" => (name == "bin").then_some("metadata"),
            "runtime" => {
                if matches!(
                    name,
                    "lib" | "lib64" | "Lib" | "Frameworks" | "Python.framework" | "Versions"
                ) || RUNTIME_DIR_RE.is_match(name)
                {
                    Some("runtime")
                } else if matches!(name, "site-packages" | "dist-packages") {
                    Some("python_packages")
                } else if name == "node_modules" {
                    Some("npm_packages")
                } else {
                    None
                }
            }
            "python_packages" => name.ends_with(".dist-info").then_some("metadata"),
            "npm_packages" => {
                if name.starts_with('@') {
                    Some("npm_scope")
                } else {
                    Some("npm_package")
                }
            }
            "npm_scope" => Some("npm_package"),
            "npm_package" => (name == "node_modules").then_some("npm_packages"),
            _ => None,
        }
    }

    fn walk(&mut self, fd: RawFd, path: &Path, depth: usize, mode: Option<&str>) {
        let max_depth = if mode.is_some() { 64 } else { 10 };
        if depth > max_depth {
            self.issue("depth_limit", Some(path));
            return;
        }
        let mut stream = match DirStream::from_dir_fd(fd) {
            Ok(s) => s,
            Err(_) => {
                self.issue("unreadable_or_invalid_metadata", Some(path));
                return;
            }
        };
        let dir_flags = libc::O_RDONLY
            | libc::O_DIRECTORY
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | libc::O_CLOEXEC;

        loop {
            let raw_name = match stream.next_entry() {
                Ok(Some(n)) => n,
                Ok(None) => break,
                Err(_) => {
                    self.issue("unreadable_or_invalid_metadata", Some(path));
                    break;
                }
            };
            if !self.available() {
                return;
            }
            self.entries += 1;
            let item = path.join(OsStr::from_bytes(&raw_name));
            let Ok(name) = std::str::from_utf8(&raw_name) else {
                self.issue("unreadable_or_invalid_metadata", Some(&item));
                continue;
            };
            let entry_stat = match fstatat_nofollow(fd, name) {
                Ok(st) => st,
                Err(_) => {
                    self.issue("unreadable_or_invalid_metadata", Some(&item));
                    continue;
                }
            };

            if is_symlink(entry_stat.st_mode) {
                if mode.is_some() {
                    self.limitation(
                        "Symbolic links are excluded; linked installations are not checked.",
                    );
                } else {
                    self.issue("symlinks_skipped", Some(&item));
                }
                continue;
            }

            if is_dir(entry_stat.st_mode) {
                let next_mode = match mode {
                    Some(m) => {
                        let Some(nm) = Self::child_mode(m, name) else {
                            continue;
                        };
                        Some(nm)
                    }
                    None => None,
                };
                let child = match openat_raw(fd, name, dir_flags, 0) {
                    Ok(c) => c,
                    Err(_) => {
                        self.issue("unreadable_or_invalid_metadata", Some(&item));
                        continue;
                    }
                };
                let dir_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
                let path_str = path.to_string_lossy();
                let runtime = if dir_name == "node" {
                    "node"
                } else if path_str.contains("rbenv") {
                    "ruby"
                } else {
                    dir_name
                };
                if matches!(runtime, "node" | "ruby" | "php") && VERSION_DIR_RE.is_match(name) {
                    let ver = name.strip_prefix('v').unwrap_or(name);
                    self.record(
                        runtime,
                        ver,
                        &item,
                        "version_directory_hint",
                        b"",
                        None,
                        "unknown",
                    );
                }
                if name.ends_with(".app") {
                    match self.app(child.as_raw_fd(), &item) {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound && mode.is_some() => {
                            self.limitation(
                                "App bundles without standard Contents/Info.plist metadata are excluded.",
                            );
                        }
                        Err(_) => {
                            self.issue("unreadable_or_invalid_metadata", Some(&item));
                        }
                    }
                } else {
                    self.walk(child.as_raw_fd(), &item, depth + 1, next_mode);
                }
                continue;
            }

            let step_res: Result<(), String> = (|| {
                let dir_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
                let parent_name = path
                    .parent()
                    .and_then(|p| p.file_name())
                    .and_then(|s| s.to_str())
                    .unwrap_or("");

                if name == "PT.updd" && dir_name == "PrivilegedHelperTools" {
                    if is_reg(entry_stat.st_mode) {
                        self.record(
                            "time4popcorn-helper",
                            "",
                            &item,
                            "privileged_helper_candidate",
                            b"",
                            Some(&entry_stat),
                            "unknown",
                        );
                    } else {
                        self.issue("invalid_helper_type", None);
                    }
                    return Ok(());
                }
                if name == "PT.updd.plist" && dir_name == "LaunchDaemons" {
                    let (data, info) = self.read(fd, name, 262_144)?;
                    let parsed = parse_plist(&data)?;
                    if parsed.as_dictionary().is_none() {
                        return Err("invalid launch daemon".into());
                    }
                    self.record(
                        "time4popcorn-helper",
                        "",
                        &item,
                        "launch_daemon_candidate",
                        &data,
                        Some(&info),
                        "unknown",
                    );
                    return Ok(());
                }
                if mode.is_none() && deployment_metadata::inspect(self, fd, path, name)? {
                    return Ok(());
                }
                if inventory_metadata::inspect(self, fd, path, name)? {
                    return Ok(());
                }
                if name == "installed.json" && dir_name == "composer" && parent_name == "vendor" {
                    let (data, info) = self.read(fd, name, 262_144)?;
                    self.composer(&data, &info, &item)?;
                    return Ok(());
                }
                if !matches!(
                    name,
                    "METADATA" | "package.json" | "INSTALL_RECEIPT.json" | "wasmtime"
                ) {
                    return Ok(());
                }
                if mode.is_some() && name == "package.json" {
                    let hint = if parent_name.starts_with('@') {
                        format!("{parent_name}/{dir_name}")
                    } else {
                        dir_name.to_string()
                    };
                    if !REVIEWED_NAMES.contains(&hint.as_str())
                        && !self.npm_feed.contains(hint.as_str())
                    {
                        return Ok(());
                    }
                }
                if name == "wasmtime" {
                    if is_reg(entry_stat.st_mode) {
                        self.record(
                            "wasmtime",
                            "",
                            &item,
                            "unversioned_executable",
                            b"",
                            Some(&entry_stat),
                            "unknown",
                        );
                    }
                    return Ok(());
                }
                if name == "METADATA" && !dir_name.ends_with(".dist-info") {
                    return Ok(());
                }
                let (data, info) = self.read(fd, name, 262_144)?;
                match name {
                    "METADATA" => {
                        let (pkg, ver) = parse_metadata_headers(&data);
                        self.package(&pkg, &ver, "python", &item, &data, Some(&info));
                    }
                    "package.json" => {
                        let row: Value =
                            serde_json::from_slice(&data).map_err(|e| e.to_string())?;
                        let obj = row
                            .as_object()
                            .ok_or_else(|| "invalid package.json".to_string())?;
                        let pkg = match obj.get("name") {
                            None => "",
                            Some(Value::String(s)) => s.as_str(),
                            Some(_) => {
                                self.issue("invalid_metadata", None);
                                return Ok(());
                            }
                        };
                        let ver = match obj.get("version") {
                            None => "",
                            Some(Value::String(s)) => s.as_str(),
                            Some(_) => {
                                self.issue("invalid_metadata", None);
                                return Ok(());
                            }
                        };
                        if pkg == "goahead" {
                            if obj.get("repository").and_then(|v| v.as_str())
                                == Some("git://github.com/embedthis/goahead.git")
                                && obj.get("homepage").and_then(|v| v.as_str())
                                    == Some("https://embedthis.com/goahead/")
                            {
                                self.record(
                                    "goahead",
                                    ver,
                                    &item,
                                    "source_release_metadata",
                                    &data,
                                    Some(&info),
                                    "unknown",
                                );
                            }
                            return Ok(());
                        }
                        self.package(pkg, ver, "npm", &item, &data, Some(&info));
                    }
                    "INSTALL_RECEIPT.json" => {
                        let row: Value =
                            serde_json::from_slice(&data).map_err(|e| e.to_string())?;
                        let obj = row
                            .as_object()
                            .ok_or_else(|| "invalid INSTALL_RECEIPT.json".to_string())?;
                        let package = parent_name.split('@').next().unwrap_or("");
                        let source_obj = match obj.get("source") {
                            None => None,
                            Some(Value::Object(m)) => Some(m),
                            Some(_) => return Err("invalid receipt source".into()),
                        };
                        let versions_obj = match source_obj.and_then(|s| s.get("versions")) {
                            None => None,
                            Some(Value::Object(m)) => Some(m),
                            Some(_) => return Err("invalid receipt versions".into()),
                        };
                        let mut version = match versions_obj.and_then(|v| v.get("stable")) {
                            None => String::new(),
                            Some(Value::String(s)) => s.clone(),
                            Some(_) => {
                                self.issue("invalid_metadata", None);
                                return Ok(());
                            }
                        };
                        if self.homebrew_feed.contains(package) {
                            let spec_ok = source_obj
                                .and_then(|s| s.get("spec"))
                                .and_then(|v| v.as_str())
                                == Some("stable");
                            let tap_ok = source_obj
                                .and_then(|s| s.get("tap"))
                                .and_then(|v| v.as_str())
                                == Some("homebrew/core");
                            if !spec_ok || !tap_ok {
                                version = "unverified-build".to_string();
                            }
                        }
                        self.package(package, &version, "homebrew", &item, &data, Some(&info));
                    }
                    _ => {}
                }
                Ok(())
            })();

            if step_res.is_err() {
                self.issue("unreadable_or_invalid_metadata", Some(&item));
            }
        }
    }

    pub fn run(&mut self, roots: Option<&[PathBuf]>) -> Value {
        let automatic = roots.is_none();
        let owned_roots: Vec<(PathBuf, Option<&'static str>)> = match roots {
            Some(r) => r.iter().cloned().map(|p| (p, None)).collect(),
            None => {
                self.limitation("Automatic checks cover supported app metadata, Homebrew receipts, runtime versions and installed Python/npm package metadata. Source trees, embedded libraries and nonstandard layouts are excluded.");
                default_roots(None)
                    .into_iter()
                    .map(|(p, m)| (p, Some(m)))
                    .collect()
            }
        };
        let capped_len = owned_roots.len().min(32);
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
        for (index, (raw_root, mode)) in owned_roots.iter().take(32).enumerate() {
            self.root_entries = self.entries;
            let reserve = 1000usize.min(self.max_entries / capped_len.max(1));
            let remaining_roots = capped_len - index - 1;
            let budget = self
                .max_entries
                .saturating_sub(self.entries)
                .saturating_sub(reserve * remaining_roots);
            self.root_entry_limit = budget.max(1);

            let issue_start = self.issue_count;
            let root = if raw_root.is_absolute() {
                raw_root.clone()
            } else {
                cwd.join(raw_root)
            };
            let root_idx = self.roots.len();
            self.roots.push(json!({
                "path": root.to_string_lossy(),
                "state": "scanned",
            }));
            if !self.available() {
                self.roots[root_idx]["state"] = json!("not_scanned");
                continue;
            }
            match open_root(&root) {
                Ok(fd) => {
                    self.walk(
                        fd.as_raw_fd(),
                        &root,
                        0,
                        if automatic { *mode } else { None },
                    );
                    if self.issue_count > issue_start {
                        self.roots[root_idx]["state"] = json!("partial");
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    self.roots[root_idx]["state"] = json!("absent");
                }
                Err(_) => {
                    self.roots[root_idx]["state"] = json!("unavailable");
                    self.issue("root_unavailable", Some(&root));
                }
            }
        }
        if owned_roots.len() > 32 {
            self.issue("root_limit", None);
        }
        let reviewed_at = [REVIEWED_AT, FEED_REVIEWED_AT, NOVEMBER_REVIEWED_AT]
            .into_iter()
            .max()
            .unwrap_or(REVIEWED_AT);
        let elapsed_ms = (self.started.elapsed().as_secs_f64() * 100000.0).round() / 100.0;
        json!({
            "schema": "boxcop.software-inventory.v2",
            "generated_at": now_iso_utc(),
            "reviewed_at": reviewed_at,
            "freshness_seconds": 600,
            "incomplete": self.incomplete,
            "issues": self.issues,
            "roots": self.roots,
            "limitations": self.limitations,
            "issue_details": self.issue_details,
            "elapsed_ms": elapsed_ms,
            "scanned_entries": self.entries,
            "metadata_bytes": self.bytes,
            "trust": "Metadata observations only; no match is not proof of safety. No package code was executed.",
            "coverage": "Selected app, runtime/package and helper roots only. Running code, embedded libraries and configuration are not fully enumerated.",
            "records": self.records,
        })
    }
}

/// Atomic private cache in an existing owned app directory; never follows links.
pub fn save_report(report: &Value, directory: &Path) -> Result<(), String> {
    let fd = open_root(directory).map_err(|e| e.to_string())?;
    let info = fstat_fd(fd.as_raw_fd()).map_err(|e| e.to_string())?;
    if info.st_uid != current_uid() || (info.st_mode & 0o7777) != 0o700 {
        return Err("Cache directory must be private and owned".into());
    }
    let data = serde_json::to_vec(report).map_err(|e| e.to_string())?;
    if data.len() > 2 * 1024 * 1024 {
        return Err("Report too large".into());
    }
    let tmp_name = format!(".inventory-{}", Uuid::new_v4().simple());
    let c_tmp = CString::new(tmp_name.as_bytes()).map_err(|e| e.to_string())?;
    let c_dst = CString::new("software-inventory.json").unwrap();
    let res = (|| -> Result<(), String> {
        let out_fd = openat_raw(
            fd.as_raw_fd(),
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
                fd.as_raw_fd(),
                c_tmp.as_ptr(),
                fd.as_raw_fd(),
                c_dst.as_ptr(),
            )
        };
        if rc < 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        Ok(())
    })();
    unsafe {
        libc::unlinkat(fd.as_raw_fd(), c_tmp.as_ptr(), 0);
    }
    res
}

pub fn main(argv: &[String]) -> i32 {
    let mut roots: Vec<PathBuf> = Vec::new();
    let mut has_roots = false;
    let mut cache = false;
    let mut format = "inventory".to_string();

    let mut i = 0;
    while i < argv.len() {
        match argv[i].as_str() {
            "--root" => {
                i += 1;
                if i >= argv.len() {
                    eprintln!("error: argument --root: expected one argument");
                    return 2;
                }
                has_roots = true;
                roots.push(PathBuf::from(&argv[i]));
            }
            s if s.starts_with("--root=") => {
                has_roots = true;
                roots.push(PathBuf::from(&s["--root=".len()..]));
            }
            "--cache" => cache = true,
            "--format" => {
                i += 1;
                if i >= argv.len() {
                    eprintln!("error: argument --format: expected one argument");
                    return 2;
                }
                format = argv[i].clone();
            }
            s if s.starts_with("--format=") => {
                format = s["--format=".len()..].to_string();
            }
            other => {
                eprintln!("error: unrecognized argument: {other}");
                return 2;
            }
        }
        i += 1;
    }

    if !matches!(format.as_str(), "inventory" | "findings" | "agent") {
        eprintln!("error: invalid --format: {format}");
        return 2;
    }

    let mut report = Scan::new().run(if has_roots { Some(&roots) } else { None });
    let results = load_results();
    if let Some(obj) = report.as_object_mut() {
        obj.insert("remediation_results".to_string(), Value::Array(results));
    }
    let items_list = remediation_items(&report);
    if let Some(obj) = report.as_object_mut() {
        obj.insert("remediation_items".to_string(), Value::Array(items_list));
    }
    if cache {
        let cache_dir = home_dir().join("Library/Application Support/BoxCop");
        let status = match save_report(&report, &cache_dir) {
            Ok(()) => "saved",
            Err(_) => "unavailable",
        };
        if let Some(obj) = report.as_object_mut() {
            obj.insert(
                "cache_status".to_string(),
                Value::String(status.to_string()),
            );
        }
    }

    if format == "inventory" {
        let out = serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string());
        println!("{out}");
    } else {
        let evidence = findings_report(&report);
        if format == "agent" {
            println!("{}", agent_prompt(&evidence));
        } else {
            let out = serde_json::to_string(&evidence).unwrap_or_else(|_| "{}".to_string());
            println!("{out}");
        }
    }
    0
}
