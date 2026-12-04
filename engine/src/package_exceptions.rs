//! Releases the user chose to allow although the feed reports them as malware.

use crate::fs_util::{
    atomic_write, current_uid, flock_exclusive, fstat_fd, is_reg, now_iso_utc_z_secs,
    private_directory, stat_mtime_ns,
};
use crate::json_util::canonical;
use crate::package_intelligence::{package_name, parse_version};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::ffi::CString;
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const FILE: &str = "exceptions.json";
pub const LIMIT: usize = 200;
pub const MAX_BYTES: usize = 128 * 1024;
pub const ECOSYSTEMS: &[&str] = &["npm", "PyPI"];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExceptionEntry {
    pub ecosystem: String,
    pub package: String,
    pub version: String,
    pub added: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExceptionError {
    Overflow(String),
    Invalid(String),
    Io(String),
}

impl std::fmt::Display for ExceptionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExceptionError::Overflow(s) | ExceptionError::Invalid(s) | ExceptionError::Io(s) => {
                f.write_str(s)
            }
        }
    }
}

pub fn normalize_release(
    ecosystem: &str,
    name: &str,
    candidate: &str,
) -> Result<(String, String, String), String> {
    if !ECOSYSTEMS.contains(&ecosystem) {
        return Err("Unsupported ecosystem".into());
    }
    let norm = package_name(ecosystem, name)?;
    parse_version(ecosystem, candidate)?;
    Ok((ecosystem.to_string(), norm, candidate.to_string()))
}

#[derive(Clone, PartialEq, Eq)]
struct CacheId {
    ino: u64,
    mtime_ns: i128,
    size: i64,
}

pub struct Exceptions {
    pub path: PathBuf,
    cache: Mutex<Option<(CacheId, Vec<ExceptionEntry>)>>,
}

impl Exceptions {
    pub fn new(directory: impl AsRef<Path>) -> Self {
        Self {
            path: directory.as_ref().join(FILE),
            cache: Mutex::new(None),
        }
    }

    pub fn read(&self) -> Vec<ExceptionEntry> {
        let Ok(c_path) = CString::new(self.path.as_os_str().as_bytes()) else {
            return Vec::new();
        };
        let raw_fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if raw_fd < 0 {
            return Vec::new();
        }
        let mut file = unsafe { File::from_raw_fd(raw_fd) };
        let Ok(info) = fstat_fd(file.as_raw_fd()) else {
            return Vec::new();
        };
        if !is_reg(info.st_mode)
            || info.st_uid != current_uid()
            || info.st_nlink != 1
            || (info.st_mode & 0o077) != 0
            || (info.st_size as usize) > MAX_BYTES
        {
            return Vec::new();
        }
        #[allow(clippy::unnecessary_cast)]
        let id = CacheId {
            ino: info.st_ino as u64,
            mtime_ns: stat_mtime_ns(&info),
            size: info.st_size as i64,
        };
        {
            let guard = self.cache.lock().unwrap();
            if let Some((ref cid, ref rows)) = *guard {
                if *cid == id {
                    return rows.clone();
                }
            }
        }
        let mut buf = Vec::new();
        if file
            .by_ref()
            .take((MAX_BYTES + 1) as u64)
            .read_to_end(&mut buf)
            .is_err()
            || buf.len() > MAX_BYTES
        {
            return Vec::new();
        }
        let Ok(Value::Array(raw_rows)) = serde_json::from_slice::<Value>(&buf) else {
            return Vec::new();
        };
        let mut rows: Vec<ExceptionEntry> = Vec::new();
        let mut seen: HashSet<(String, String, String)> = HashSet::new();
        for item in raw_rows {
            let Some(obj) = item.as_object() else {
                continue;
            };
            if obj.len() != 4
                || !["ecosystem", "package", "version", "added"]
                    .iter()
                    .all(|k| obj.contains_key(*k))
            {
                continue;
            }
            let (Some(eco), Some(pkg), Some(ver), Some(added)) = (
                obj["ecosystem"].as_str(),
                obj["package"].as_str(),
                obj["version"].as_str(),
                obj["added"].as_str(),
            ) else {
                continue;
            };
            let Ok(key) = normalize_release(eco, pkg, ver) else {
                continue;
            };
            if seen.contains(&key) || key.1 != pkg || added.chars().count() > 32 {
                continue;
            }
            seen.insert(key.clone());
            rows.push(ExceptionEntry {
                ecosystem: key.0,
                package: key.1,
                version: key.2,
                added: added.to_string(),
            });
        }
        if rows.len() > LIMIT {
            rows = rows.split_off(rows.len() - LIMIT);
        }
        *self.cache.lock().unwrap() = Some((id, rows.clone()));
        rows
    }

    pub fn allows(&self, ecosystem: &str, name: &str, candidate: &str) -> bool {
        let Ok(key) = normalize_release(ecosystem, name, candidate) else {
            return false;
        };
        self.read()
            .into_iter()
            .any(|row| (row.ecosystem, row.package, row.version) == key)
    }

    pub fn change(
        &self,
        action: &str,
        ecosystem: &str,
        name: &str,
        candidate: &str,
    ) -> Result<Vec<ExceptionEntry>, ExceptionError> {
        let key = normalize_release(ecosystem, name, candidate).map_err(ExceptionError::Invalid)?;
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        private_directory(parent).map_err(|e| ExceptionError::Io(e.to_string()))?;
        let lock_path = parent.join(format!("{FILE}.lock"));
        let c_lock = CString::new(lock_path.as_os_str().as_bytes())
            .map_err(|_| ExceptionError::Invalid("invalid lock path".into()))?;
        let raw_fd = unsafe {
            libc::open(
                c_lock.as_ptr(),
                libc::O_CREAT | libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if raw_fd < 0 {
            return Err(ExceptionError::Io(
                std::io::Error::last_os_error().to_string(),
            ));
        }
        let lock_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        flock_exclusive(lock_fd.as_raw_fd(), false)
            .map_err(|e| ExceptionError::Io(e.to_string()))?;

        let mut rows = self.read();
        let present = rows
            .iter()
            .any(|r| r.ecosystem == key.0 && r.package == key.1 && r.version == key.2);
        if action == "allow" && !present {
            if rows.len() >= LIMIT {
                return Err(ExceptionError::Overflow("Too many exceptions".into()));
            }
            rows.push(ExceptionEntry {
                ecosystem: key.0,
                package: key.1,
                version: key.2,
                added: now_iso_utc_z_secs(),
            });
        } else if action == "revoke" && present {
            rows.retain(|r| !(r.ecosystem == key.0 && r.package == key.1 && r.version == key.2));
        } else {
            return Ok(rows);
        }
        let encoded = canonical(&json!(rows)).map_err(ExceptionError::Invalid)?;
        atomic_write(&self.path, &encoded).map_err(|e| ExceptionError::Io(e.to_string()))?;
        Ok(rows)
    }
}
