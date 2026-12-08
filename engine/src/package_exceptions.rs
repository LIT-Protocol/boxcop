//! Releases the user chose to allow although the feed reports them as malware.

use crate::fs_util::{
    atomic_write, current_uid, flock_exclusive, now_iso_utc_z_secs, open_lock_file,
    open_readonly_nofollow, private_directory,
};
use crate::json_util::canonical;
use crate::package_intelligence::{package_name, parse_version};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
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

impl std::error::Error for ExceptionError {}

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
    size: u64,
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
        let Ok(mut file) = open_readonly_nofollow(&self.path) else {
            return Vec::new();
        };
        let Ok(meta) = file.metadata() else {
            return Vec::new();
        };
        if !meta.is_file()
            || meta.uid() != current_uid()
            || meta.nlink() != 1
            || (meta.mode() & 0o077) != 0
            || meta.size() > MAX_BYTES as u64
        {
            return Vec::new();
        }
        let id = CacheId {
            ino: meta.ino(),
            mtime_ns: i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec()),
            size: meta.size(),
        };
        {
            let guard = self.cache.lock().unwrap_or_else(|e| e.into_inner());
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
        *self.cache.lock().unwrap_or_else(|e| e.into_inner()) = Some((id, rows.clone()));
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
        let lock_file =
            open_lock_file(&lock_path).map_err(|e| ExceptionError::Io(e.to_string()))?;
        flock_exclusive(lock_file.as_raw_fd(), false)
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
