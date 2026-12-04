//! Small, bounded, durable JSON log of blocked actions, updated atomically under flock.

use crate::fs_util::{
    atomic_write, flock_exclusive, now_iso_utc_z_secs, private_directory, random_hex,
};
use crate::json_util::canonical;
use serde_json::{Map, Value};
use std::ffi::CString;
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

pub const LIMIT: usize = 200;

#[derive(Debug, Clone)]
pub struct EventLog {
    pub path: PathBuf,
    pub limit: usize,
}

impl EventLog {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self::with_limit(path, LIMIT)
    }

    pub fn with_limit(path: impl AsRef<Path>, limit: usize) -> Self {
        Self {
            path: path.as_ref().to_path_buf(),
            limit,
        }
    }

    /// Read oldest-first. Missing or damaged log reads as empty.
    pub fn read(&self) -> Vec<Map<String, Value>> {
        let Ok(file) = File::open(&self.path) else {
            return Vec::new();
        };
        let mut buf = Vec::new();
        if file
            .take(4 * 1024 * 1024)
            .read_to_end(&mut buf)
            .is_err()
        {
            return Vec::new();
        }
        let Ok(Value::Array(rows)) = serde_json::from_slice::<Value>(&buf) else {
            return Vec::new();
        };
        let mut valid: Vec<Map<String, Value>> = rows
            .into_iter()
            .filter_map(|v| {
                let obj = v.as_object()?;
                if obj.get("id").and_then(|x| x.as_str()).is_some()
                    && obj.get("time").and_then(|x| x.as_str()).is_some()
                {
                    Some(obj.clone())
                } else {
                    None
                }
            })
            .collect();
        if valid.len() > self.limit {
            valid = valid.split_off(valid.len() - self.limit);
        }
        valid
    }

    /// Best-effort append. A failure here never changes a block decision.
    pub fn append(&self, mut entry: Map<String, Value>, repeat_of: Option<&str>) {
        let _ = self.try_append(&mut entry, repeat_of);
    }

    fn try_append(
        &self,
        entry: &mut Map<String, Value>,
        repeat_of: Option<&str>,
    ) -> Result<(), String> {
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        private_directory(parent).map_err(|e| e.to_string())?;
        let fname = self
            .path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("log");
        let lock_path = parent.join(format!("{fname}.lock"));
        let c_lock = CString::new(lock_path.as_os_str().as_bytes())
            .map_err(|_| "invalid lock path".to_string())?;
        let raw = unsafe {
            libc::open(
                c_lock.as_ptr(),
                libc::O_CREAT | libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if raw < 0 {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let lock_fd = unsafe { OwnedFd::from_raw_fd(raw) };
        flock_exclusive(lock_fd.as_raw_fd(), false).map_err(|e| e.to_string())?;

        let mut rows = self.read();
        let start = rows.len().saturating_sub(20);
        let found_idx = repeat_of.and_then(|key| {
            rows[start..]
                .iter()
                .rposition(|row| row.get("key").and_then(|v| v.as_str()) == Some(key))
                .map(|rel| start + rel)
        });
        if let Some(idx) = found_idx {
            let mut prev = rows.remove(idx);
            let next_count = prev.get("count").and_then(|v| v.as_i64()).unwrap_or(1) + 1;
            prev.insert("count".into(), Value::Number(next_count.into()));
            prev.insert("time".into(), Value::String(now_iso_utc_z_secs()));
            rows.push(prev);
        } else {
            entry.insert("id".into(), Value::String(random_hex(8)));
            entry.insert("time".into(), Value::String(now_iso_utc_z_secs()));
            entry.insert("count".into(), Value::Number(1.into()));
            if let Some(key) = repeat_of {
                entry.insert("key".into(), Value::String(key.to_string()));
            }
            rows.push(entry.clone());
        }
        if rows.len() > self.limit {
            rows = rows.split_off(rows.len() - self.limit);
        }
        let encoded = canonical(&Value::Array(
            rows.into_iter().map(Value::Object).collect(),
        ))?;
        atomic_write(&self.path, &encoded).map_err(|e| e.to_string())?;
        Ok(())
    }
}
