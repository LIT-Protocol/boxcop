//! Private, bounded live snapshots; reading a console never takes the updater lock.

use crate::fs_util::{
    current_uid, fstat_fd, fstatat_nofollow, home_dir, now_iso_utc, open_root, openat_raw,
};
use regex::Regex;
use serde_json::json;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, Instant};
use uuid::Uuid;

static ITEM_ID_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-f0-9]{24}$").unwrap());
static JSON_NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-f0-9]{24}\.json$").unwrap());

/// Incremental UTF-8 decoder matching Python's `codecs.getincrementaldecoder('utf-8')(errors='replace')`.
#[derive(Default)]
struct Utf8StreamDecoder {
    pending: Vec<u8>,
}

impl Utf8StreamDecoder {
    fn decode(&mut self, data: &[u8], final_chunk: bool) -> String {
        if !data.is_empty() {
            self.pending.extend_from_slice(data);
        }
        let mut out = String::new();
        loop {
            match std::str::from_utf8(&self.pending) {
                Ok(valid) => {
                    out.push_str(valid);
                    self.pending.clear();
                    break;
                }
                Err(e) => {
                    let valid_up_to = e.valid_up_to();
                    if valid_up_to > 0 {
                        // SAFETY: validated prefix is UTF-8.
                        out.push_str(unsafe {
                            std::str::from_utf8_unchecked(&self.pending[..valid_up_to])
                        });
                    }
                    match e.error_len() {
                        Some(invalid_len) => {
                            out.push('\u{FFFD}');
                            self.pending.drain(..valid_up_to + invalid_len);
                        }
                        None => {
                            // Incomplete trailing multi-byte sequence.
                            self.pending.drain(..valid_up_to);
                            if final_chunk && !self.pending.is_empty() {
                                out.push('\u{FFFD}');
                                self.pending.clear();
                            }
                            break;
                        }
                    }
                }
            }
        }
        out
    }
}

pub struct ConsoleLog {
    pub limit: usize,
    pub item_id: String,
    redact: Box<dyn Fn(&str) -> String + Send>,
    base_dir: PathBuf,
    pub text: String,
    pub truncated: bool,
    pub status: String,
    pub updated_at: String,
    last_write: Option<Instant>,
    stdout_dec: Utf8StreamDecoder,
    stderr_dec: Utf8StreamDecoder,
}

impl ConsoleLog {
    pub const LIMIT: usize = 128 * 1024;

    pub fn new<F>(item_id: &str, redact: F) -> Result<Self, String>
    where
        F: Fn(&str) -> String + Send + 'static,
    {
        Self::new_in(
            home_dir().join("Library/Application Support/BoxCop"),
            item_id,
            redact,
        )
    }

    pub fn new_in<F>(base_dir: PathBuf, item_id: &str, redact: F) -> Result<Self, String>
    where
        F: Fn(&str) -> String + Send + 'static,
    {
        if !ITEM_ID_RE.is_match(item_id) {
            return Err("Invalid console identifier".into());
        }
        let mut log = Self {
            limit: Self::LIMIT,
            item_id: item_id.to_string(),
            redact: Box::new(redact),
            base_dir,
            text: String::new(),
            truncated: false,
            status: "running".to_string(),
            updated_at: now_iso_utc(),
            last_write: None,
            stdout_dec: Utf8StreamDecoder::default(),
            stderr_dec: Utf8StreamDecoder::default(),
        };
        log.append("Starting update; checking the approved plan…\n");
        log.publish(true);
        Ok(log)
    }

    pub fn append(&mut self, text: &str) {
        self.text.push_str(text);
        if self.text.chars().count() > self.limit {
            let total_chars = self.text.chars().count();
            let skip = total_chars - self.limit;
            let tail: String = self.text.chars().skip(skip).collect();
            // Avoid retaining partial leading lines/credentials when truncating.
            self.text = match tail.split_once('\n') {
                Some((_, rest)) => rest.to_string(),
                None => String::new(),
            };
            self.truncated = true;
        }
        self.updated_at = now_iso_utc();
    }

    pub fn feed(&mut self, stream: &str, data: &[u8]) {
        let decoded = match stream {
            "stderr" => self.stderr_dec.decode(data, false),
            _ => self.stdout_dec.decode(data, false),
        };
        self.append(&decoded);
    }

    pub fn publish(&mut self, force: bool) {
        if !force {
            if let Some(last) = self.last_write {
                if last.elapsed() < Duration::from_millis(500) {
                    return;
                }
            }
        }
        self.last_write = Some(Instant::now());
        let _ = self.try_publish();
    }

    fn try_publish(&self) -> Result<(), String> {
        let parent = open_root(&self.base_dir).map_err(|e| e.to_string())?;
        let pinfo = fstat_fd(parent.as_raw_fd()).map_err(|e| e.to_string())?;
        if pinfo.st_uid != current_uid() || (pinfo.st_mode & 0o7777) != 0o700 {
            return Ok(());
        }
        let c_sub = CString::new("software-console").unwrap();
        let rc = unsafe { libc::mkdirat(parent.as_raw_fd(), c_sub.as_ptr(), 0o700) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(err.to_string());
            }
        }
        let directory = openat_raw(
            parent.as_raw_fd(),
            "software-console",
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0,
        )
        .map_err(|e| e.to_string())?;
        drop(parent);

        let dinfo = fstat_fd(directory.as_raw_fd()).map_err(|e| e.to_string())?;
        if dinfo.st_uid != current_uid() || (dinfo.st_mode & 0o7777) != 0o700 {
            return Ok(());
        }

        // Bound total storage as well as each snapshot. Never follow entries.
        let mut files: Vec<(i64, i64, String)> = Vec::new();
        for name in list_dir_fd(directory.as_raw_fd())? {
            if JSON_NAME_RE.is_match(&name) {
                if let Ok(st) = fstatat_nofollow(directory.as_raw_fd(), &name) {
                    #[allow(clippy::unnecessary_cast)]
                    files.push((st.st_mtime as i64, st.st_mtime_nsec as i64, name));
                }
            }
        }
        files.sort();
        let target_name = format!("{}.json", self.item_id);
        if files.len() > 127 {
            let drop_count = files.len() - 127;
            for (_, _, name) in files.into_iter().take(drop_count) {
                if name != target_name {
                    if let Ok(c_name) = CString::new(name.as_bytes()) {
                        unsafe { libc::unlinkat(directory.as_raw_fd(), c_name.as_ptr(), 0) };
                    }
                }
            }
        }

        let payload = json!({
            "text": (self.redact)(&self.text),
            "status": self.status,
            "updated_at": self.updated_at,
            "truncated": self.truncated,
        });
        let data = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
        let temporary = format!(".console-{}", Uuid::new_v4().simple());
        let c_tmp = CString::new(temporary.as_bytes()).map_err(|e| e.to_string())?;
        let c_dst = CString::new(target_name.as_bytes()).map_err(|e| e.to_string())?;

        let write_res = (|| -> Result<(), String> {
            let out_fd = openat_raw(
                directory.as_raw_fd(),
                &temporary,
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600,
            )
            .map_err(|e| e.to_string())?;
            let mut file = unsafe { File::from_raw_fd(out_fd.as_raw_fd()) };
            std::mem::forget(out_fd);
            file.write_all(&data).map_err(|e| e.to_string())?;
            drop(file);
            let rc = unsafe {
                libc::renameat(
                    directory.as_raw_fd(),
                    c_tmp.as_ptr(),
                    directory.as_raw_fd(),
                    c_dst.as_ptr(),
                )
            };
            if rc < 0 {
                return Err(std::io::Error::last_os_error().to_string());
            }
            Ok(())
        })();
        unsafe { libc::unlinkat(directory.as_raw_fd(), c_tmp.as_ptr(), 0) };
        write_res
    }

    pub fn finish(&mut self, status: &str, detail: &str) {
        let s1 = self.stdout_dec.decode(b"", true);
        self.append(&s1);
        let s2 = self.stderr_dec.decode(b"", true);
        self.append(&s2);
        self.status = status.to_string();
        self.append(&format!("\n{detail}\n"));
        self.publish(true);
    }

    pub fn console_dir(base_dir: &Path) -> PathBuf {
        base_dir.join("software-console")
    }
}

fn list_dir_fd(fd: RawFd) -> Result<Vec<String>, String> {
    let dup_fd = unsafe { libc::dup(fd) };
    if dup_fd < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let dir = unsafe { libc::fdopendir(dup_fd) };
    if dir.is_null() {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(dup_fd) };
        return Err(err.to_string());
    }
    let mut names = Vec::new();
    unsafe {
        loop {
            let ent = libc::readdir(dir);
            if ent.is_null() {
                break;
            }
            let raw = CStr::from_ptr((*ent).d_name.as_ptr()).to_bytes();
            if raw == b"." || raw == b".." {
                continue;
            }
            if let Ok(s) = std::str::from_utf8(raw) {
                names.push(s.to_string());
            }
        }
        libc::closedir(dir);
    }
    Ok(names)
}
