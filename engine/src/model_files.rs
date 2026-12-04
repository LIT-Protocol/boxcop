//! Storage shared by legacy model cleanup and the local inference runtime.

use crate::fs_util::{flock_exclusive, flock_unlock, home_dir, is_dir, is_symlink, lstat_path};
use std::ffi::CString;
use std::fs;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const RUNTIME_LOCK: &str = "runtime.lock";
pub const SERVER_LOCK: &str = "server.lock";
pub const INSTALL_LOCK: &str = "install.lock";

pub fn model_directory() -> PathBuf {
    home_dir().join("Library/Application Support/BoxCop/models/workflow")
}

/// Acquire an exclusive non-blocking lock on `path`. Returns `Ok(Some(fd))` if acquired,
/// `Ok(None)` if held elsewhere, or `Err` on symlink/IO failure.
pub fn try_lock(path: &Path) -> Result<Option<OwnedFd>, std::io::Error> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "NUL in path"))?;
    let raw = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_CREAT | libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if raw < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    match flock_exclusive(fd.as_raw_fd(), true) {
        Ok(()) => Ok(Some(fd)),
        Err(e)
            if e.kind() == std::io::ErrorKind::WouldBlock
                || e.raw_os_error() == Some(libc::EWOULDBLOCK)
                || e.raw_os_error() == Some(libc::EAGAIN) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// Explicitly release `flock` locks before closing descriptors so concurrent
/// child spawns (`fork`/`posix_spawn`) in sibling threads cannot transiently keep
/// an open file description's lock alive after `remove_model` returns.
struct HeldLocks(Vec<OwnedFd>);

impl Drop for HeldLocks {
    fn drop(&mut self) {
        for fd in &self.0 {
            flock_unlock(fd.as_raw_fd());
        }
    }
}

/// Delete downloaded `.gguf` and `.part` model files when no process holds any runtime lock.
/// Returns `Ok(Some(freed_bytes))` on success, `Ok(None)` when busy/locked.
pub fn remove_model(directory: Option<&Path>, patience_secs: f64) -> Result<Option<u64>, std::io::Error> {
    let dir = directory
        .map(PathBuf::from)
        .unwrap_or_else(model_directory);
    let info = match lstat_path(&dir) {
        Ok(st) => st,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Some(0)),
        Err(e) => return Err(e),
    };
    if is_symlink(info.st_mode) || !is_dir(info.st_mode) {
        return Ok(Some(0));
    }

    let mut held = HeldLocks(Vec::new());
    let deadline = Instant::now() + Duration::from_secs_f64(patience_secs.max(0.0));
    for name in [RUNTIME_LOCK, SERVER_LOCK, INSTALL_LOCK] {
        let lock_path = dir.join(name);
        loop {
            match try_lock(&lock_path)? {
                Some(fd) => {
                    held.0.push(fd);
                    break;
                }
                None => {
                    if Instant::now() >= deadline {
                        return Ok(None);
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }

    let mut freed: u64 = 0;
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let path = entry.path();
        let ext = path.extension().and_then(|e| e.to_str());
        if matches!(ext, Some("gguf") | Some("part")) {
            let st = lstat_path(&path)?;
            if !is_dir(st.st_mode) {
                let size = st.st_size.max(0) as u64;
                fs::remove_file(&path)?;
                freed += size;
            }
        }
    }
    drop(held);
    Ok(Some(freed))
}
