//! POSIX file-descriptor utilities, atomic private writes, timestamps, and POSIX shlex.

use chrono::{DateTime, SecondsFormat, Utc};
use rand::{rngs::SysRng, TryRng};
use std::ffi::{CStr, CString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

/// Return the user's home directory, respecting `HOME` first and falling back to `getpwuid_r`.
pub fn home_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            return PathBuf::from(home);
        }
    }
    let uid = current_uid();
    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0u8; 4096];
    let mut result: *mut libc::passwd = std::ptr::null_mut();
    let rc = unsafe {
        libc::getpwuid_r(
            uid,
            &mut pwd,
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
            &mut result,
        )
    };
    if rc == 0 && !result.is_null() && !pwd.pw_dir.is_null() {
        let cstr = unsafe { CStr::from_ptr(pwd.pw_dir) };
        return PathBuf::from(std::ffi::OsStr::from_bytes(cstr.to_bytes()));
    }
    PathBuf::from("/")
}

/// Expand leading `~` or `~/` using `home_dir()`.
pub fn expand_user(path: &str) -> PathBuf {
    if path == "~" {
        return home_dir();
    }
    if let Some(rest) = path.strip_prefix("~/") {
        return home_dir().join(rest);
    }
    PathBuf::from(path)
}

/// Generate `n` random bytes encoded as lowercase hex (`2 * n` characters).
pub fn random_hex(n: usize) -> String {
    let mut bytes = vec![0u8; n];
    SysRng
        .try_fill_bytes(&mut bytes)
        .expect("operating system randomness unavailable");
    hex::encode(bytes)
}

/// Generate `n` random bytes encoded as URL-safe base64 without padding.
pub fn random_urlsafe(n: usize) -> String {
    use base64::Engine as _;
    let mut bytes = vec![0u8; n];
    SysRng
        .try_fill_bytes(&mut bytes)
        .expect("operating system randomness unavailable");
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

/// Create missing folders owner-only (`0o700`) at every level, whatever the umask allows.
pub fn private_directory(path: &Path) -> io::Result<()> {
    let mut missing = Vec::new();
    let mut cur = path.to_path_buf();
    while !cur.exists() {
        missing.push(cur.clone());
        match cur.parent() {
            Some(p) if !p.as_os_str().is_empty() && p != cur => cur = p.to_path_buf(),
            _ => break,
        }
    }
    for folder in missing.into_iter().rev() {
        match fs::create_dir(&folder) {
            Ok(()) => {
                fs::set_permissions(&folder, fs::Permissions::from_mode(0o700))?;
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Open an existing path read-only without following symlinks (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`).
pub fn open_readonly_nofollow(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

/// Open or create an owner-only (`0o600`) lock file without following symlinks.
pub fn open_lock_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

/// Create a brand-new file exclusively (`O_CREAT | O_EXCL | O_NOFOLLOW`) with `mode`.
pub fn create_private_new(path: &Path, mode: u32) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

/// Atomically write `data` to `path` via an owner-only (`0o600`) temporary file in the same
/// directory, fsyncing before rename.
pub fn atomic_write(path: &Path, data: &[u8]) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    private_directory(parent)?;
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("tmp");
    let tmp_name = format!(".{name}.{}", random_hex(8));
    let tmp_path = parent.join(&tmp_name);
    let mut file = create_private_new(&tmp_path, 0o600)?;
    let write_res = (|| -> io::Result<()> {
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(data)?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

/// Open an absolute directory path descriptor-by-descriptor from `/` without following any symlink.
pub fn open_root(path: &Path) -> Result<OwnedFd, io::Error> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Absolute root required",
        ));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Absolute root required",
            ));
        }
    }
    let flags =
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    let raw = unsafe { libc::open(c"/".as_ptr(), flags) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut fd = unsafe { OwnedFd::from_raw_fd(raw) };
    for comp in path.components() {
        match comp {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(part) => {
                let c_part = CString::new(part.as_bytes())
                    .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
                let child = unsafe { libc::openat(fd.as_raw_fd(), c_part.as_ptr(), flags) };
                if child < 0 {
                    return Err(io::Error::last_os_error());
                }
                fd = unsafe { OwnedFd::from_raw_fd(child) };
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Absolute root required",
                ));
            }
        }
    }
    Ok(fd)
}

/// Open a file/directory relative to a directory fd using `openat`.
pub fn openat_raw(
    dir_fd: RawFd,
    name: &str,
    flags: libc::c_int,
    mode: libc::mode_t,
) -> io::Result<OwnedFd> {
    let c_name = CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in name"))?;
    let raw = unsafe { libc::openat(dir_fd, c_name.as_ptr(), flags, mode as libc::c_uint) };
    if raw < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }
}

pub fn fstat_fd(fd: RawFd) -> io::Result<libc::stat> {
    let mut info: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstat(fd, &mut info) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(info)
    }
}

pub fn fstatat_nofollow(dir_fd: RawFd, name: &str) -> io::Result<libc::stat> {
    let c_name = CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in name"))?;
    let mut info: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe {
        libc::fstatat(
            dir_fd,
            c_name.as_ptr(),
            &mut info,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(info)
    }
}

pub fn lstat_path(path: &Path) -> io::Result<libc::stat> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
    let mut info: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::lstat(c_path.as_ptr(), &mut info) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(info)
    }
}

pub fn stat_mtime_ns(info: &libc::stat) -> i128 {
    (info.st_mtime as i128) * 1_000_000_000 + (info.st_mtime_nsec as i128)
}

pub fn stat_ctime_ns(info: &libc::stat) -> i128 {
    (info.st_ctime as i128) * 1_000_000_000 + (info.st_ctime_nsec as i128)
}

pub fn is_reg(mode: libc::mode_t) -> bool {
    (mode & libc::S_IFMT) == libc::S_IFREG
}

pub fn is_dir(mode: libc::mode_t) -> bool {
    (mode & libc::S_IFMT) == libc::S_IFDIR
}

pub fn is_symlink(mode: libc::mode_t) -> bool {
    (mode & libc::S_IFMT) == libc::S_IFLNK
}

pub fn current_uid() -> u32 {
    unsafe { libc::getuid() }
}

pub fn flock_exclusive(fd: RawFd, nonblocking: bool) -> io::Result<()> {
    let op = if nonblocking {
        libc::LOCK_EX | libc::LOCK_NB
    } else {
        libc::LOCK_EX
    };
    let rc = unsafe { libc::flock(fd, op) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn flock_unlock(fd: RawFd) {
    unsafe {
        libc::flock(fd, libc::LOCK_UN);
    }
}

/// Descriptor-backed POSIX directory iterator (`F_DUPFD_CLOEXEC` + `fdopendir`).
pub struct DirStream {
    ptr: *mut libc::DIR,
}

impl DirStream {
    pub fn from_dir_fd(fd: RawFd) -> io::Result<Self> {
        let dup_fd = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
        if dup_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let dir = unsafe { libc::fdopendir(dup_fd) };
        if dir.is_null() {
            let err = io::Error::last_os_error();
            unsafe {
                libc::close(dup_fd);
            }
            return Err(err);
        }
        Ok(Self { ptr: dir })
    }

    pub fn next_entry(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            unsafe {
                set_errno(0);
                let ent = libc::readdir(self.ptr);
                if ent.is_null() {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error().unwrap_or(0) == 0 {
                        return Ok(None);
                    }
                    return Err(err);
                }
                let name_ptr = (*ent).d_name.as_ptr();
                let bytes = CStr::from_ptr(name_ptr).to_bytes();
                if bytes == b"." || bytes == b".." {
                    continue;
                }
                return Ok(Some(bytes.to_vec()));
            }
        }
    }
}

impl Drop for DirStream {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            unsafe {
                libc::closedir(self.ptr);
            }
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

/// Normalize a POSIX path lexically (collapsing `.`, `..`, and repeated slashes).
pub fn posix_normpath(path: &str) -> String {
    if path.is_empty() {
        return ".".to_string();
    }
    let mut initial_slashes = usize::from(path.starts_with('/'));
    // POSIX allows one or two initial slashes, but treats three or more as single slash.
    if initial_slashes == 1 && path.starts_with("//") && !path.starts_with("///") {
        initial_slashes = 2;
    }
    let mut new_comps: Vec<&str> = Vec::new();
    for comp in path.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp != ".."
            || (initial_slashes == 0 && new_comps.is_empty())
            || new_comps.last() == Some(&"..")
        {
            new_comps.push(comp);
        } else if !new_comps.is_empty() {
            new_comps.pop();
        }
    }
    let mut out = "/".repeat(initial_slashes);
    out.push_str(&new_comps.join("/"));
    if out.is_empty() {
        ".".to_string()
    } else {
        out
    }
}

/// Parse an RFC 3339 / ISO 8601 timestamp string that MUST include a timezone offset or `Z`.
pub fn parse_timestamp(value: &str) -> Result<DateTime<Utc>, String> {
    // chrono's parse_from_rfc3339 accepts Z and +HH:MM/-HH:MM; also handle space separator if any.
    if let Ok(dt) = DateTime::parse_from_rfc3339(value) {
        return Ok(dt.with_timezone(&Utc));
    }
    // Python's datetime.fromisoformat also accepts a space between date and time or +HHMM.
    let normalized = value.replace(' ', "T");
    if let Ok(dt) = DateTime::parse_from_rfc3339(&normalized) {
        return Ok(dt.with_timezone(&Utc));
    }
    Err(format!("Invalid timestamp: {value}"))
}

/// Current UTC time formatted like Python's `datetime.now(timezone.utc).isoformat()`.
pub fn now_iso_utc() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Micros, false)
}

/// Current UTC time formatted as `YYYY-MM-DDTHH:MM:SSZ`.
pub fn now_iso_utc_z_secs() -> String {
    Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// Format a `DateTime<Utc>` like Python's `.isoformat()` (microseconds, `+00:00`).
pub fn format_iso_utc(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Micros, false)
}

/// Format a `DateTime<Utc>` with second precision and `+00:00` (like `isoformat(timespec='seconds')`).
pub fn format_iso_utc_secs(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Secs, false)
}

/// POSIX `shlex.split(s)` equivalent. Returns Err on unclosed quotes or trailing escape.
pub fn shlex_split_posix(input: &str) -> Result<Vec<String>, String> {
    shlex_tokenize(input, " \t\r\n", "")
}

/// POSIX shell-style tokenizer with configurable whitespace and punctuation delimiters.
pub fn shlex_tokenize(
    input: &str,
    whitespace: &str,
    punctuation_chars: &str,
) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = input.chars();
    let mut in_punct = false;

    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            if q == '\'' {
                if c == '\'' {
                    quote = None;
                } else {
                    current.push(c);
                }
            } else {
                // Inside double quotes, backslash escapes only `"` and `\`.
                if c == '\\' {
                    match chars.next() {
                        Some(next @ ('"' | '\\')) => current.push(next),
                        Some(next) => {
                            current.push('\\');
                            current.push(next);
                        }
                        None => return Err("No closing quotation".into()),
                    }
                } else if c == '"' {
                    quote = None;
                } else {
                    current.push(c);
                }
            }
            continue;
        }

        if in_punct {
            if punctuation_chars.contains(c) {
                current.push(c);
                continue;
            } else {
                tokens.push(std::mem::take(&mut current));
                in_token = false;
                in_punct = false;
            }
        }

        if whitespace.contains(c) {
            if in_token {
                tokens.push(std::mem::take(&mut current));
                in_token = false;
            }
            continue;
        }

        if !in_token && c == '#' {
            // Skip '#' comments when not inside a token.
            for next in chars.by_ref() {
                if next == '\n' {
                    if punctuation_chars.contains('\n') {
                        tokens.push("\n".to_string());
                    }
                    break;
                }
            }
            continue;
        }

        if !punctuation_chars.is_empty() && punctuation_chars.contains(c) {
            if in_token {
                tokens.push(std::mem::take(&mut current));
            }
            current.push(c);
            in_token = true;
            in_punct = true;
            continue;
        }

        match c {
            '\'' | '"' => {
                quote = Some(c);
                in_token = true;
            }
            '\\' => match chars.next() {
                Some(escaped) => {
                    current.push(escaped);
                    in_token = true;
                }
                None => return Err("No escaped character".into()),
            },
            _ => {
                current.push(c);
                in_token = true;
            }
        }
    }

    if quote.is_some() {
        return Err("No closing quotation".into());
    }
    if in_token {
        tokens.push(current);
    }
    Ok(tokens)
}

/// Equivalent of Python `shlex.quote`.
pub fn shlex_quote(s: &str) -> String {
    if s.is_empty() {
        return "''".to_string();
    }
    let safe = s.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'_' | b'@' | b'%' | b'+' | b'=' | b':' | b',' | b'.' | b'/' | b'-'
            )
    });
    if safe {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\"'\"'"))
    }
}

/// Equivalent of Python `shlex.join`.
pub fn shlex_join<S: AsRef<str>>(args: &[S]) -> String {
    args.iter()
        .map(|a| shlex_quote(a.as_ref()))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normpath_matches_python() {
        assert_eq!(posix_normpath(""), ".");
        assert_eq!(posix_normpath("."), ".");
        assert_eq!(posix_normpath("/"), "/");
        assert_eq!(posix_normpath("//"), "//");
        assert_eq!(posix_normpath("///"), "/");
        assert_eq!(posix_normpath("a/b/../c"), "a/c");
        assert_eq!(posix_normpath("/a/b/../../.."), "/");
        assert_eq!(posix_normpath("../.aws/credentials"), "../.aws/credentials");
        assert_eq!(posix_normpath("./.ssh/id_rsa"), ".ssh/id_rsa");
    }

    #[test]
    fn shlex_handles_quotes_and_punct() {
        assert_eq!(
            shlex_tokenize("pip install 'litellm==1.82.7'; echo hi", " \t\r", ";&|\n").unwrap(),
            vec!["pip", "install", "litellm==1.82.7", ";", "echo", "hi"]
        );
        assert!(shlex_split_posix("echo 'unclosed").is_err());
        assert_eq!(shlex_quote("simple/path-1.0"), "simple/path-1.0");
        assert_eq!(shlex_quote("a b"), "'a b'");
    }
}
