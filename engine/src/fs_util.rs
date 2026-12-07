//! POSIX file-descriptor utilities, atomic private writes, timestamps, and POSIX shlex.

use chrono::{DateTime, SecondsFormat, Utc};
use rand::{rngs::SysRng, TryRng};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

/// Return the user's home directory, respecting the `HOME` environment variable first
/// (matching Python's `Path.home()`).
pub fn home_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            return PathBuf::from(home);
        }
    }
    // Fallback via getpwuid if HOME is unset.
    unsafe {
        let pw = libc::getpwuid(libc::getuid());
        if !pw.is_null() && !(*pw).pw_dir.is_null() {
            let cstr = std::ffi::CStr::from_ptr((*pw).pw_dir);
            return PathBuf::from(std::ffi::OsStr::from_bytes(cstr.to_bytes()));
        }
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
    let c_tmp = CString::new(tmp_path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in path"))?;
    let fd = unsafe {
        libc::open(
            c_tmp.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let write_res = (|| -> io::Result<()> {
        let mut file = unsafe { File::from_raw_fd(fd) };
        unsafe {
            libc::fchmod(file.as_raw_fd(), 0o600);
        }
        file.write_all(data)?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();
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
    let root_c = CString::new("/").unwrap();
    let raw = unsafe { libc::open(root_c.as_ptr(), flags) };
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

/// Exact equivalent of Python's `posixpath.normpath`.
pub fn posix_normpath(path: &str) -> String {
    if path.is_empty() {
        return ".".to_string();
    }
    let mut initial_slashes = if path.starts_with('/') { 1 } else { 0 };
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

/// POSIX `shlex.shlex(input, posix=True, punctuation_chars=punct)` with `whitespace_split=True`
/// and custom `whitespace` (matching `server/supply_chain.py`).
pub fn shlex_tokenize(
    input: &str,
    whitespace: &str,
    punctuation_chars: &str,
) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = input.chars().peekable();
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
                // Double quote: backslash escapes only ", \, $, `, \n in POSIX,
                // wait: Python shlex escapes only `"`, `\` inside double quotes!
                if c == '\\' {
                    match chars.peek().copied() {
                        Some('"') | Some('\\') => {
                            current.push(chars.next().unwrap());
                        }
                        Some(_) => {
                            current.push('\\');
                            current.push(chars.next().unwrap());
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
            // Python shlex skips comments starting with '#' when not inside a token.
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
