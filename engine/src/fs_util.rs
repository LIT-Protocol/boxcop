//! POSIX file-descriptor utilities, atomic private writes, timestamps, and POSIX shlex.

use chrono::{DateTime, SecondsFormat, Utc};
use rand::{rngs::SysRng, TryRng};
use rustix::fs::{Access, AtFlags, FileType, FlockOperation, RawMode};
pub use rustix::fs::{Mode, OFlags};
use rustix::io::{fcntl_getfd, fcntl_setfd, FdFlags};
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

/// Cross-platform normalized view of POSIX `stat` / `fstat` / `lstat` metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStat {
    pub dev: u64,
    pub ino: u64,
    pub mode: u32,
    pub file_type: FileType,
    pub nlink: u64,
    pub uid: u32,
    pub size: i64,
    pub mtime_ns: i128,
    pub ctime_ns: i128,
}

impl FileStat {
    #[allow(clippy::unnecessary_cast)]
    fn from_raw(info: rustix::fs::Stat) -> Self {
        let file_type = FileType::from_raw_mode(info.st_mode);
        Self {
            dev: info.st_dev as u64,
            ino: info.st_ino as u64,
            mode: info.st_mode as u32,
            file_type,
            nlink: info.st_nlink as u64,
            uid: info.st_uid as u32,
            size: info.st_size as i64,
            mtime_ns: (info.st_mtime as i128) * 1_000_000_000 + (info.st_mtime_nsec as i128),
            ctime_ns: (info.st_ctime as i128) * 1_000_000_000 + (info.st_ctime_nsec as i128),
        }
    }

    pub fn is_reg(&self) -> bool {
        self.file_type == FileType::RegularFile
    }

    pub fn is_dir(&self) -> bool {
        self.file_type == FileType::Directory
    }

    pub fn is_symlink(&self) -> bool {
        self.file_type == FileType::Symlink
    }

    pub fn is_socket(&self) -> bool {
        self.file_type == FileType::Socket
    }

    /// Permission bits (`st_mode & 0o7777`), including setuid/setgid/sticky.
    pub fn permissions(&self) -> u32 {
        self.mode & 0o7777
    }

    /// Whether the sticky bit (`S_ISVTX` / `0o1000`) is set.
    pub fn is_sticky(&self) -> bool {
        (self.mode & 0o1000) != 0
    }
}

/// Convert a POSIX permission bitmask (`u32`) into a `rustix::fs::Mode`.
#[allow(clippy::unnecessary_cast)]
pub fn mode_from_u32(mode: u32) -> Mode {
    Mode::from_raw_mode(mode as RawMode)
}

/// Return the user's home directory, respecting `HOME` first and falling back to `getpwuid_r`.
pub fn home_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            return PathBuf::from(home);
        }
    }
    if let Ok(Some(user)) = nix::unistd::User::from_uid(nix::unistd::Uid::current()) {
        if !user.dir.as_os_str().is_empty() {
            return user.dir;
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

/// Open an existing path read-only without following symlinks (`O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`).
pub fn open_readonly_nofollow(path: &Path) -> io::Result<File> {
    rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(io::Error::from)
}

/// Open or create an owner-only (`0o600`) lock file without following symlinks.
pub fn open_lock_file(path: &Path) -> io::Result<File> {
    rustix::fs::open(
        path,
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .map(File::from)
    .map_err(io::Error::from)
}

/// Create a brand-new file exclusively (`O_CREAT | O_EXCL | O_NOFOLLOW`) with `mode`.
pub fn create_private_new(path: &Path, mode: u32) -> io::Result<File> {
    rustix::fs::open(
        path,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        mode_from_u32(mode),
    )
    .map(File::from)
    .map_err(io::Error::from)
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
pub fn open_root(path: &Path) -> io::Result<OwnedFd> {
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
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let mut fd = rustix::fs::open(c"/", flags, Mode::empty()).map_err(io::Error::from)?;
    for comp in path.components() {
        match comp {
            Component::RootDir | Component::CurDir => continue,
            Component::Normal(part) => {
                fd =
                    rustix::fs::openat(&fd, part, flags, Mode::empty()).map_err(io::Error::from)?;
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

/// Open a file or directory relative to a directory fd using `openat`.
pub fn openat(dir_fd: impl AsFd, name: &str, flags: OFlags, mode: Mode) -> io::Result<OwnedFd> {
    rustix::fs::openat(dir_fd, name, flags, mode).map_err(io::Error::from)
}

/// Create a directory relative to a directory fd using `mkdirat`.
pub fn mkdirat(dir_fd: impl AsFd, name: &str, mode: Mode) -> io::Result<()> {
    rustix::fs::mkdirat(dir_fd, name, mode).map_err(io::Error::from)
}

/// Rename a path relative to directory fds using `renameat`.
pub fn renameat(
    old_dir_fd: impl AsFd,
    old_name: &str,
    new_dir_fd: impl AsFd,
    new_name: &str,
) -> io::Result<()> {
    rustix::fs::renameat(old_dir_fd, old_name, new_dir_fd, new_name).map_err(io::Error::from)
}

/// Unlink a file relative to a directory fd using `unlinkat`.
pub fn unlinkat(dir_fd: impl AsFd, name: &str) -> io::Result<()> {
    rustix::fs::unlinkat(dir_fd, name, AtFlags::empty()).map_err(io::Error::from)
}

pub fn fstat_fd(fd: impl AsFd) -> io::Result<FileStat> {
    rustix::fs::fstat(fd)
        .map(FileStat::from_raw)
        .map_err(io::Error::from)
}

pub fn fstatat_nofollow(dir_fd: impl AsFd, name: &str) -> io::Result<FileStat> {
    rustix::fs::statat(dir_fd, name, AtFlags::SYMLINK_NOFOLLOW)
        .map(FileStat::from_raw)
        .map_err(io::Error::from)
}

pub fn lstat_path(path: &Path) -> io::Result<FileStat> {
    rustix::fs::lstat(path)
        .map(FileStat::from_raw)
        .map_err(io::Error::from)
}

pub fn current_uid() -> u32 {
    rustix::process::getuid().as_raw()
}

pub fn is_executable(path: &Path) -> bool {
    rustix::fs::access(path, Access::EXEC_OK).is_ok()
}

pub fn disk_free_bytes(path: &Path) -> io::Result<u64> {
    let stat = rustix::fs::statvfs(path).map_err(io::Error::from)?;
    Ok(stat.f_bavail.saturating_mul(stat.f_frsize))
}

pub fn clear_cloexec(fd: impl AsFd) -> io::Result<()> {
    let flags = fcntl_getfd(&fd).map_err(io::Error::from)?;
    fcntl_setfd(&fd, flags.difference(FdFlags::CLOEXEC)).map_err(io::Error::from)
}

pub fn flock_exclusive(fd: impl AsFd, nonblocking: bool) -> io::Result<()> {
    let op = if nonblocking {
        FlockOperation::NonBlockingLockExclusive
    } else {
        FlockOperation::LockExclusive
    };
    rustix::fs::flock(fd, op).map_err(io::Error::from)
}

pub fn flock_unlock(fd: impl AsFd) {
    let _ = rustix::fs::flock(fd, FlockOperation::Unlock);
}

/// Descriptor-backed POSIX directory iterator.
pub struct DirStream {
    inner: rustix::fs::Dir,
}

impl DirStream {
    pub fn from_dir_fd(fd: impl AsFd) -> io::Result<Self> {
        let inner = rustix::fs::Dir::read_from(fd).map_err(io::Error::from)?;
        Ok(Self { inner })
    }

    pub fn next_entry(&mut self) -> io::Result<Option<Vec<u8>>> {
        while let Some(entry) = self.inner.read() {
            let entry = entry.map_err(io::Error::from)?;
            let bytes = entry.file_name().to_bytes();
            if bytes == b"." || bytes == b".." {
                continue;
            }
            return Ok(Some(bytes.to_vec()));
        }
        Ok(None)
    }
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
