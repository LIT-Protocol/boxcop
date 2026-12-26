//! Descriptor-relative, bounded inspection. A content cache saves the expensive
//! text checks only. Every scan hashes the bytes and uses the current feed.
use crate::fs_util::{fstat_fd, fstatat_nofollow, openat, DirStream, FileStat, Mode, OFlags};
use crate::skill_feed::Indicators;
use crate::skill_security;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

const PASS_BYTES: usize = 256 << 20;
const PASS_ENTRIES: usize = 65_536;
const FILE_LIMIT: usize = 4 << 20;
const BUNDLE_LIMIT: usize = 16 << 20;
const TEXT_LIMIT: usize = 256 << 10;
const ENTRY_LIMIT: usize = 2048;
const OPEN: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);

pub(super) fn directory(parent: impl AsFd, name: &str) -> io::Result<OwnedFd> {
    openat(parent, name, OPEN | OFlags::DIRECTORY, Mode::empty())
}

pub(super) fn skill_directory(parent: impl AsFd, name: &str) -> io::Result<OwnedFd> {
    let root = directory(parent, name)?;
    let marker = fstatat_nofollow(&root, "SKILL.md")?;
    if !marker.is_reg() || marker.nlink != 1 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(root)
}

pub(super) fn read_file(parent: impl AsFd, name: &str, max: usize) -> io::Result<Vec<u8>> {
    let before = fstatat_nofollow(&parent, name)?;
    if !before.is_reg() || before.nlink != 1 || before.size as u64 > max as u64 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut file = File::from(openat(&parent, name, OPEN, Mode::empty())?);
    if fstat_fd(&file)? != before {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = Vec::new();
    file.by_ref().take(max as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() != before.size as usize || fstat_fd(&file)? != before {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

pub(super) fn names(fd: impl AsFd, remaining: &mut usize, incomplete: &mut bool) -> Vec<String> {
    let mut out = Vec::new();
    let Ok(mut entries) = DirStream::from_dir_fd(fd) else {
        *incomplete = true;
        return out;
    };
    loop {
        match entries.next_entry() {
            Ok(None) => break,
            Ok(Some(name)) if *remaining > 0 => {
                *remaining -= 1;
                match String::from_utf8(name) {
                    Ok(name) => out.push(name),
                    Err(_) => *incomplete = true,
                }
            }
            _ => {
                *incomplete = true;
                break;
            }
        }
    }
    out.sort_unstable();
    out
}

pub(super) type Cache = BTreeMap<String, BTreeSet<String>>;

/// Recognize relative links such as node_modules/.bin/tool -> ../tool/bin.js
/// only if their target was independently inspected. Never open a link, or
/// collapse a path component that might itself be a link.
fn relative_target(dir: &OwnedFd, parent: &Path, name: &str) -> Option<PathBuf> {
    let link = rustix::fs::readlinkat(dir, name, Vec::new()).ok()?;
    let mut path = parent.to_owned();
    let mut descending = false;
    for part in Path::new(link.to_str().ok()?).components() {
        match part {
            Component::ParentDir if !descending && path.pop() => {}
            Component::CurDir => {}
            Component::Normal(part) => {
                descending = true;
                path.push(part);
            }
            _ => return None,
        }
    }
    Some(path)
}

// Every pending skill gets a share of both budgets. A small skill gives
// unused work back immediately. Only the surplus can go to a large tree.
fn allowance(left: usize, pending: usize, reserve: usize, ceiling: usize) -> usize {
    let share = reserve.min(left / pending);
    ceiling.min(left - (pending - 1) * share)
}

fn priority(name: &str) -> u8 {
    use skill_security::TextKind;
    if name == "SKILL.md" {
        return 0;
    }
    match TextKind::installed(Path::new(name)) {
        TextKind::Instruction | TextKind::Script => 1,
        TextKind::Other if name == "node_modules" => 2,
        TextKind::Other => 3,
    }
}

pub(super) struct Scanner<'a> {
    pub rules: &'a Indicators,
    previous: Cache,
    pub cache: Cache,
    pub remaining: usize,
    pub remaining_entries: usize,
    pub hash_only: usize,
    pub deferred: usize,
    pub text_budget: Option<Duration>,
}

impl<'a> Scanner<'a> {
    pub fn new(rules: &'a Indicators, cache: Cache) -> Self {
        Self {
            rules,
            previous: cache,
            cache: Cache::new(),
            remaining: PASS_BYTES,
            remaining_entries: PASS_ENTRIES,
            hash_only: 0,
            deferred: 0,
            text_budget: Some(Duration::from_secs(4)),
        }
    }

    pub fn verify(rules: &'a Indicators) -> Self {
        Self {
            text_budget: None,
            ..Self::new(rules, Cache::new())
        }
    }

    pub fn inspect(&mut self, parent: impl AsFd, path: &Path, name: &str) -> io::Result<Bundle> {
        self.inspect_shared(parent, path, name, 1)
    }

    pub fn inspect_shared(
        &mut self,
        parent: impl AsFd,
        path: &Path,
        name: &str,
        pending: usize,
    ) -> io::Result<Bundle> {
        let root = skill_directory(parent, name)?;
        let identity = fstat_fd(&root)?;
        let bytes = allowance(self.remaining, pending, TEXT_LIMIT, BUNDLE_LIMIT);
        let entries = allowance(self.remaining_entries, pending, 64, ENTRY_LIMIT);
        let mut bundle = Bundle {
            identity,
            byte_limit: bytes,
            confirmed: false,
            incomplete: false,
            unlisted: false,
            access_error: false,
            files: BTreeSet::new(),
            aliases: Vec::new(),
            rules: BTreeSet::new(),
            digest: Sha256::new(),
            entries,
            bytes,
        };
        bundle.digest.update(path.as_os_str().as_encoded_bytes());
        bundle.digest.update([0]);
        bundle.digest.update(identity.dev.to_be_bytes());
        bundle.digest.update(identity.ino.to_be_bytes());
        let manifest = self.walk(&mut bundle, &root, Path::new(""), 0);
        self.remaining -= bytes - bundle.bytes;
        self.remaining_entries -= entries - bundle.entries;
        bundle.digest.update(manifest);
        bundle.incomplete |=
            bundle.unlisted || bundle.aliases.iter().any(|p| !bundle.files.contains(p));
        if !bundle.unchanged(&root) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(bundle)
    }

    fn walk(&mut self, bundle: &mut Bundle, dir: &OwnedFd, parent: &Path, depth: usize) -> Vec<u8> {
        if depth > 16 {
            bundle.unlisted = true;
            return Vec::new();
        }
        let before = fstat_fd(dir);
        let mut names = names(dir, &mut bundle.entries, &mut bundle.unlisted);
        // readdir order is arbitrary. We already verified the marker, so
        // include it even when a huge directory listing was cut short.
        if depth == 0 && bundle.unlisted && !names.iter().any(|n| n == "SKILL.md") {
            names.pop();
            names.push("SKILL.md".into());
        }
        names.sort_by_cached_key(|name| priority(name));
        let mut records = BTreeMap::new();
        for name in names {
            let Ok(stat) = fstatat_nofollow(dir, &name) else {
                bundle.unlisted = true;
                continue;
            };
            let relative = parent.join(&name);
            if stat.is_dir() {
                let mut record = Vec::new();
                match directory(dir, &name) {
                    Ok(child) => {
                        record.push(b'd');
                        record.extend(self.walk(bundle, &child, &relative, depth + 1));
                        record.push(b'/');
                    }
                    Err(_) => {
                        bundle.unlisted = true;
                        bundle.access_error = true;
                    }
                }
                records.insert(name, record);
                continue;
            }
            let limit = FILE_LIMIT.min(bundle.bytes);
            let Ok(bytes) = read_file(dir, &name, limit) else {
                // Skipped files cannot match the feed. Bind their no-follow
                // metadata to the action ID so a replacement or edit still
                // invalidates a pending decision, without opening the target.
                let mut record = vec![b's'];
                record.extend(stat.dev.to_be_bytes());
                record.extend(stat.ino.to_be_bytes());
                record.extend(stat.mode.to_be_bytes());
                record.extend(stat.size.to_be_bytes());
                record.extend(stat.mtime_ns.to_be_bytes());
                record.extend(stat.ctime_ns.to_be_bytes());
                if let Some(target) = stat
                    .is_symlink()
                    .then(|| relative_target(dir, parent, &name))
                    .flatten()
                {
                    bundle.aliases.push(target);
                } else {
                    bundle.incomplete = true;
                    bundle.access_error |=
                        stat.is_reg() && stat.nlink == 1 && stat.size as u64 <= limit as u64;
                }
                records.insert(name, record);
                continue;
            };
            bundle.bytes -= bytes.len();
            bundle.files.insert(relative.clone());
            let hash = Sha256::digest(&bytes);
            let key = hex::encode(hash);
            let confirmed = self.rules.sha256.contains(&key);
            // Finder creates and updates this file during ordinary review.
            // Check its bytes first so renaming a known file cannot hide it.
            if name == ".DS_Store" && !confirmed {
                continue;
            }
            let mut record = vec![b'f'];
            record.extend(hash);
            records.insert(name, record);
            bundle.confirmed |= confirmed;
            if self.text_budget.is_none() {
                continue;
            }
            let text = std::str::from_utf8(&bytes)
                .ok()
                .filter(|s| !s.contains('\0') && bytes.len() <= TEXT_LIMIT);
            let Some(text) = text else {
                self.hash_only += 1;
                continue;
            };
            self.review_text(bundle, &relative, &key, text);
        }
        if before.is_err() || before.ok() != fstat_fd(dir).ok() {
            bundle.unlisted = true;
        }
        // Receipts and review acknowledgments use the original lexical
        // order, independent of which files were inspected first.
        let mut manifest = Vec::new();
        for (name, record) in records {
            manifest.extend(name.as_bytes());
            manifest.push(0);
            manifest.extend(record);
        }
        manifest
    }

    fn review_text(&mut self, bundle: &mut Bundle, relative: &Path, hash: &str, text: &str) {
        let kind = skill_security::TextKind::installed(relative);
        let key = format!("{kind:?}:{hash}");
        if let Some(hits) = self.cache.get(&key) {
            bundle.rules.extend(hits.iter().cloned());
            return;
        }
        let hits = match self.previous.remove(&key) {
            Some(hits) => hits,
            None => {
                let Some(remaining) = &mut self.text_budget else {
                    return;
                };
                if remaining.is_zero() {
                    self.deferred += 1;
                    bundle.incomplete = true;
                    return;
                }
                let start = Instant::now();
                let hits = skill_security::review_findings(text, Some(kind))
                    .into_iter()
                    .map(|policy| policy.id)
                    .collect();
                *remaining = remaining.saturating_sub(start.elapsed());
                hits
            }
        };
        bundle.rules.extend(hits.iter().cloned());
        // Rebuild from the current working set so removed files cannot fill
        // the cache forever. Rechecks and restore need only file hashes.
        if self.cache.len() < 8192 {
            self.cache.insert(key, hits);
        }
    }
}

pub(super) struct Bundle {
    pub identity: FileStat,
    byte_limit: usize,
    pub confirmed: bool,
    pub incomplete: bool,
    // A tree we could not enumerate cannot be verified for automatic recovery.
    pub unlisted: bool,
    pub access_error: bool,
    pub rules: BTreeSet<String>,
    digest: Sha256,
    files: BTreeSet<PathBuf>,
    aliases: Vec<PathBuf>,
    entries: usize,
    bytes: usize,
}

impl Bundle {
    /// A manual selection comes from a shared pass. Verify it uncached with
    /// the full per-skill allowance, then check the selected ID again if the
    /// larger allowance included extra files. The move will independently
    /// require the full ID to match once more.
    pub fn recheck_selection(
        &self,
        parent: &OwnedFd,
        path: &Path,
        name: &str,
        rules: &Indicators,
    ) -> io::Result<Self> {
        if self.unlisted {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let full = Scanner::new(rules, Cache::new()).inspect(parent, path, name)?;
        if full.identity != self.identity || full.unlisted {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if full.id() != self.id() {
            if !self.incomplete || self.byte_limit == BUNDLE_LIMIT {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let mut replay = Scanner::verify(rules);
            replay.remaining = self.byte_limit;
            let check = replay.inspect(parent, path, name)?;
            if check.identity != self.identity || check.unlisted || check.id() != self.id() {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        Ok(full)
    }

    pub fn unchanged(&self, fd: impl AsFd) -> bool {
        fstat_fd(fd).is_ok_and(|info| info == self.identity)
    }

    pub fn id(&self) -> String {
        hex::encode(self.digest.clone().finalize())
    }
}
