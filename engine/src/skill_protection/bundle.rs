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
use std::path::Path;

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

pub(super) struct Scanner<'a> {
    pub rules: &'a Indicators,
    pub cache: Cache,
    pub remaining: usize,
    pub hash_only: usize,
}

impl<'a> Scanner<'a> {
    pub fn new(rules: &'a Indicators, cache: Cache) -> Self {
        Self {
            rules,
            cache,
            remaining: 128 << 20,
            hash_only: 0,
        }
    }

    pub fn inspect(&mut self, parent: impl AsFd, path: &Path, name: &str) -> io::Result<Bundle> {
        let root = directory(parent, name)?;
        let identity = fstat_fd(&root)?;
        let marker = fstatat_nofollow(&root, "SKILL.md")?;
        if !marker.is_reg() || marker.nlink != 1 {
            return Err(io::ErrorKind::InvalidData.into());
        }

        let mut bundle = Bundle {
            identity,
            confirmed: false,
            incomplete: false,
            rules: BTreeSet::new(),
            digest: Sha256::new(),
            entries: ENTRY_LIMIT,
            bytes: BUNDLE_LIMIT,
        };
        bundle.digest.update(path.as_os_str().as_encoded_bytes());
        bundle.digest.update([0]);
        bundle.digest.update(identity.dev.to_be_bytes());
        bundle.digest.update(identity.ino.to_be_bytes());
        self.walk(&mut bundle, &root, 0);
        if !bundle.unchanged(&root) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(bundle)
    }

    fn walk(&mut self, bundle: &mut Bundle, dir: &OwnedFd, depth: usize) {
        if depth > 16 {
            bundle.incomplete = true;
            return;
        }
        let before = fstat_fd(dir);
        for name in names(dir, &mut bundle.entries, &mut bundle.incomplete) {
            let Ok(stat) = fstatat_nofollow(dir, &name) else {
                bundle.incomplete = true;
                continue;
            };
            bundle.digest.update(name.as_bytes());
            bundle.digest.update([0]);
            if stat.is_dir() {
                match directory(dir, &name) {
                    Ok(child) => {
                        bundle.digest.update(b"d");
                        self.walk(bundle, &child, depth + 1);
                        bundle.digest.update(b"/");
                    }
                    Err(_) => bundle.incomplete = true,
                }
                continue;
            }
            let limit = FILE_LIMIT.min(bundle.bytes).min(self.remaining);
            let Ok(bytes) = read_file(dir, &name, limit) else {
                bundle.incomplete = true;
                continue;
            };
            bundle.bytes -= bytes.len();
            self.remaining -= bytes.len();
            let hash = Sha256::digest(&bytes);
            bundle.digest.update(b"f");
            bundle.digest.update(hash);
            let key = hex::encode(hash);
            if self.rules.sha256.contains(&key) {
                bundle.confirmed = true;
            }
            let text = std::str::from_utf8(&bytes)
                .ok()
                .filter(|s| !s.contains('\0') && bytes.len() <= TEXT_LIMIT);
            let Some(text) = text else {
                self.hash_only += 1;
                continue;
            };
            if let Some(hits) = self.cache.get(&key) {
                bundle.rules.extend(hits.iter().cloned());
            } else {
                let hits: BTreeSet<_> = skill_security::findings(text)
                    .into_iter()
                    .map(|p| p.id)
                    .collect();
                bundle.rules.extend(hits.iter().cloned());
                if self.cache.len() < 8192 {
                    self.cache.insert(key, hits);
                }
            }
        }
        if before.is_err() || before.ok() != fstat_fd(dir).ok() {
            bundle.incomplete = true;
        }
    }
}

pub(super) struct Bundle {
    pub identity: FileStat,
    pub confirmed: bool,
    pub incomplete: bool,
    pub rules: BTreeSet<String>,
    digest: Sha256,
    entries: usize,
    bytes: usize,
}

impl Bundle {
    pub fn unchanged(&self, fd: impl AsFd) -> bool {
        fstat_fd(fd).is_ok_and(|info| info == self.identity)
    }

    pub fn id(&self) -> String {
        hex::encode(self.digest.clone().finalize())
    }
}
