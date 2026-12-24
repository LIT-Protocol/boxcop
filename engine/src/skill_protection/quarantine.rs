//! Store recovery information before the move. Never copy, recursively delete,
//! or replace an existing installation. All renames use pinned parent fds.
use super::{bundle, Finding, MAX_ROWS};
use crate::fs_util::{
    fstatat_nofollow, open_root, openat, random_hex, unlinkat, FileStat, Mode, OFlags,
};
use crate::skill_feed::{digest_valid, Indicators};
use rustix::fs::{renameat_with, RenameFlags};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::path::PathBuf;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Held {
    pub id: String,
    pub item: Finding,
}

pub(super) fn list(vault: &OwnedFd, incomplete: &mut bool) -> Vec<Held> {
    let mut result = Vec::new();
    let mut budget = MAX_ROWS * 2 + 1;
    for id in bundle::names(vault, &mut budget, incomplete) {
        if id == ".DS_Store" || id.ends_with(".json") {
            continue;
        }
        match receipt(vault, &id) {
            Ok(held) if result.len() < MAX_ROWS => result.push(held),
            _ => *incomplete = true,
        }
    }
    result.sort_by_key(|h| std::cmp::Reverse(h.item.observed_at));
    result
}

fn receipt(vault: &OwnedFd, id: &str) -> io::Result<Held> {
    if !digest_valid(id) || !fstatat_nofollow(vault, id)?.is_dir() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let data = bundle::read_file(vault, &format!("{id}.json"), 16384)?;
    let held: Held = serde_json::from_slice(&data)?;
    if held.id != id || !digest_valid(&held.item.id) || !super::valid_path(&held.item.path) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(held)
}

/// Moving a directory across parents on macOS may require owner write
/// permission on the directory itself. Retry only for our own read-only
/// directory, pin the inode, and restore its mode even on a failed rename.
fn move_verified(
    from: &OwnedFd,
    name: &str,
    to: &OwnedFd,
    dest: &str,
    expected: FileStat,
) -> io::Result<()> {
    if fstatat_nofollow(from, name)? != expected {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let rename = || renameat_with(from, name, to, dest, RenameFlags::NOREPLACE);
    let result = rename();
    #[cfg(target_os = "macos")]
    if matches!(
        result,
        Err(rustix::io::Errno::ACCESS | rustix::io::Errno::PERM)
    ) && expected.uid == crate::fs_util::current_uid()
        && expected.permissions() & 0o200 == 0
    {
        use crate::fs_util::{fstat_fd, mode_from_u32};
        use rustix::fs::fchmod;
        let pinned = bundle::directory(from, name)?;
        if fstat_fd(&pinned)? != expected {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mode = mode_from_u32(expected.permissions());
        fchmod(&pinned, mode | Mode::WUSR)?;
        let moved = (|| -> io::Result<()> {
            let current = fstat_fd(&pinned)?;
            if current != fstatat_nofollow(from, name)? || current.mtime_ns != expected.mtime_ns {
                return Err(io::ErrorKind::InvalidData.into());
            }
            Ok(rename()?)
        })();
        let restored = fchmod(&pinned, mode);
        moved?;
        return Ok(restored?);
    }
    Ok(result?)
}

pub(super) fn hold(
    vault: &OwnedFd,
    root: &OwnedFd,
    name: &str,
    item: &Finding,
    original: &bundle::Bundle,
    rules: &Indicators,
    automatic: bool,
) -> io::Result<Held> {
    // Re-read all files, including the actual matched bytes, just before
    // moving. A lockfile, cached heuristic or previous result cannot confirm.
    let fresh = bundle::Scanner::verify(rules).inspect(root, &item.path, name)?;
    // A shared byte budget can leave a file out of the first pass. A
    // confirmed automatic decision uses the independent recheck of the
    // same directory. A manual decision must still match the user's ID.
    if fresh.identity != original.identity
        || fresh.confirmed != item.confirmed
        || (automatic && !fresh.confirmed)
        || (!automatic && (fresh.id() != item.id || fresh.unlisted))
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let held = Held {
        id: random_hex(32),
        item: Finding {
            id: fresh.id(),
            unlisted: fresh.unlisted,
            ..item.clone()
        },
    };
    let filename = format!("{}.json", held.id);
    let mut file = File::from(openat(
        vault,
        &filename,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )?);
    let result = (|| {
        file.write_all(&serde_json::to_vec(&held)?)?;
        file.sync_all()?;
        move_verified(root, name, vault, &held.id, fresh.identity)
    })();
    // Keep the receipt if rename succeeded but resetting the mode failed.
    if result.is_err()
        && fstatat_nofollow(vault, &held.id).is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
    {
        let _ = unlinkat(vault, &filename);
    }
    result.map(|()| held)
}

#[derive(Debug)]
pub(super) enum RestoreError {
    Changed,
    Confirmed,
    Io(io::Error),
}

impl From<io::Error> for RestoreError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

pub(super) fn restore(
    vault: &OwnedFd,
    id: &str,
    roots: &[PathBuf],
    rules: &Indicators,
    allow_confirmed: bool,
) -> Result<(), RestoreError> {
    let held = receipt(vault, id)?;
    let path = &held.item.path;
    let parent = path
        .parent()
        .filter(|p| roots.iter().any(|r| r == *p))
        .ok_or_else(|| io::Error::from(io::ErrorKind::PermissionDenied))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))?;
    let root = open_root(parent)?;
    let fresh = bundle::Scanner::verify(rules)
        .inspect(vault, path, id)
        .map_err(|_| RestoreError::Changed)?;
    if held.item.unlisted || fresh.unlisted || fresh.id() != held.item.id {
        return Err(RestoreError::Changed);
    }
    // A manual quarantine can become a confirmed match after a list update.
    // An exception for known malware never permits restoring changed files.
    if fresh.confirmed && !allow_confirmed {
        return Err(RestoreError::Confirmed);
    }
    move_verified(vault, id, &root, name, fresh.identity)?;
    let _ = unlinkat(vault, &format!("{id}.json"));
    Ok(())
}
