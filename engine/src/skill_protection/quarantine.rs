//! Store recovery information before the move. Never copy, recursively delete,
//! or replace an existing installation. All renames use pinned parent fds.
use super::{bundle, Finding, MAX_ROWS};
use crate::fs_util::{fstatat_nofollow, open_root, openat, random_hex, unlinkat, Mode, OFlags};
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

pub(super) fn hold(
    vault: &OwnedFd,
    root: &OwnedFd,
    name: &str,
    item: &Finding,
    original: &bundle::Bundle,
    rules: &Indicators,
) -> io::Result<Held> {
    // Re-read all files, including the actual matched bytes, just before
    // moving. A lockfile, cached heuristic or previous result cannot confirm.
    let fresh = bundle::Scanner::new(rules, Default::default()).inspect(root, &item.path, name)?;
    if fresh.id() != item.id
        || fresh.identity != original.identity
        || fresh.confirmed != item.confirmed
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let held = Held {
        id: random_hex(32),
        item: item.clone(),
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
        if fstatat_nofollow(root, name)? != fresh.identity {
            return Err(io::ErrorKind::InvalidData.into());
        }
        renameat_with(root, name, vault, &held.id, RenameFlags::NOREPLACE)?;
        Ok(held)
    })();
    if result.is_err() {
        let _ = unlinkat(vault, &filename);
    }
    result
}

pub(super) fn restore(
    vault: &OwnedFd,
    id: &str,
    roots: &[PathBuf],
    rules: &Indicators,
) -> io::Result<()> {
    let held = receipt(vault, id)?;
    let path = &held.item.path;
    let parent = path
        .parent()
        .filter(|p| roots.iter().any(|r| r == *p))
        .ok_or(io::ErrorKind::PermissionDenied)?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(io::ErrorKind::InvalidData)?;
    let root = open_root(parent)?;
    let fresh = bundle::Scanner::new(rules, Default::default()).inspect(vault, path, id)?;
    if fresh.id() != held.item.id || fresh.identity != fstatat_nofollow(vault, id)? {
        return Err(io::ErrorKind::InvalidData.into());
    }
    renameat_with(vault, id, &root, name, RenameFlags::NOREPLACE)?;
    let _ = unlinkat(vault, &format!("{id}.json"));
    Ok(())
}
