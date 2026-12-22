//! Run the package publisher against a disposable checkout of the feed branch.

use crate::package_publisher::{default_collector, CollectorFn, Publisher};
use base64::Engine as _;
use boxcop_engine::fs_util::atomic_write;
use ed25519_dalek::SigningKey;
use flate2::read::GzDecoder;
use flate2::{Compression, GzBuilder};
use serde_json::Value;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

pub const CURSOR_PART_BYTES: usize = 32 << 20;
pub const MAX_CURSOR_PARTS: usize = 256;

fn is_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn update(
    directory: &Path,
    key: SigningKey,
    approval: Option<&str>,
    collector: &CollectorFn,
) -> Result<(), String> {
    let publisher = Publisher::open(directory, key)?;
    let pending = directory.join("pending.json");
    let pending_digest: Option<String> = if pending.exists() {
        let val: Value = serde_json::from_slice(&fs::read(&pending).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        val.get("sha256").and_then(|v| v.as_str()).map(String::from)
    } else {
        None
    };

    if let Some(app) = approval.filter(|s| !s.is_empty()) {
        if pending_digest.as_deref() != Some(app) {
            return Err("Approval must match the pending candidate digest".into());
        }
        publisher.promote(app, true)?;
    } else {
        let pending_stale = match pending_digest.as_deref() {
            None => true,
            Some(sha) => publisher.release(sha)?.policy.status()["stale"].as_bool() == Some(true),
        };
        if pending_stale {
            let current = publisher.current()?;
            if let Some(ref cur) = current {
                let mut parts: Vec<PathBuf> = fs::read_dir(&cur.directory)
                    .map_err(|e| e.to_string())?
                    .filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|p| {
                        p.file_name()
                            .and_then(|s| s.to_str())
                            .is_some_and(|n| n.starts_with("cursor-") && n.ends_with(".gz"))
                    })
                    .collect();
                parts.sort();
                if parts.len() > MAX_CURSOR_PARTS {
                    return Err("Publisher cursor state has too many parts".into());
                }
                let mut out =
                    File::create(cur.directory.join("github.json")).map_err(|e| e.to_string())?;
                for part in parts {
                    let f = File::open(&part).map_err(|e| e.to_string())?;
                    // Each part was written from at most CURSOR_PART_BYTES of state.
                    let mut dec = GzDecoder::new(f).take(CURSOR_PART_BYTES as u64 + 1);
                    let copied = io::copy(&mut dec, &mut out).map_err(|e| e.to_string())?;
                    if copied > CURSOR_PART_BYTES as u64 {
                        return Err("Publisher cursor part expands beyond its limit".into());
                    }
                }
            }
            let token = std::env::var("GITHUB_TOKEN").ok();
            let candidate = publisher.stage(collector, token.as_deref(), false)?;
            if let Some(ref cur) = current {
                let _ = fs::remove_file(cur.directory.join("github.json"));
            }
            if candidate["requires_review"].as_bool() != Some(true) {
                let sha = candidate["sha256"].as_str().unwrap_or("");
                publisher.promote(sha, false)?;
            }
        }
    }

    let current = publisher.current()?;
    let mut keep = HashSet::new();
    if let Some(ref cur) = current {
        keep.insert(cur.digest.clone());
        // The reviewed skill indicators ship on the same branch, with their own
        // signature context. A held candidate cannot advance the freshness date.
        let skills = publisher.skill_snapshot(&cur.policy)?;
        atomic_write(&directory.join("skills.json"), &skills).map_err(|e| e.to_string())?;
        fs::copy(
            cur.directory.join("policy.json"),
            directory.join("policy.json"),
        )
        .map_err(|e| e.to_string())?;
    }
    if pending.exists() {
        let val: Value = serde_json::from_slice(&fs::read(&pending).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?;
        // The digest becomes a path component; never join anything but a SHA-256.
        if let Some(digest) = val
            .get("sha256")
            .and_then(|v| v.as_str())
            .filter(|s| is_digest(s))
        {
            keep.insert(digest.to_string());
            println!("Pending review: {digest}");
            if let Ok(file) = File::open(
                directory
                    .join("candidates")
                    .join(digest)
                    .join("review.json"),
            ) {
                let mut review_text = String::new();
                if file.take(65_536).read_to_string(&mut review_text).is_ok() {
                    println!("{review_text}");
                }
            }
        }
    }

    let cand_dir = directory.join("candidates");
    if cand_dir.exists() {
        for entry in fs::read_dir(&cand_dir).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if !keep.contains(name) {
                let _ = fs::remove_dir_all(&path);
                continue;
            }
            let state = path.join("github.json");
            if state.exists() {
                let mut src = File::open(&state).map_err(|e| e.to_string())?;
                let mut buf = vec![0u8; CURSOR_PART_BYTES];
                let mut index = 0usize;
                loop {
                    let mut filled = 0usize;
                    while filled < buf.len() {
                        let n = src.read(&mut buf[filled..]).map_err(|e| e.to_string())?;
                        if n == 0 {
                            break;
                        }
                        filled += n;
                    }
                    if filled == 0 {
                        break;
                    }
                    let mut enc = GzBuilder::new()
                        .mtime(0)
                        .write(Vec::new(), Compression::default());
                    enc.write_all(&buf[..filled]).map_err(|e| e.to_string())?;
                    let compressed = enc.finish().map_err(|e| e.to_string())?;
                    fs::write(path.join(format!("cursor-{index:05}.gz")), compressed)
                        .map_err(|e| e.to_string())?;
                    index += 1;
                }
                let _ = fs::remove_file(&state);
            }
        }
    }

    let _ = fs::remove_dir_all(directory.join("ingest"));
    let _ = fs::remove_file(directory.join("publisher.lock"));
    Ok(())
}

pub fn cli_main() -> i32 {
    let res: Result<(), String> = (|| {
        let dir_str = std::env::var("FEED_DIRECTORY")
            .map_err(|_| "FEED_DIRECTORY is required".to_string())?;
        let raw_b64 = std::env::var("BOXCOP_FEED_SIGNING_KEY_BASE64")
            .map_err(|_| "BOXCOP_FEED_SIGNING_KEY_BASE64 is required".to_string())?;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(raw_b64.trim())
            .map_err(|e| e.to_string())?;
        let key_arr: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| "Invalid 32-byte signing key".to_string())?;
        let key = SigningKey::from_bytes(&key_arr);
        let pin = fs::read_to_string("desktop/macos/Resources/package-feed-public-key.txt")
            .map_err(|e| e.to_string())?;
        let pin_bytes = base64::engine::general_purpose::STANDARD
            .decode(pin.trim())
            .map_err(|e| e.to_string())?;
        if key.verifying_key().to_bytes().as_slice() != pin_bytes.as_slice() {
            return Err("Signing key does not match the bundled public key".into());
        }
        let approval = std::env::var("APPROVE_DIGEST").ok();
        update(
            Path::new(&dir_str),
            key,
            approval.as_deref(),
            &default_collector,
        )
    })();
    match res {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}
