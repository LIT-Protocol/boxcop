//! Shared optional verified policy for command/inventory consumers.

use crate::fs_util::home_dir;
use crate::package_intelligence::{verify, Policy, MAX_BYTES};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex};

pub fn state_directory() -> PathBuf {
    home_dir().join("Library/Application Support/BoxCop/package-protection")
}

#[derive(PartialEq, Eq)]
struct CacheIdentity {
    policy_path: PathBuf,
    policy_ino: u64,
    policy_mtime_ns: i128,
    policy_size: u64,
    key_path: PathBuf,
    key_ino: u64,
    key_mtime_ns: i128,
    key_size: u64,
}

type CachedPolicy = Option<(CacheIdentity, Arc<Policy>)>;

static CACHE: LazyLock<Mutex<CachedPolicy>> = LazyLock::new(|| Mutex::new(None));

pub fn local_policy() -> Option<Arc<Policy>> {
    let dir = state_directory();
    let policy_path = dir.join("policy.json");
    let key_path = dir.join("public.key");
    let p_meta = fs::metadata(&policy_path).ok()?;
    let k_meta = fs::metadata(&key_path).ok()?;
    let identity = CacheIdentity {
        policy_path: policy_path.clone(),
        policy_ino: p_meta.ino(),
        policy_mtime_ns: i128::from(p_meta.mtime()) * 1_000_000_000
            + i128::from(p_meta.mtime_nsec()),
        policy_size: p_meta.len(),
        key_path: key_path.clone(),
        key_ino: k_meta.ino(),
        key_mtime_ns: i128::from(k_meta.mtime()) * 1_000_000_000 + i128::from(k_meta.mtime_nsec()),
        key_size: k_meta.len(),
    };
    let mut guard = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((ref cached_id, ref policy)) = *guard {
        if *cached_id == identity {
            return Some(Arc::clone(policy));
        }
    }
    if p_meta.len() as usize > MAX_BYTES {
        return None;
    }
    let data = fs::read(&policy_path).ok()?;
    let key = fs::read(&key_path).ok()?;
    let policy = Arc::new(verify(&data, &key).ok()?);
    *guard = Some((identity, Arc::clone(&policy)));
    Some(policy)
}

pub fn clear_cache() {
    *CACHE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}
