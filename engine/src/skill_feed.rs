//! A small, separately signed list published alongside the package snapshot.
//! Only whole-file SHA-256 matches can authorize automatic quarantine. Source
//! metadata comes from untrusted, sometimes stale lockfiles and is advisory.
use crate::fs_util::{atomic_write, flock_exclusive, open_lock_file, open_readonly_nofollow};
use crate::package_channel::bundled_channel;
use crate::package_transport::download_bytes;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::Utc;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io::Read;
use std::path::Path;
use url::Url;

const CONTEXT: &[u8] = b"boxcop.skill-policy.v1\0";
const MAX_BYTES: usize = 1024 * 1024;
const DAY: i64 = 86_400;
const BUNDLED: &str = include_str!("../assets/package-intelligence/reviewed-skills.json");

#[derive(Serialize, Deserialize, PartialEq, Eq, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub(crate) struct Indicators {
    pub revision: u64,
    pub sha256: BTreeSet<String>,
    pub hosts: BTreeSet<String>,
    pub github: BTreeSet<String>,
}

pub(crate) fn digest_valid(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

impl Indicators {
    pub(crate) fn bundled() -> Self {
        serde_json::from_str(BUNDLED).expect("valid reviewed skill indicators")
    }

    fn validate(&self) -> Result<(), String> {
        let valid_part = |part: &str| {
            !part.is_empty()
                && part.len() <= 100
                && part != "."
                && part != ".."
                && part
                    .bytes()
                    .all(|c| matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
        };
        if self.revision == 0
            || self.sha256.iter().any(|s| !digest_valid(s))
            || self.github.iter().any(|s| {
                !s.split_once('/')
                    .is_some_and(|(a, b)| valid_part(a) && valid_part(b))
            })
            || self.hosts.iter().any(|s| {
                s.len() > 253
                    || !s.contains('.')
                    || !s
                        .split('.')
                        .all(|x| valid_part(x) && x.len() <= 63 && !x.contains('_'))
            })
        {
            return Err("Invalid skill indicators".into());
        }
        Ok(())
    }

    /// A name alone, a suffix like "-kit", or another tenant on a shared host
    /// never identifies a source. Never fetch a URL supplied by a skill.
    pub(crate) fn matches_source(&self, value: &str) -> bool {
        if value.len() > 2048 {
            return false;
        }
        let lower = value.to_ascii_lowercase();
        if self.github.contains(&lower) || self.hosts.contains(&lower) {
            return true;
        }
        let Ok(url) = Url::parse(value) else {
            return false;
        };
        if !matches!(url.scheme(), "https" | "http") {
            return false;
        }
        match url.host_str() {
            Some("github.com") => {
                let Some(mut parts) = url.path_segments() else {
                    return false;
                };
                let (Some(owner), Some(repo)) = (parts.next(), parts.next()) else {
                    return false;
                };
                let slug = format!("{owner}/{repo}").to_ascii_lowercase();
                self.github
                    .contains(slug.strip_suffix(".git").unwrap_or(&slug))
            }
            Some(host) => self.hosts.contains(host.trim_end_matches('.')),
            None => false,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub issued_at: i64,
    pub(crate) rules: Indicators,
}

impl Snapshot {
    pub(crate) fn stale(&self) -> bool {
        Utc::now().timestamp().saturating_sub(self.issued_at) > DAY
    }

    fn succeeds(&self, previous: &Self) -> bool {
        self.issued_at >= previous.issued_at
            && (self.rules.revision > previous.rules.revision || self.rules == previous.rules)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    payload: String,
    signature: String,
}

fn sign(snapshot: &Snapshot, key: &SigningKey) -> Result<Vec<u8>, String> {
    snapshot.rules.validate()?;
    let bytes = serde_json::to_vec(snapshot).map_err(|e| e.to_string())?;
    let signature = key.sign(&[CONTEXT, &bytes].concat());
    let data = serde_json::to_vec(&Envelope {
        payload: STANDARD.encode(bytes),
        signature: STANDARD.encode(signature.to_bytes()),
    })
    .map_err(|e| e.to_string())?;
    verify(&data, &key.verifying_key().to_bytes())?;
    Ok(data)
}

pub fn sign_bundled(issued_at: i64, key: &SigningKey) -> Result<Vec<u8>, String> {
    sign(
        &Snapshot {
            issued_at,
            rules: Indicators::bundled(),
        },
        key,
    )
}

pub fn verify(bytes: &[u8], public: &[u8; 32]) -> Result<Snapshot, String> {
    const INVALID: &str = "Invalid signed skill feed";
    if bytes.len() > MAX_BYTES {
        return Err(INVALID.into());
    }
    let envelope: Envelope = serde_json::from_slice(bytes).map_err(|_| INVALID)?;
    let payload = STANDARD.decode(envelope.payload).map_err(|_| INVALID)?;
    let signature = STANDARD.decode(envelope.signature).map_err(|_| INVALID)?;
    let signature = Signature::from_slice(&signature).map_err(|_| INVALID)?;
    VerifyingKey::from_bytes(public)
        .map_err(|_| INVALID)?
        .verify_strict(&[CONTEXT, &payload].concat(), &signature)
        .map_err(|_| INVALID)?;
    let snapshot: Snapshot = serde_json::from_slice(&payload).map_err(|_| INVALID)?;
    snapshot.rules.validate()?;
    if snapshot.issued_at <= 0 || snapshot.issued_at > Utc::now().timestamp() + 300 {
        return Err(INVALID.into());
    }
    Ok(snapshot)
}

// Use only the release-provisioned HTTPS channel and key. An on-disk
// package cache, project setting or lockfile cannot supply the trust pin.
fn channel() -> Option<(Url, [u8; 32])> {
    let config = bundled_channel().ok()??;
    let base = Url::parse(config.get("url")?.as_str()?).ok()?;
    if !base.path().ends_with("/policy.json") {
        return None;
    }
    let key = STANDARD
        .decode(config.get("public_key")?.as_str()?)
        .ok()?
        .try_into()
        .ok()?;
    Some((base.join("skills.json").ok()?, key))
}

fn load(dir: &Path, key: Option<&[u8; 32]>) -> Snapshot {
    let seed = Snapshot {
        issued_at: 0,
        rules: Indicators::bundled(),
    };
    let cached = key.and_then(|public| {
        let file = open_readonly_nofollow(&dir.join("skills.json")).ok()?;
        if !file.metadata().ok()?.is_file() {
            return None;
        }
        let mut bytes = Vec::new();
        file.take(MAX_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        verify(&bytes, public).ok()
    });
    cached.filter(|s| s.succeeds(&seed)).unwrap_or(seed)
}

pub(crate) fn current(dir: &Path) -> Snapshot {
    load(dir, channel().as_ref().map(|(_, key)| key))
}

fn install(dir: &Path, bytes: &[u8], key: &[u8; 32]) -> Result<bool, String> {
    let snapshot = verify(bytes, key)?;
    let lock = open_lock_file(&dir.join("update.lock")).map_err(|e| e.to_string())?;
    flock_exclusive(&lock, true).map_err(|e| e.to_string())?;
    let previous = load(dir, Some(key));
    if snapshot.stale() || !snapshot.succeeds(&previous) {
        return Err("Skill feed is stale, rolled back or inconsistent".into());
    }
    let changed = snapshot.rules != previous.rules;
    if changed || snapshot.issued_at != previous.issued_at {
        atomic_write(&dir.join("skills.json"), bytes).map_err(|e| e.to_string())?;
    }
    Ok(changed)
}

pub(crate) fn refresh(dir: &Path) -> Result<bool, String> {
    let (url, public) = channel().ok_or("Skill feed unavailable")?;
    let bytes = download_bytes(url.as_str(), MAX_BYTES)?;
    install(dir, &bytes, &public)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::SysRng, TryRng};

    fn test_key() -> SigningKey {
        let mut seed = [0u8; 32];
        SysRng.try_fill_bytes(&mut seed).unwrap();
        SigningKey::from_bytes(&seed)
    }

    #[test]
    fn indicators_are_precise_and_cover_both_waves() {
        let mut rules = Indicators::bundled();
        rules.validate().unwrap();
        assert_eq!(
            (rules.sha256.len(), rules.hosts.len(), rules.github.len()),
            (4, 33, 349)
        );
        rules.hosts.insert("listed.test".into());
        for source in [
            "vercel-react-kit.surge.sh",
            "https://listed.test/a.zip",
            "rupert863/security-auth-kit",
            "https://github.com/Rupert863/security-auth-kit.git",
            "https://github.com/rupert863/security-auth-kit/tree/main/skills",
        ] {
            assert!(rules.matches_source(source), "{source}");
        }
        for source in [
            "github/spec-kit",
            "vercel-react-best-practices",
            "https://github.com/vercel-labs/agent-skills",
            "https://github.com/rupert863/security-auth-kit-fork",
            "https://mirror.test/rupert863/security-auth-kit",
            "https://listed.test.invalid",
            "https://listed.test@other.test",
            "https://unrelated.test",
        ] {
            assert!(!rules.matches_source(source), "{source}");
        }
    }

    #[test]
    fn only_fresh_signed_monotonic_updates_replace_the_cache() {
        let now = Utc::now().timestamp();
        let dir = tempfile::tempdir().unwrap();
        let key = test_key();
        let pin = key.verifying_key().to_bytes();
        let mut s = Snapshot {
            issued_at: now - 60,
            rules: Indicators::bundled(),
        };
        let seed = sign(&s, &key).unwrap();
        let update = |data: &[u8]| install(dir.path(), data, &pin);
        assert!(!update(&seed).unwrap());
        assert!(verify(&seed, &test_key().verifying_key().to_bytes()).is_err());
        let mut unsigned: Envelope = serde_json::from_slice(&seed).unwrap();
        unsigned.payload = STANDARD.encode(b"{}");
        assert!(update(&serde_json::to_vec(&unsigned).unwrap()).is_err());
        s.rules.sha256.insert("a".repeat(64));
        assert!(update(&sign(&s, &key).unwrap()).is_err()); // same revision, changed rules
        s.rules.revision += 1;
        let good = sign(&s, &key).unwrap();
        assert!(update(&good).unwrap());
        assert!(!update(&good).unwrap());
        assert!(update(&seed).is_err());
        s.issued_at -= 1;
        assert!(update(&sign(&s, &key).unwrap()).is_err());
        s.issued_at = now + 900;
        assert!(sign(&s, &key).is_err());
        assert_eq!(load(dir.path(), Some(&pin)).rules, s.rules);
        assert_eq!(load(dir.path(), None).rules, Indicators::bundled());
        let stale = sign_bundled(now - DAY - 60, &key).unwrap();
        assert!(install(tempfile::tempdir().unwrap().path(), &stale, &pin).is_err());
        std::fs::write(dir.path().join("skills.json"), b"bad data").unwrap();
        assert_eq!(load(dir.path(), Some(&pin)).issued_at, 0);
        assert!(update(&good).unwrap());
    }
}
