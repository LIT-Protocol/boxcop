//! Durable feed publisher: stage, inspect, promote; serve only verified releases.
//!
//! One mounted state directory and one pinned signing identity per deployment.
//! Snapshots and ingestion cursors commit together through an atomic release pointer.

use crate::package_feed::{collect, CollectOptions, LiveFetcher};
use base64::Engine as _;
use boxcop_engine::fs_util::{
    atomic_write, flock_exclusive, flock_unlock, parse_timestamp, private_directory,
};
use boxcop_engine::http_util::{read_http_request, wake_loopback, write_http_response};
use boxcop_engine::json_util::canonical;
use boxcop_engine::package_intelligence::{
    build_payload, sign, verify, DispositionKind, EcosystemKind, Policy, PolicyRecord, Selector,
    SourceKind, MAX_BYTES,
};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{BufReader, Read};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const REQUIRED_SOURCES: &[&str] = &["github", "openssf", "datadog-npm", "datadog-PyPI"];

pub type CollectorFn = dyn Fn(&Path, Option<&str>, bool, &Path) -> Result<(Vec<Value>, Value, Value), String>
    + Send
    + Sync;

pub fn default_collector(
    state_dir: &Path,
    token: Option<&str>,
    full_github_refresh: bool,
    checkpoint_dir: &Path,
) -> Result<(Vec<Value>, Value, Value), String> {
    let empty = HashSet::new();
    collect(CollectOptions {
        state_dir,
        openssf_dir: None,
        reviewed_ids: &empty,
        fetcher: &LiveFetcher,
        token,
        full_github_refresh,
        checkpoint_dir: Some(checkpoint_dir),
    })
}

fn unix_now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

type RecordKey<'a> = (SourceKind, &'a str, EcosystemKind, &'a str);

fn active_records(
    policy: &Policy,
    disposition: DispositionKind,
) -> HashMap<RecordKey<'_>, &PolicyRecord> {
    let mut map = HashMap::new();
    for row in policy.records() {
        let withdrawn = row
            .withdrawn
            .as_deref()
            .map(|s| !s.is_empty())
            .unwrap_or(false);
        if row.disposition == disposition && !withdrawn {
            let key = (
                row.source,
                row.id.as_ref(),
                row.ecosystem,
                row.name.as_ref(),
            );
            map.insert(key, row);
        }
    }
    map
}

pub fn active_blocks(policy: &Policy) -> HashMap<RecordKey<'_>, &PolicyRecord> {
    active_records(policy, DispositionKind::Block)
}

/// Returns (old count, added, removed, changed) for one disposition tier.
fn tier_delta(
    previous: Option<&Policy>,
    candidate: &Policy,
    disposition: DispositionKind,
) -> (usize, usize, usize, usize) {
    let old = previous
        .map(|p| active_records(p, disposition))
        .unwrap_or_default();
    let new = active_records(candidate, disposition);
    let added = new.keys().filter(|k| !old.contains_key(*k)).count();
    let removed = old.keys().filter(|k| !new.contains_key(*k)).count();
    let changed = old
        .iter()
        .filter(|(k, row)| new.get(*k).is_some_and(|n| n.selectors != row.selectors))
        .count();
    (old.len(), added, removed, changed)
}

pub fn review_changes(previous: Option<&Policy>, candidate: &Policy) -> Value {
    let old = previous.map(active_blocks).unwrap_or_default();
    let new = active_blocks(candidate);

    let old_keys: HashSet<_> = old.keys().copied().collect();
    let new_keys: HashSet<_> = new.keys().copied().collect();
    let added: HashSet<_> = new_keys.difference(&old_keys).copied().collect();
    let removed: HashSet<_> = old_keys.difference(&new_keys).copied().collect();
    let changed: HashSet<_> = old_keys
        .intersection(&new_keys)
        .filter(|k| old[*k].selectors != new[*k].selectors)
        .copied()
        .collect();
    // Reported-tier (`review`) records also refuse installs on clients, so a spike
    // or collapse there needs the same approval as one in the confirmed tier.
    let (old_reported, reported_added, reported_removed, reported_changed) =
        tier_delta(previous, candidate, DispositionKind::Review);

    let mut broad_count = 0usize;
    for key in added.union(&changed) {
        let is_broad = new[key].selectors.as_slice().iter().any(|s| {
            matches!(
                s,
                Selector::All
                    | Selector::Interval {
                        introduced: None,
                        end: None,
                        ..
                    }
            )
        });
        if is_broad {
            broad_count += 1;
        }
    }

    let mut reasons: Vec<String> = Vec::new();
    if previous.is_none() {
        reasons.push("Initial baseline requires review".to_string());
    } else if (added.len() + changed.len()) as f64 > (100.0f64).max((old.len() as f64) * 0.20) {
        reasons.push("Large increase or change in blocking records".to_string());
    }
    if previous.is_some() && (removed.len() as f64) > (25.0f64).max((old.len() as f64) * 0.10) {
        reasons.push("Large removal of blocking records".to_string());
    }
    if broad_count > 25 {
        reasons.push("Many new package-wide blocks".to_string());
    }
    if previous.is_some() {
        if (reported_added + reported_changed) as f64 > (100.0f64).max((old_reported as f64) * 0.20)
        {
            reasons.push("Large increase or change in reported records".to_string());
        }
        if (reported_removed as f64) > (25.0f64).max((old_reported as f64) * 0.10) {
            reasons.push("Large removal of reported records".to_string());
        }
    }
    for source in [SourceKind::Github, SourceKind::Openssf, SourceKind::Datadog] {
        let before = previous
            .map(|p| p.records().iter().filter(|r| r.source == source).count())
            .unwrap_or(0);
        let after = candidate
            .records()
            .iter()
            .filter(|r| r.source == source)
            .count();
        if before > 0 && (after as f64) < (before as f64) * 0.8 {
            reasons.push(format!(
                "Source record count collapsed: {}",
                source.as_str()
            ));
        }
    }
    json!({
        "added": added.len(),
        "removed": removed.len(),
        "changed": changed.len(),
        "new_package_wide": broad_count,
        "reported_added": reported_added,
        "reported_removed": reported_removed,
        "reported_changed": reported_changed,
        "requires_review": !reasons.is_empty(),
        "reasons": reasons,
    })
}

#[derive(Clone)]
pub struct Release {
    pub digest: String,
    pub directory: PathBuf,
    pub data: Vec<u8>,
    pub policy: Policy,
}

pub struct Publisher {
    pub directory: PathBuf,
    key: SigningKey,
    pub public: [u8; 32],
    state: Mutex<PublisherState>,
    update_lock: Mutex<()>,
}

struct PublisherState {
    error: Option<String>,
    cached: Option<Release>,
}

impl Publisher {
    pub(crate) fn skill_snapshot(&self, policy: &Policy) -> Result<Vec<u8>, String> {
        let issued_at = parse_timestamp(policy.generated_at())?.timestamp();
        boxcop_engine::skill_feed::sign_bundled(issued_at, &self.key)
    }

    pub fn open(directory: impl AsRef<Path>, key: SigningKey) -> Result<Self, String> {
        let dir = directory.as_ref().to_path_buf();
        private_directory(&dir).map_err(|e| e.to_string())?;
        let public = key.verifying_key().to_bytes();
        let publisher = Self {
            directory: dir,
            key,
            public,
            state: Mutex::new(PublisherState {
                error: None,
                cached: None,
            }),
            update_lock: Mutex::new(()),
        };
        // Invalid durable state must not silently become a new baseline.
        let _ = publisher.current()?;
        Ok(publisher)
    }

    fn with_exclusive<T, F: FnOnce() -> Result<T, String>>(&self, f: F) -> Result<T, String> {
        let _guard = self.update_lock.lock().unwrap_or_else(|e| e.into_inner());
        let lock_path = self.directory.join("publisher.lock");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&lock_path)
            .map_err(|e| e.to_string())?;
        flock_exclusive(&file, false).map_err(|e| e.to_string())?;
        let result = f();
        flock_unlock(&file);
        result
    }

    pub fn current(&self) -> Result<Option<Release>, String> {
        let pointer = self.directory.join("current.json");
        if !pointer.exists() {
            return Ok(None);
        }
        let raw = fs::read(&pointer).map_err(|e| e.to_string())?;
        let val: Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
        let digest = val
            .get("sha256")
            .and_then(|v| v.as_str())
            .ok_or("Invalid current pointer")?;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if st.cached.as_ref().map(|c| c.digest.as_str()) != Some(digest) {
            st.cached = Some(self.release(digest)?);
        }
        Ok(st.cached.clone())
    }

    pub fn release(&self, digest: &str) -> Result<Release, String> {
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err("Invalid candidate digest".into());
        }
        let dir = self.directory.join("candidates").join(digest);
        let mut file = fs::File::open(dir.join("policy.json")).map_err(|e| e.to_string())?;
        let mut data = Vec::new();
        file.by_ref()
            .take((MAX_BYTES + 1) as u64)
            .read_to_end(&mut data)
            .map_err(|e| e.to_string())?;
        let mut hasher = Sha256::new();
        hasher.update(&data);
        if hex::encode(hasher.finalize()) != digest {
            return Err("Candidate digest mismatch".into());
        }
        let policy = verify(&data, &self.public)?;
        Ok(Release {
            digest: digest.to_string(),
            directory: dir,
            data,
            policy,
        })
    }

    pub fn stage(
        &self,
        collector: &CollectorFn,
        token: Option<&str>,
        full_flag: bool,
    ) -> Result<Value, String> {
        self.with_exclusive(|| {
            let current = self.current()?;
            let previous = current.as_ref().map(|c| &c.policy);
            let source_state = current
                .as_ref()
                .map(|c| c.directory.clone())
                .unwrap_or_else(|| self.directory.join("initial-source-state"));
            let last_full = if current.is_some() {
                let raw =
                    fs::read(source_state.join("publisher.json")).map_err(|e| e.to_string())?;
                let val: Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
                val.get("last_full").and_then(|v| v.as_f64()).unwrap_or(0.0)
            } else {
                0.0
            };
            let full = full_flag || (unix_now() - last_full > 7.0 * 86_400.0);
            let (records, sources, github) =
                collector(&source_state, token, full, &self.directory.join("ingest"))?;
            let src_obj = sources
                .as_object()
                .ok_or_else(|| "Required source is missing".to_string())?;
            let actual_keys: HashSet<&str> = src_obj.keys().map(|s| s.as_str()).collect();
            let expected_keys: HashSet<&str> = REQUIRED_SOURCES.iter().copied().collect();
            if actual_keys != expected_keys {
                return Err("Required source is missing".into());
            }
            let now_ts = unix_now();
            for source in src_obj.values() {
                let fetched_str = source
                    .get("fetched_at")
                    .and_then(|v| v.as_str())
                    .ok_or("Missing fetched_at")?;
                let dt = parse_timestamp(fetched_str)?;
                let age = now_ts - (dt.timestamp() as f64);
                if !(-300.0..86_400.0).contains(&age) {
                    return Err("Source timestamp is stale or in the future".into());
                }
            }
            let sequence = previous.map(|p| p.sequence()).unwrap_or(0) + 1;
            let payload = build_payload(records, sequence, sources, None)?;
            let data = sign(&payload, &self.key)?;
            let policy = verify(&data, &self.public)?;
            let review = review_changes(previous, &policy);
            let mut hasher = Sha256::new();
            hasher.update(&data);
            let digest = hex::encode(hasher.finalize());
            let dir = self.directory.join("candidates").join(&digest);
            atomic_write(&dir.join("github.json"), &canonical(&github)?)
                .map_err(|e| e.to_string())?;
            atomic_write(
                &dir.join("publisher.json"),
                &canonical(&json!({"last_full": if full { unix_now() } else { last_full }}))?,
            )
            .map_err(|e| e.to_string())?;
            atomic_write(&dir.join("review.json"), &canonical(&review)?)
                .map_err(|e| e.to_string())?;
            atomic_write(&dir.join("policy.json"), &data).map_err(|e| e.to_string())?;
            if review["requires_review"].as_bool() == Some(true) {
                atomic_write(
                    &self.directory.join("pending.json"),
                    &canonical(&json!({"sha256": digest}))?,
                )
                .map_err(|e| e.to_string())?;
            }
            self.prune()?;
            let mut out = review.as_object().cloned().unwrap_or_default();
            out.insert("sha256".to_string(), Value::String(digest));
            out.insert("sequence".to_string(), json!(sequence));
            Ok(Value::Object(out))
        })
    }

    pub fn prune(&self) -> Result<(), String> {
        let mut protected = HashSet::new();
        for name in ["current.json", "pending.json"] {
            let path = self.directory.join(name);
            if path.exists() {
                let val: Value =
                    serde_json::from_slice(&fs::read(&path).map_err(|e| e.to_string())?)
                        .map_err(|e| e.to_string())?;
                if let Some(sha) = val.get("sha256").and_then(|v| v.as_str()) {
                    protected.insert(sha.to_string());
                }
            }
        }
        let cand_root = self.directory.join("candidates");
        if !cand_root.exists() {
            return Ok(());
        }
        let mut candidates: Vec<(SystemTime, PathBuf)> = Vec::new();
        for entry in fs::read_dir(&cand_root).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            let path = entry.path();
            let mtime = fs::metadata(&path)
                .and_then(|m| m.modified())
                .unwrap_or(UNIX_EPOCH);
            candidates.push((mtime, path));
        }
        candidates.sort_by_key(|a| std::cmp::Reverse(a.0));
        for (_, dir) in candidates.into_iter().skip(8) {
            let name = dir.file_name().and_then(|s| s.to_str()).unwrap_or("");
            let is_link = fs::symlink_metadata(&dir)
                .map(|m| m.file_type().is_symlink())
                .unwrap_or(true);
            if !protected.contains(name) && !is_link {
                let _ = fs::remove_dir_all(&dir);
            }
        }
        Ok(())
    }

    pub fn promote(&self, digest: &str, approved: bool) -> Result<Value, String> {
        self.with_exclusive(|| {
            let release = self.release(digest)?;
            let current = self.current()?;
            let sequence = current.as_ref().map(|c| c.policy.sequence()).unwrap_or(0);
            let rel_seq = release.policy.sequence();
            if rel_seq != sequence + 1 {
                return Err(
                    "Candidate must immediately follow current sequence; restage it".into(),
                );
            }
            if release.policy.status()["stale"].as_bool() == Some(true) {
                return Err("Candidate is stale; restage it".into());
            }
            let review = review_changes(current.as_ref().map(|c| &c.policy), &release.policy);
            if review["requires_review"].as_bool() == Some(true) && !approved {
                return Err("Candidate requires explicit digest approval".into());
            }
            atomic_write(
                &self.directory.join("current.json"),
                &canonical(&json!({"sha256": digest}))?,
            )
            .map_err(|e| e.to_string())?;
            let _ = fs::remove_file(self.directory.join("pending.json"));
            self.state.lock().unwrap_or_else(|e| e.into_inner()).error = None;
            atomic_write(
                &self.directory.join("status.json"),
                &canonical(&json!({"last_success": unix_now(), "error": Value::Null}))?,
            )
            .map_err(|e| e.to_string())?;
            Ok(release.policy.status())
        })
    }

    pub fn cycle_with(&self, collector: &CollectorFn) -> Result<Value, String> {
        let step: Result<(), String> = (|| {
            let pending = self.directory.join("pending.json");
            if pending.exists() {
                let val: Value =
                    serde_json::from_slice(&fs::read(&pending).map_err(|e| e.to_string())?)
                        .map_err(|e| e.to_string())?;
                let sha = val["sha256"].as_str().unwrap_or("");
                let cand = self.release(sha)?;
                if cand.policy.status()["stale"].as_bool() != Some(true) {
                    self.state.lock().unwrap_or_else(|e| e.into_inner()).error =
                        Some(format!("Candidate held for review: {}", cand.digest));
                    return Ok(());
                }
            }
            let token = std::env::var("GITHUB_TOKEN").ok();
            let candidate = self.stage(collector, token.as_deref(), false)?;
            let sha = candidate["sha256"].as_str().unwrap_or("");
            if candidate["requires_review"].as_bool() == Some(true) {
                self.state.lock().unwrap_or_else(|e| e.into_inner()).error =
                    Some(format!("Candidate held for review: {sha}"));
            } else {
                self.promote(sha, false)?;
            }
            Ok(())
        })();
        if let Err(err) = step {
            let msg = format!("Publisher update failed: {err}");
            self.state.lock().unwrap_or_else(|e| e.into_inner()).error = Some(msg);
        }
        let err_copy = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .error
            .clone();
        if let Some(err_str) = err_copy {
            let _ = atomic_write(
                &self.directory.join("status.json"),
                &canonical(&json!({"last_failure": unix_now(), "error": err_str}))?,
            );
        }
        self.status()
    }

    pub fn cycle(&self) -> Result<Value, String> {
        self.cycle_with(&default_collector)
    }

    pub fn status(&self) -> Result<Value, String> {
        let current = self.current()?;
        let status_path = self.directory.join("status.json");
        let persisted: Value = if status_path.exists() {
            serde_json::from_slice(&fs::read(&status_path).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?
        } else {
            json!({})
        };
        let err = self
            .state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .error
            .clone()
            .map(Value::String)
            .or_else(|| persisted.get("error").cloned())
            .unwrap_or(Value::Null);
        let mut out = if let Some(ref cur) = current {
            cur.policy.status().as_object().cloned().unwrap_or_default()
        } else {
            let mut m = serde_json::Map::new();
            m.insert("stale".to_string(), json!(true));
            m
        };
        out.insert("available".to_string(), json!(current.is_some()));
        out.insert("error".to_string(), err);
        Ok(Value::Object(out))
    }
}

pub struct PublisherServer {
    pub port: u16,
    stop: Arc<AtomicBool>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl PublisherServer {
    pub fn start(publisher: Arc<Publisher>, host: &str, port: u16) -> std::io::Result<Self> {
        let listener = TcpListener::bind((host, port))?;
        let bound_port = listener.local_addr()?.port();
        listener.set_nonblocking(false)?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = stop.clone();
        let handle = thread::Builder::new()
            .name("boxcop-publisher-http".to_string())
            .spawn(move || {
                for stream in listener.incoming() {
                    if stop_flag.load(Ordering::SeqCst) {
                        break;
                    }
                    let Ok(stream) = stream else { continue };
                    let pub_ref = publisher.clone();
                    thread::spawn(move || {
                        handle_http(stream, &pub_ref);
                    });
                }
            })?;
        Ok(Self {
            port: bound_port,
            stop,
            handle: Mutex::new(Some(handle)),
        })
    }

    pub fn shutdown(&self) {
        self.stop.store(true, Ordering::SeqCst);
        wake_loopback(self.port);
        if let Some(h) = self.handle.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = h.join();
        }
    }
}

impl Drop for PublisherServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn handle_http(mut stream: TcpStream, publisher: &Publisher) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    let Ok(Some(req)) = read_http_request(&mut reader) else {
        return;
    };
    if req.method != "GET" {
        let body = b"Method not implemented";
        let _ = write_http_response(
            &mut stream,
            501,
            Some("Not Implemented"),
            &[
                ("Content-Type", "text/plain"),
                ("Cache-Control", "no-store"),
                ("X-Content-Type-Options", "nosniff"),
            ],
            Some(body),
        );
        return;
    }
    let (status, reason, data): (u16, &str, Vec<u8>) = match req.target.as_str() {
        "/v1/policy.json" => match publisher.current() {
            Ok(Some(cur)) => (200, "OK", cur.data),
            _ => (
                503,
                "Service Unavailable",
                canonical(&json!({"error": "No approved baseline"})).unwrap_or_default(),
            ),
        },
        "/healthz" | "/readyz" => match publisher.status() {
            Ok(val) => {
                let ok = req.target == "/healthz"
                    || (val["available"].as_bool() == Some(true)
                        && val["stale"].as_bool() != Some(true));
                let data = canonical(&val).unwrap_or_default();
                if ok {
                    (200, "OK", data)
                } else {
                    (503, "Service Unavailable", data)
                }
            }
            Err(_) => (503, "Service Unavailable", b"{}".to_vec()),
        },
        _ => (404, "Not Found", b"{}".to_vec()),
    };
    let _ = write_http_response(
        &mut stream,
        status,
        Some(reason),
        &[
            ("Content-Type", "application/json"),
            ("Cache-Control", "no-store"),
            ("X-Content-Type-Options", "nosniff"),
        ],
        Some(&data),
    );
}

pub fn cli_main(args: &[String]) -> i32 {
    let mut state_dir = PathBuf::from("/data");
    let mut private_key_path: Option<PathBuf> = None;
    let mut command: Option<String> = None;
    let mut full = false;
    let mut sha256: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--state-dir" if i + 1 < args.len() => {
                state_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--private-key" if i + 1 < args.len() => {
                private_key_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "stage" | "promote" | "serve" if command.is_none() => {
                command = Some(args[i].clone());
                i += 1;
            }
            "--full" => {
                full = true;
                i += 1;
            }
            "--sha256" if i + 1 < args.len() => {
                sha256 = Some(args[i + 1].clone());
                i += 2;
            }
            other => {
                eprintln!("Unknown argument: {other}");
                return 2;
            }
        }
    }

    let Some(cmd) = command else {
        eprintln!("Usage: boxcop-package-publisher [--state-dir DIR] [--private-key FILE] <stage|promote|serve>");
        return 2;
    };

    let raw_bytes = match private_key_path {
        Some(p) => match fs::read(&p) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("Could not read private key: {e}");
                return 1;
            }
        },
        None => {
            let Ok(b64) = std::env::var("BOXCOP_FEED_SIGNING_KEY_BASE64") else {
                eprintln!("BOXCOP_FEED_SIGNING_KEY_BASE64 is required");
                return 1;
            };
            match base64::engine::general_purpose::STANDARD.decode(b64.trim()) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("Invalid base64 signing key: {e}");
                    return 1;
                }
            }
        }
    };
    if raw_bytes.len() != 32 {
        eprintln!("Invalid 32-byte signing key");
        return 1;
    }
    let Ok(key_arr) = <[u8; 32]>::try_from(raw_bytes.as_slice()) else {
        eprintln!("Invalid 32-byte signing key");
        return 1;
    };
    let publisher = match Publisher::open(&state_dir, SigningKey::from_bytes(&key_arr)) {
        Ok(p) => Arc::new(p),
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };

    match cmd.as_str() {
        "stage" => {
            let token = std::env::var("GITHUB_TOKEN").ok();
            match publisher.stage(&default_collector, token.as_deref(), full) {
                Ok(v) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&v).unwrap_or_else(|_| v.to_string())
                    );
                    0
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        "promote" => {
            let Some(digest) = sha256 else {
                eprintln!("--sha256 is required for promote");
                return 2;
            };
            match publisher.promote(&digest, true) {
                Ok(v) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&v).unwrap_or_else(|_| v.to_string())
                    );
                    0
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        "serve" => {
            let interval: u64 = std::env::var("BOXCOP_FEED_INTERVAL_SECONDS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(10 * 60);
            if interval < 60 {
                eprintln!("Update interval must be at least 60 seconds");
                return 2;
            }
            let host =
                std::env::var("BOXCOP_FEED_BIND_HOST").unwrap_or_else(|_| "127.0.0.1".to_string());
            let port: u16 = std::env::var("PORT")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(8080);
            let bg_pub = publisher.clone();
            thread::spawn(move || loop {
                if let Ok(st) = bg_pub.cycle() {
                    println!("{}", serde_json::to_string(&st).unwrap_or_default());
                }
                thread::sleep(Duration::from_secs(interval));
            });
            let listener = match TcpListener::bind((host.as_str(), port)) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("Failed to bind {host}:{port}: {e}");
                    return 1;
                }
            };
            for stream in listener.incoming().flatten() {
                let pub_ref = publisher.clone();
                thread::spawn(move || handle_http(stream, &pub_ref));
            }
            0
        }
        _ => 2,
    }
}
