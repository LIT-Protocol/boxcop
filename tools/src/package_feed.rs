//! Publisher-side metadata ingestion and signing. Never downloads package code.

use boxcop_engine::fs_util::{
    atomic_write, create_private_new, format_iso_utc_secs, now_iso_utc, parse_timestamp,
};
use boxcop_engine::json_util::canonical;
use boxcop_engine::package_channel::bootstrap;
use boxcop_engine::package_intelligence::{
    build_payload, datadog_records_excluding, github_records, osv_records, reviewed_github_records,
    sign, source_info, Policy, PolicyStore, MAX_BYTES, REVIEWED_MALWARE_JSON,
};
use boxcop_engine::package_transport::{download, DownloadResponse};
use chrono::Utc;
use ed25519_dalek::SigningKey;
use rand::{rngs::SysRng, TryRng};
use regex::Regex;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{Cursor, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;
use zip::ZipArchive;

static FRAC_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"T\d{2}:\d{2}:\d{2}\.(\d+)").unwrap());
static MAL_ID_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^MAL-[0-9]{4}-[0-9]+$").unwrap());
static LINK_ITEM_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"<([^>]+)>([^,]*)"#).unwrap());

pub trait FeedFetcher: Send + Sync {
    fn fetch(
        &self,
        url: &str,
        token: Option<&str>,
        limit: usize,
        params: &[(&str, &str)],
    ) -> Result<DownloadResponse, String>;
}

pub struct LiveFetcher;
impl FeedFetcher for LiveFetcher {
    fn fetch(
        &self,
        url: &str,
        token: Option<&str>,
        limit: usize,
        params: &[(&str, &str)],
    ) -> Result<DownloadResponse, String> {
        download(url, token, limit, params)
    }
}

/// Compare RFC3339 nanoseconds without treating trailing zeroes as changes.
pub fn modification_key(value: &str) -> Result<i128, String> {
    let dt = parse_timestamp(value)?;
    let fraction = FRAC_RE
        .captures(value)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str())
        .unwrap_or("");
    if fraction.len() > 9 {
        return Err("Unsupported timestamp precision".into());
    }
    let padded = format!("{fraction:0<9}");
    let nanos: i128 = padded
        .parse()
        .map_err(|_| "Invalid timestamp fraction".to_string())?;
    Ok((dt.timestamp() as i128) * 1_000_000_000 + nanos)
}

fn parse_link_next(headers: &HashMap<String, String>) -> Option<String> {
    let link_val = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("link"))
        .map(|(_, v)| v.as_str())?;
    for caps in LINK_ITEM_RE.captures_iter(link_val) {
        let url = &caps[1];
        let params = &caps[2];
        for part in params.split(';') {
            let trimmed = part.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim().eq_ignore_ascii_case("rel") {
                    let rel = v.trim().trim_matches('"');
                    if rel.split_whitespace().any(|r| r == "next") {
                        return Some(url.to_string());
                    }
                }
            }
        }
    }
    None
}

fn unix_now_secs() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

pub fn github_sync(
    previous: Option<&Value>,
    fetcher: &dyn FeedFetcher,
    token: Option<&str>,
    checkpoint_path: Option<&Path>,
) -> Result<Value, String> {
    let prev_cursor = previous
        .and_then(|p| p.get("cursor"))
        .and_then(|v| v.as_str())
        .map(String::from);
    let mut documents: Map<String, Value> = previous
        .and_then(|p| p.get("documents"))
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();

    let mut started = format_iso_utc_secs(Utc::now());
    if let Some(cp) = checkpoint_path {
        let header = cp.join("run.json");
        if header.exists() {
            let saved: Value =
                serde_json::from_slice(&fs::read(&header).map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
            let saved_started = saved
                .get("started")
                .and_then(|v| v.as_str())
                .ok_or("Invalid checkpoint header")?;
            let saved_dt = parse_timestamp(saved_started)?;
            let age = unix_now_secs() - (saved_dt.timestamp() as f64);
            let saved_base = saved
                .get("base_cursor")
                .and_then(|v| v.as_str())
                .map(String::from);
            if saved_base == prev_cursor && (0.0..23.0 * 3600.0).contains(&age) {
                started = saved_started.to_string();
            } else {
                let _ = fs::remove_dir_all(cp);
            }
        }
        if !header.exists() {
            let hdr_bytes = canonical(&json!({
                "base_cursor": prev_cursor,
                "started": started,
            }))?;
            atomic_write(&header, &hdr_bytes).map_err(|e| e.to_string())?;
        }
    }

    let updated = match &prev_cursor {
        Some(cur) => format!("{cur}..{started}"),
        None => format!("<={started}"),
    };

    for ecosystem in ["npm", "pip"] {
        for withdrawn in ["false", "true"] {
            let mut after: Option<String> = None;
            let mut cursors: HashSet<String> = HashSet::new();
            let mut finished = false;
            for page_number in 0..10_000usize {
                let saved_page = checkpoint_path
                    .map(|cp| cp.join(format!("{ecosystem}-{withdrawn}-{page_number:05}.json")));
                if let Some(ref sp) = saved_page {
                    if sp.exists() {
                        let saved: Value =
                            serde_json::from_slice(&fs::read(sp).map_err(|e| e.to_string())?)
                                .map_err(|e| e.to_string())?;
                        let saved_after = saved
                            .get("after")
                            .and_then(|v| v.as_str())
                            .map(String::from);
                        if saved_after != after {
                            return Err("Inconsistent ingestion checkpoint".into());
                        }
                        let batch = saved
                            .get("batch")
                            .and_then(|v| v.as_array())
                            .ok_or("Invalid checkpoint batch")?;
                        for doc in batch {
                            let id = doc
                                .get("ghsa_id")
                                .and_then(|v| v.as_str())
                                .ok_or("Missing ghsa_id")?;
                            documents.insert(id.to_string(), doc.clone());
                        }
                        match saved.get("next").and_then(|v| v.as_str()) {
                            None => {
                                finished = true;
                                break;
                            }
                            Some(next_cur) => {
                                if !cursors.insert(next_cur.to_string()) {
                                    return Err("Repeated checkpoint cursor".into());
                                }
                                after = Some(next_cur.to_string());
                                continue;
                            }
                        }
                    }
                }

                let mut params: Vec<(&str, &str)> = vec![
                    ("type", "malware"),
                    ("ecosystem", ecosystem),
                    ("is_withdrawn", withdrawn),
                    ("updated", &updated),
                    ("sort", "updated"),
                    ("direction", "asc"),
                    ("per_page", "100"),
                ];
                if let Some(ref a) = after {
                    params.push(("after", a.as_str()));
                }
                let resp = fetcher.fetch(
                    "https://api.github.com/advisories",
                    token,
                    MAX_BYTES,
                    &params,
                )?;
                let batch_val: Value =
                    serde_json::from_slice(&resp.body).map_err(|e| e.to_string())?;
                let batch = batch_val
                    .as_array()
                    .ok_or_else(|| "Invalid GitHub page".to_string())?;
                for doc in batch {
                    let id = doc
                        .get("ghsa_id")
                        .and_then(|v| v.as_str())
                        .ok_or("Missing ghsa_id")?;
                    documents.insert(id.to_string(), doc.clone());
                }

                let next_link = parse_link_next(&resp.headers);
                let Some(link) = next_link else {
                    if let Some(ref sp) = saved_page {
                        let page_bytes = canonical(&json!({
                            "after": after,
                            "next": Value::Null,
                            "batch": batch,
                        }))?;
                        atomic_write(sp, &page_bytes).map_err(|e| e.to_string())?;
                    }
                    finished = true;
                    break;
                };

                let parsed = Url::parse(&link)
                    .map_err(|_| "Untrusted GitHub pagination link".to_string())?;
                let netloc = match parsed.port() {
                    Some(p) => format!("{}:{p}", parsed.host_str().unwrap_or("")),
                    None => parsed.host_str().unwrap_or("").to_string(),
                };
                if parsed.scheme() != "https"
                    || netloc != "api.github.com"
                    || parsed.path() != "/advisories"
                {
                    return Err("Untrusted GitHub pagination link".into());
                }
                let after_values: Vec<String> = parsed
                    .query_pairs()
                    .filter(|(k, _)| k == "after")
                    .map(|(_, v)| v.into_owned())
                    .collect();
                if after_values.len() != 1 || cursors.contains(&after_values[0]) {
                    return Err("Invalid or repeated GitHub cursor".into());
                }
                let next_cursor = after_values[0].clone();
                if let Some(ref sp) = saved_page {
                    let page_bytes = canonical(&json!({
                        "after": after,
                        "next": next_cursor,
                        "batch": batch,
                    }))?;
                    atomic_write(sp, &page_bytes).map_err(|e| e.to_string())?;
                }
                cursors.insert(next_cursor.clone());
                after = Some(next_cursor);
            }
            if !finished {
                return Err("GitHub pagination limit reached; snapshot not published".into());
            }
        }
    }

    Ok(json!({
        "cursor": started,
        "documents": Value::Object(documents),
    }))
}

pub fn openssf_export(ecosystem: &str, fetcher: &dyn FeedFetcher) -> Result<Vec<Value>, String> {
    openssf_export_bounded(ecosystem, fetcher, 2 * 1024 * 1024, 2 * 1024 * 1024 * 1024)
}

/// Limits apply to bytes actually decompressed; the archive's declared sizes are not trusted.
pub fn openssf_export_bounded(
    ecosystem: &str,
    fetcher: &dyn FeedFetcher,
    entry_limit: u64,
    total_limit: u64,
) -> Result<Vec<Value>, String> {
    let url = format!("https://storage.googleapis.com/osv-vulnerabilities/{ecosystem}/all.zip");
    let resp = fetcher.fetch(&url, None, 512 * 1024 * 1024, &[])?;
    let mut archive =
        ZipArchive::new(Cursor::new(resp.body)).map_err(|e| format!("Invalid OSV zip: {e}"))?;
    if archive.len() > 500_000 {
        return Err("Too many OSV entries".into());
    }
    let mut total: u64 = 0;
    let mut docs = Vec::new();
    for i in 0..archive.len() {
        let mut entry = archive.by_index(i).map_err(|e| e.to_string())?;
        let fname = entry.name().map_err(|e| e.to_string())?.into_owned();
        if !fname.starts_with("MAL-") || !fname.ends_with(".json") {
            continue;
        }
        if entry.size() > entry_limit {
            return Err("OSV expansion limit reached".into());
        }
        let mut raw = Vec::new();
        entry
            .by_ref()
            .take(entry_limit.saturating_add(1))
            .read_to_end(&mut raw)
            .map_err(|e| e.to_string())?;
        total = total.saturating_add(raw.len() as u64);
        if raw.len() as u64 > entry_limit || total > total_limit {
            return Err("OSV expansion limit reached".into());
        }
        let doc: Value = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
        docs.push(doc);
    }
    Ok(docs)
}

pub fn openssf_sync(
    previous: Option<&Value>,
    fetcher: &dyn FeedFetcher,
    reviewed_ids: &HashSet<String>,
    checkpoint_dir: Option<&Path>,
) -> Result<Value, String> {
    let mut sorted_reviewed: Vec<String> = reviewed_ids.iter().cloned().collect();
    sorted_reviewed.sort();
    let prev_reviewed: HashSet<String> = previous
        .and_then(|p| p.get("_reviewed_ids"))
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let review_changes: HashSet<String> = if previous.is_some() {
        prev_reviewed
            .symmetric_difference(reviewed_ids)
            .cloned()
            .collect()
    } else {
        HashSet::new()
    };

    let normalize = |doc: &Value| -> Result<Value, String> {
        let modified = doc
            .get("modified")
            .and_then(|v| v.as_str())
            .ok_or("Missing OSV modified timestamp")?;
        let mut excluded = Vec::new();
        let rows = osv_records(doc, reviewed_ids, Some(&mut excluded));
        Ok(json!({
            "modified": modified,
            "rows": rows,
            "excluded": excluded,
        }))
    };

    let mut result = Map::new();
    result.insert(
        "_reviewed_ids".to_string(),
        Value::Array(sorted_reviewed.into_iter().map(Value::String).collect()),
    );

    for ecosystem in ["npm", "PyPI"] {
        let index_url = format!(
            "https://storage.googleapis.com/osv-vulnerabilities/{ecosystem}/modified_id.csv"
        );
        let resp = fetcher.fetch(&index_url, None, 64 * 1024 * 1024, &[])?;
        let text = std::str::from_utf8(&resp.body).map_err(|e| e.to_string())?;
        let mut rdr = csv::ReaderBuilder::new()
            .has_headers(false)
            .from_reader(text.as_bytes());
        let mut index: BTreeMap<String, String> = BTreeMap::new();
        for rec in rdr.records() {
            let rec = rec.map_err(|e| e.to_string())?;
            if rec.len() < 2 {
                continue;
            }
            let modified = rec[0].to_string();
            let identifier = rec[1].to_string();
            if !identifier.starts_with("MAL-") {
                continue;
            }
            if !MAL_ID_RE.is_match(&identifier) {
                return Err("Invalid OSV index identity".into());
            }
            parse_timestamp(&modified)?;
            index.insert(identifier, modified);
        }
        if index.is_empty() {
            return Err("Empty OpenSSF modification index".into());
        }

        let mut cached: HashMap<String, Value> = if let Some(prev_eco) = previous
            .and_then(|p| p.get(ecosystem))
            .and_then(|v| v.as_object())
        {
            prev_eco
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        } else {
            struct CachingFetcher<'a> {
                inner: &'a dyn FeedFetcher,
                cp_path: Option<PathBuf>,
            }
            impl<'a> CachingFetcher<'a> {
                fn cached_body(&self) -> Option<Vec<u8>> {
                    let path = self.cp_path.as_ref()?;
                    let elapsed = fs::metadata(path).ok()?.modified().ok()?.elapsed().ok()?;
                    (elapsed.as_secs_f64() < 23.0 * 3600.0).then(|| fs::read(path).ok())?
                }
            }
            impl<'a> FeedFetcher for CachingFetcher<'a> {
                fn fetch(
                    &self,
                    url: &str,
                    token: Option<&str>,
                    limit: usize,
                    params: &[(&str, &str)],
                ) -> Result<DownloadResponse, String> {
                    if let Some(body) = self.cached_body() {
                        return Ok(DownloadResponse {
                            body,
                            headers: HashMap::new(),
                        });
                    }
                    let resp = self.inner.fetch(url, token, limit, params)?;
                    if let Some(ref p) = self.cp_path {
                        atomic_write(p, &resp.body).map_err(|e| e.to_string())?;
                    }
                    Ok(resp)
                }
            }
            let cf = CachingFetcher {
                inner: fetcher,
                cp_path: checkpoint_dir.map(|d| d.join(format!("openssf-{ecosystem}.zip"))),
            };
            let docs = openssf_export(ecosystem, &cf)?;
            let mut map = HashMap::new();
            for doc in docs {
                let id = doc
                    .get("id")
                    .and_then(|v| v.as_str())
                    .ok_or("Missing OSV id")?
                    .to_string();
                map.insert(id, normalize(&doc)?);
            }
            map
        };

        let mut changed: Vec<String> = Vec::new();
        for (identifier, modified) in &index {
            let needs_update = match cached.get(identifier) {
                None => true,
                Some(entry) => {
                    let prev_mod = entry.get("modified").and_then(|v| v.as_str()).unwrap_or("");
                    modification_key(prev_mod)? != modification_key(modified)?
                        || review_changes.contains(identifier)
                }
            };
            if needs_update {
                changed.push(identifier.clone());
            }
        }

        if !changed.is_empty() {
            let queue = Mutex::new(VecDeque::from(changed));
            let updates: Mutex<Vec<(String, Value)>> = Mutex::new(Vec::new());
            let first_err: Mutex<Option<String>> = Mutex::new(None);
            let index_ref = &index;
            let normalize_ref = &normalize;
            let workers = 4usize;

            std::thread::scope(|s| {
                for _ in 0..workers {
                    s.spawn(|| loop {
                        if first_err
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .is_some()
                        {
                            return;
                        }
                        let Some(id) = queue.lock().unwrap_or_else(|e| e.into_inner()).pop_front()
                        else {
                            return;
                        };
                        let res: Result<(String, Value), String> = (|| {
                            let url = format!("https://api.osv.dev/v1/vulns/{id}");
                            let resp = fetcher.fetch(&url, None, 2 * 1024 * 1024, &[])?;
                            let doc: Value =
                                serde_json::from_slice(&resp.body).map_err(|e| e.to_string())?;
                            let doc_id = doc.get("id").and_then(|v| v.as_str()).unwrap_or("");
                            let doc_mod =
                                doc.get("modified").and_then(|v| v.as_str()).unwrap_or("");
                            if doc_id != id
                                || modification_key(doc_mod)? < modification_key(&index_ref[&id])?
                            {
                                return Err(
                                    "OSV API has not caught up with modification index".into()
                                );
                            }
                            Ok((id, normalize_ref(&doc)?))
                        })();
                        match res {
                            Ok(pair) => {
                                updates.lock().unwrap_or_else(|e| e.into_inner()).push(pair)
                            }
                            Err(e) => {
                                let mut guard = first_err.lock().unwrap_or_else(|e| e.into_inner());
                                if guard.is_none() {
                                    *guard = Some(e);
                                }
                                return;
                            }
                        }
                    });
                }
            });

            if let Some(err) = first_err.into_inner().unwrap_or_else(|e| e.into_inner()) {
                return Err(err);
            }
            for (id, val) in updates.into_inner().unwrap_or_else(|e| e.into_inner()) {
                cached.insert(id, val);
            }
        }

        let mut eco_map = Map::new();
        for identifier in index.keys() {
            if let Some(entry) = cached.remove(identifier) {
                eco_map.insert(identifier.clone(), entry);
            }
        }
        result.insert(ecosystem.to_string(), Value::Object(eco_map));
    }

    Ok(Value::Object(result))
}

fn collect_mal_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let p = entry.path();
        if p.is_dir() {
            collect_mal_files(&p, out)?;
        } else if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
            if name.starts_with("MAL-") && name.ends_with(".json") {
                out.push(p);
            }
        }
    }
    Ok(())
}

pub struct CollectOptions<'a> {
    pub state_dir: &'a Path,
    pub openssf_dir: Option<&'a Path>,
    pub reviewed_ids: &'a HashSet<String>,
    pub fetcher: &'a dyn FeedFetcher,
    pub token: Option<&'a str>,
    pub full_github_refresh: bool,
    pub checkpoint_dir: Option<&'a Path>,
}

pub fn collect(opts: CollectOptions<'_>) -> Result<(Vec<Value>, Value, Value), String> {
    let mut records: Vec<Value> = Vec::new();
    let mut metadata = Map::new();

    for (ecosystem, folder) in [("npm", "npm"), ("PyPI", "pypi")] {
        let url = format!(
            "https://raw.githubusercontent.com/DataDog/malicious-software-packages-dataset/main/samples/{folder}/manifest.json"
        );
        let resp = opts.fetcher.fetch(&url, None, MAX_BYTES, &[])?;
        let manifest: Value = serde_json::from_slice(&resp.body).map_err(|e| e.to_string())?;
        let mut skipped = Vec::new();
        records.extend(datadog_records_excluding(
            &manifest,
            ecosystem,
            Some(&mut skipped),
        )?);
        if !skipped.is_empty() {
            eprintln!(
                "Skipped {} Datadog {ecosystem} entries with invalid package names",
                skipped.len()
            );
        }
        let mut hasher = Sha256::new();
        hasher.update(&resp.body);
        metadata.insert(
            format!("datadog-{ecosystem}"),
            json!({
                "url": url,
                "fetched_at": now_iso_utc(),
                "sha256": hex::encode(hasher.finalize()),
                "license": "Apache-2.0",
            }),
        );
    }

    let github_path = opts.state_dir.join("github.json");
    let previous: Option<Value> = if github_path.exists() {
        Some(
            serde_json::from_slice(&fs::read(&github_path).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?,
        )
    } else {
        None
    };

    let cp_base = opts.checkpoint_dir.unwrap_or(opts.state_dir);
    let mut github = github_sync(
        if opts.full_github_refresh {
            None
        } else {
            previous.as_ref()
        },
        opts.fetcher,
        opts.token,
        Some(&cp_base.join("github-progress")),
    )?;

    let approvals: Map<String, Value> =
        serde_json::from_str(REVIEWED_MALWARE_JSON).map_err(|e| e.to_string())?;
    for identifier in approvals.keys() {
        let url = format!("https://api.github.com/advisories/{identifier}");
        let resp = opts.fetcher.fetch(&url, opts.token, MAX_BYTES, &[])?;
        let doc: Value = serde_json::from_slice(&resp.body).map_err(|e| e.to_string())?;
        if doc.get("ghsa_id").and_then(|v| v.as_str()) != Some(identifier.as_str()) {
            return Err("Reviewed advisory identity mismatch".into());
        }
        if let Some(docs_obj) = github.get_mut("documents").and_then(|v| v.as_object_mut()) {
            docs_obj.insert(identifier.clone(), doc);
        }
    }

    if let Some(docs_obj) = github.get("documents").and_then(|v| v.as_object()) {
        for doc in docs_obj.values() {
            let id = doc.get("ghsa_id").and_then(|v| v.as_str()).unwrap_or("");
            if let Some(approval) = approvals.get(id) {
                records.extend(reviewed_github_records(doc, approval));
            } else {
                records.extend(github_records(doc));
            }
        }
    }

    let mut gh_hash = Sha256::new();
    gh_hash.update(canonical(&github)?);
    metadata.insert(
        "github".to_string(),
        json!({
            "url": source_info("github").map(|(_, u)| u).unwrap_or(""),
            "fetched_at": github["cursor"],
            "license": "CC-BY-4.0",
            "sha256": hex::encode(gh_hash.finalize()),
        }),
    );

    let mut digest = Sha256::new();
    let mut count = 0usize;
    let mut excluded: Vec<Value> = Vec::new();
    if let Some(osv_dir) = opts.openssf_dir {
        let mut files = Vec::new();
        collect_mal_files(osv_dir, &mut files)?;
        files.sort();
        for p in files {
            let doc: Value = serde_json::from_slice(&fs::read(&p).map_err(|e| e.to_string())?)
                .map_err(|e| e.to_string())?;
            digest.update(canonical(&doc)?);
            count += 1;
            records.extend(osv_records(&doc, opts.reviewed_ids, Some(&mut excluded)));
        }
    } else {
        let cache = openssf_sync(
            previous.as_ref().and_then(|p| p.get("openssf")),
            opts.fetcher,
            opts.reviewed_ids,
            Some(cp_base),
        )?;
        if let Some(gh_obj) = github.as_object_mut() {
            gh_obj.insert("openssf".to_string(), cache.clone());
        }
        for ecosystem in ["npm", "PyPI"] {
            if let Some(eco_map) = cache.get(ecosystem).and_then(|v| v.as_object()) {
                for doc in eco_map.values() {
                    digest.update(canonical(doc)?);
                    count += 1;
                    if let Some(rows) = doc.get("rows").and_then(|v| v.as_array()) {
                        records.extend(rows.iter().cloned());
                    }
                    if let Some(exc) = doc.get("excluded").and_then(|v| v.as_array()) {
                        excluded.extend(exc.iter().cloned());
                    }
                }
            }
        }
    }
    if count == 0 {
        return Err("Empty OpenSSF source; refusing to clear its records".into());
    }
    metadata.insert(
        "openssf".to_string(),
        json!({
            "url": source_info("openssf").map(|(_, u)| u).unwrap_or(""),
            "fetched_at": now_iso_utc(),
            "license": "Apache-2.0",
            "transport": if opts.openssf_dir.is_some() {
                "local OSV files"
            } else {
                "OSV bulk and modification-index deltas"
            },
            "sha256": hex::encode(digest.finalize()),
            "excluded_records": excluded.len(),
            "excluded": excluded,
        }),
    );

    Ok((records, Value::Object(metadata), github))
}

// Use the signed time that clients see. A publisher job can succeed and even
// push a new commit while a candidate is still held for review.
fn check_freshness(policy: &Policy, now: chrono::DateTime<Utc>) -> Result<(), String> {
    let age = now - parse_timestamp(policy.generated_at())?;
    println!(
        "Verified sequence {} generated at {} ({} seconds old)",
        policy.sequence(),
        policy.generated_at(),
        age.num_seconds()
    );
    if age > chrono::Duration::hours(1) {
        return Err("The published package feed is over one hour old".into());
    }
    Ok(())
}

fn check_channel(path: &Path, skills: bool) -> Result<(), String> {
    let channel: Value = serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    // Exercise first-time setup, including the app's download limits, pin,
    // signature, policy validation and sequence floor. Never touch user state.
    let scratch = tempfile::tempdir().map_err(|e| e.to_string())?;
    let packages =
        bootstrap(&channel, scratch.path()).and_then(|policy| check_freshness(&policy, Utc::now()));
    if !skills {
        return packages;
    }
    let list = boxcop_engine::skill_feed::check_published(&channel)
        .map_err(|err| format!("Skill list: {err}"));
    match (packages, list) {
        (Err(package), Err(skill)) => Err(format!("{package}\n{skill}")),
        (packages, list) => packages.and(list),
    }
}

pub fn cli_main(args: &[String]) -> i32 {
    if args.is_empty() {
        eprintln!("Usage: boxcop-package-feed <keygen|build|check> ...");
        return 2;
    }
    match args[0].as_str() {
        "check" => {
            let skills = args.get(2).is_some_and(|flag| flag == "--skills");
            if args.len() != 2 + usize::from(skills) {
                eprintln!("Usage: boxcop-package-feed check <channel.json> [--skills]");
                return 2;
            }
            match check_channel(Path::new(&args[1]), skills) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("Feed check failed: {e}");
                    1
                }
            }
        }
        "keygen" => {
            let mut priv_key: Option<PathBuf> = None;
            let mut pub_key: Option<PathBuf> = None;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--private-key" if i + 1 < args.len() => {
                        priv_key = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--public-key" if i + 1 < args.len() => {
                        pub_key = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    other => {
                        eprintln!("Unknown argument: {other}");
                        return 2;
                    }
                }
            }
            let (Some(priv_path), Some(pub_path)) = (priv_key, pub_key) else {
                eprintln!("--private-key and --public-key are required");
                return 2;
            };
            if priv_path.exists() || pub_path.exists() {
                eprintln!("Key files already exist");
                return 2;
            }
            let key = {
                let mut seed = [0u8; 32];
                SysRng
                    .try_fill_bytes(&mut seed)
                    .expect("operating system randomness unavailable");
                SigningKey::from_bytes(&seed)
            };
            let pairs = [
                (&priv_path, key.to_bytes()),
                (&pub_path, key.verifying_key().to_bytes()),
            ];
            for (path, bytes) in pairs {
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        let _ = fs::create_dir_all(parent);
                        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
                    }
                }
                let mut f = match create_private_new(path, 0o600) {
                    Ok(file) => file,
                    Err(e) => {
                        eprintln!("Failed to create key file: {e}");
                        return 1;
                    }
                };
                if let Err(e) = f.write_all(&bytes) {
                    eprintln!("Failed writing key: {e}");
                    return 1;
                }
            }
            0
        }
        "build" => {
            let mut priv_key: Option<PathBuf> = None;
            let mut state_dir: Option<PathBuf> = None;
            let mut output: Option<PathBuf> = None;
            let mut sequence: Option<i64> = None;
            let mut openssf_dir: Option<PathBuf> = None;
            let mut reviewed_ids_path: Option<PathBuf> = None;
            let mut full_github_refresh = false;
            let mut i = 1;
            while i < args.len() {
                match args[i].as_str() {
                    "--private-key" if i + 1 < args.len() => {
                        priv_key = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--state-dir" if i + 1 < args.len() => {
                        state_dir = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--output" if i + 1 < args.len() => {
                        output = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--sequence" if i + 1 < args.len() => {
                        sequence = args[i + 1].parse().ok();
                        i += 2;
                    }
                    "--openssf-dir" if i + 1 < args.len() => {
                        openssf_dir = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--reviewed-ids" if i + 1 < args.len() => {
                        reviewed_ids_path = Some(PathBuf::from(&args[i + 1]));
                        i += 2;
                    }
                    "--full-github-refresh" => {
                        full_github_refresh = true;
                        i += 1;
                    }
                    other => {
                        eprintln!("Unknown argument: {other}");
                        return 2;
                    }
                }
            }
            let (Some(priv_path), Some(st_dir), Some(out_path), Some(seq)) =
                (priv_key, state_dir, output, sequence)
            else {
                eprintln!("--private-key, --state-dir, --output, and --sequence are required");
                return 2;
            };
            let reviewed: HashSet<String> = if let Some(p) = reviewed_ids_path {
                let Ok(raw) = fs::read(&p) else {
                    eprintln!("Could not read reviewed-ids");
                    return 2;
                };
                let Ok(Value::Array(arr)) = serde_json::from_slice::<Value>(&raw) else {
                    eprintln!("reviewed-ids must be a list of MAL IDs");
                    return 2;
                };
                let mut set = HashSet::new();
                for item in arr {
                    let Some(s) = item.as_str() else {
                        eprintln!("reviewed-ids must be a list of MAL IDs");
                        return 2;
                    };
                    if !s.starts_with("MAL-") {
                        eprintln!("reviewed-ids must be a list of MAL IDs");
                        return 2;
                    }
                    set.insert(s.to_string());
                }
                set
            } else {
                HashSet::new()
            };

            let raw_key = match fs::read(&priv_path) {
                Ok(b) if b.len() == 32 => {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&b);
                    arr
                }
                _ => {
                    eprintln!("Invalid 32-byte private key");
                    return 1;
                }
            };
            let key = SigningKey::from_bytes(&raw_key);
            let mut store =
                match PolicyStore::open(&out_path, key.verifying_key().to_bytes().to_vec()) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("{e}");
                        return 1;
                    }
                };
            if let Some(ref pol) = store.policy {
                let prev_seq = pol.sequence();
                if seq <= prev_seq {
                    eprintln!("Sequence must increase");
                    return 2;
                }
            }
            let token = std::env::var("GITHUB_TOKEN").ok();
            let (records, sources, github) = match collect(CollectOptions {
                state_dir: &st_dir,
                openssf_dir: openssf_dir.as_deref(),
                reviewed_ids: &reviewed,
                fetcher: &LiveFetcher,
                token: token.as_deref(),
                full_github_refresh,
                checkpoint_dir: None,
            }) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{e}");
                    return 1;
                }
            };
            let res: Result<(), String> = (|| {
                let payload = build_payload(records, seq, sources, None)?;
                let signed = sign(&payload, &key)?;
                store.install(&signed)?;
                atomic_write(&st_dir.join("github.json"), &canonical(&github)?)
                    .map_err(|e| e.to_string())?;
                println!(
                    "{}",
                    serde_json::to_string_pretty(&store.status()).unwrap_or_default()
                );
                Ok(())
            })();
            match res {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        other => {
            eprintln!("Unknown command: {other}");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use boxcop_engine::package_channel::bootstrap_with_fetcher;

    #[test]
    fn publication_deadline_uses_signed_time_even_while_the_client_accepts_the_policy() {
        let generated = (Utc::now() - chrono::Duration::minutes(65)).to_rfc3339();
        let key = SigningKey::from_bytes(&[1; 32]);
        let payload = build_payload(vec![], 7, json!({}), Some(&generated)).unwrap();
        let bytes = sign(&payload, &key).unwrap();
        let channel = json!({
            "schema": "boxcop.package-channel.v1",
            "url": "https://feed.invalid/policy.json",
            "public_key": base64::engine::general_purpose::STANDARD.encode(key.verifying_key().as_bytes()),
            "minimum_sequence": 7,
        });
        let dir = tempfile::tempdir().unwrap();
        let policy = bootstrap_with_fetcher(&channel, dir.path(), |_| Ok(bytes)).unwrap();
        assert_eq!(policy.status()["stale"], false);
        let deadline = parse_timestamp(&generated).unwrap() + chrono::Duration::hours(1);
        check_freshness(&policy, deadline - chrono::Duration::minutes(55)).unwrap();
        check_freshness(&policy, deadline).unwrap();
        assert!(check_freshness(&policy, deadline + chrono::Duration::seconds(1)).is_err());
    }
}
