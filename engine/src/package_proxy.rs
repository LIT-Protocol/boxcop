//! Opt-in, loopback-only, read-only public npm/PyPI registry firewall.

use crate::event_log::EventLog;
use crate::http_util::{
    accept_backoff, bind_loopback, read_http_request, wake_loopback, write_http_response,
    HttpRequest, Semaphore, MAX_CONNECTIONS,
};
use crate::json_util::canonical;
use crate::package_exceptions::Exceptions;
use crate::package_intelligence::{package_name, parse_version, PolicyStore, MAX_BYTES};
use crate::package_transport::{download_conditional, ConditionalDownload, DownloadResponse};
use base64::Engine as _;
use hmac::{Hmac, KeyInit, Mac};
use percent_encoding::{percent_decode_str, utf8_percent_encode, NON_ALPHANUMERIC};
use regex::Regex;
use serde_json::{json, Map, Value};
use sha2::Sha256;
use std::collections::{BTreeSet, HashMap};
use std::io::{self, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use url::Url;

type HmacSha256 = Hmac<Sha256>;

pub const METADATA_LIMIT: usize = 32 * 1024 * 1024;
pub const NPM_FULL_METADATA_LIMIT: usize = 64 * 1024 * 1024;
pub const NPM_INSTALL_MEDIA_TYPE: &str = "application/vnd.npm.install-v1+json";
pub const ARTIFACT_LIMIT: u64 = 1024 * 1024 * 1024;

pub const TEST_PACKAGE: &str = "boxcop-test-malware";

pub fn test_report() -> Value {
    json!({
        "source": "boxcop",
        "id": "BOXCOP-SELF-TEST",
        "url": "https://github.com/LIT-Protocol/boxcop",
        "disposition": "block",
    })
}

pub fn refusal_code(tier: &str) -> &'static str {
    match tier {
        "reported" => "BOXCOP_REPORTED_MALWARE",
        _ => "BOXCOP_KNOWN_MALWARE",
    }
}

pub fn refusal_notice(tier: &str) -> &'static str {
    match tier {
        "reported" => {
            "Blocked by BoxCop: reported as malware, not yet confirmed. Open BoxCop for details."
        }
        _ => "Blocked by BoxCop: confirmed malware. Open BoxCop for details.",
    }
}

/// Encode every character except unreserved RFC 3986 bytes (matching Python `quote(s, safe='')`).
pub fn quote_all(input: &str) -> String {
    const SAFE: &percent_encoding::AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'_')
        .remove(b'.')
        .remove(b'~');
    utf8_percent_encode(input, SAFE).to_string()
}

pub fn refusal_message(verdict: &Value) -> String {
    let name = verdict["name"].as_str().unwrap_or("");
    if verdict["self_test"].as_bool().unwrap_or(false) {
        return format!(
            "BoxCop blocked {name}. This test package is always refused. The install gate is working."
        );
    }
    let release = match verdict["version"].as_str() {
        Some(v) => format!("{name}@{v}"),
        None => name.to_string(),
    };
    let reason = if verdict["refused"].as_str() == Some("confirmed") {
        "confirmed malware"
    } else {
        "reported as malware, not yet confirmed"
    };
    format!(
        "BoxCop blocked {release} ({reason}). Check the publisher advisory and update the dependency or its parent to an unaffected release. If none is available, remove or replace the dependency."
    )
}

#[derive(Debug)]
pub enum UpstreamError {
    Status(u16),
    SizeLimit(String),
    Transport(String),
    Invalid(String),
}

pub struct ArtifactStream {
    pub content_length: Option<u64>,
    pub has_content_encoding: bool,
    pub reader: Box<dyn Read + Send>,
}

pub trait UpstreamClient: Send + Sync {
    fn metadata(&self, url: &str, compact: bool) -> Result<Value, UpstreamError>;
    fn stream_artifact(&self, method: &str, url: &str) -> Result<ArtifactStream, UpstreamError>;
}

pub struct HttpUpstream {
    agent: ureq::Agent,
    pub metadata_limit: usize,
    pub npm_full_metadata_limit: usize,
}

impl Default for HttpUpstream {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpUpstream {
    pub fn new() -> Self {
        let agent = ureq::AgentBuilder::new()
            .redirects(0)
            .timeout(Duration::from_secs(60))
            .build();
        Self {
            agent,
            metadata_limit: METADATA_LIMIT,
            npm_full_metadata_limit: NPM_FULL_METADATA_LIMIT,
        }
    }
}

impl UpstreamClient for HttpUpstream {
    fn metadata(&self, url_str: &str, compact: bool) -> Result<Value, UpstreamError> {
        let host = Url::parse(url_str)
            .ok()
            .and_then(|u| u.host_str().map(|s| s.to_string()))
            .unwrap_or_default();
        let (accept, limit) = if host == "pypi.org" {
            ("application/vnd.pypi.simple.v1+json", self.metadata_limit)
        } else if compact {
            (NPM_INSTALL_MEDIA_TYPE, self.metadata_limit)
        } else {
            ("application/json", self.npm_full_metadata_limit)
        };
        let resp = match self.agent.get(url_str).set("Accept", accept).call() {
            Ok(r) => r,
            Err(ureq::Error::Status(code, _)) => return Err(UpstreamError::Status(code)),
            Err(ureq::Error::Transport(t)) => return Err(UpstreamError::Transport(t.to_string())),
        };
        // Redirects are not followed, and an unfollowed 3xx is not an error to the client
        // library, so anything but 200 must not be read as registry metadata.
        if resp.status() != 200 {
            return Err(UpstreamError::Status(resp.status()));
        }
        let mut data = Vec::new();
        resp.into_reader()
            .take((limit as u64).saturating_add(1))
            .read_to_end(&mut data)
            .map_err(|e| UpstreamError::Transport(e.to_string()))?;
        if data.len() > limit {
            return Err(UpstreamError::SizeLimit(format!(
                "Registry metadata exceeds limit of {} MiB",
                limit / (1024 * 1024)
            )));
        }
        serde_json::from_slice(&data).map_err(|e| UpstreamError::Invalid(e.to_string()))
    }

    fn stream_artifact(
        &self,
        method: &str,
        url_str: &str,
    ) -> Result<ArtifactStream, UpstreamError> {
        let req = if method == "HEAD" {
            self.agent.head(url_str)
        } else {
            self.agent.get(url_str)
        }
        .set("Accept-Encoding", "identity");
        let resp = match req.call() {
            Ok(r) => r,
            Err(ureq::Error::Status(code, _)) => return Err(UpstreamError::Status(code)),
            Err(ureq::Error::Transport(t)) => return Err(UpstreamError::Transport(t.to_string())),
        };
        // Otherwise a redirect page would be relayed to the installer as the artifact.
        if resp.status() != 200 {
            return Err(UpstreamError::Status(resp.status()));
        }
        let content_length = resp
            .header("Content-Length")
            .and_then(|s| s.parse::<u64>().ok());
        let has_content_encoding = resp
            .header("Content-Encoding")
            .map(|s| !s.is_empty())
            .unwrap_or(false);
        Ok(ArtifactStream {
            content_length,
            has_content_encoding,
            reader: resp.into_reader(),
        })
    }
}

pub fn artifact_url(ecosystem: &str, url_str: &str) -> Result<String, String> {
    if url_str.contains('\\') {
        return Err("Invalid artifact path".into());
    }
    let parsed = Url::parse(url_str).map_err(|_| "Unsupported artifact origin".to_string())?;
    let expected = if ecosystem == "npm" {
        "registry.npmjs.org"
    } else {
        "files.pythonhosted.org"
    };
    let netloc = match parsed.port() {
        Some(p) => format!("{}:{p}", parsed.host_str().unwrap_or("")),
        None => parsed.host_str().unwrap_or("").to_string(),
    };
    if parsed.scheme() != "https"
        || netloc != expected
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
    {
        return Err("Unsupported artifact origin".into());
    }
    // Check raw path BEFORE url crate normalizes '..' away!
    let after_scheme = url_str
        .strip_prefix("https://")
        .ok_or_else(|| "Unsupported artifact origin".to_string())?;
    let raw_after_host = after_scheme
        .split_once('/')
        .map(|(_, rest)| format!("/{rest}"))
        .unwrap_or_default();
    let raw_path = raw_after_host
        .split('#')
        .next()
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("");
    if !raw_path.starts_with('/') {
        return Err("Invalid artifact path".into());
    }
    let decoded_path = percent_decode_str(raw_path).decode_utf8_lossy();
    if decoded_path.split('/').any(|part| part == "..") {
        return Err("Invalid artifact path".into());
    }
    let mut clean = parsed;
    clean.set_fragment(None);
    Ok(clean.to_string())
}

static SEMVER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$").unwrap()
});

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum PreId {
    Num(u64),
    Text(String),
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    Pre(Vec<PreId>),
    Release,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct SemverKey {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub stage: Stage,
}

pub fn semver_key(value: &str) -> Option<SemverKey> {
    let caps = SEMVER_RE.captures(value)?;
    let major = caps[1].parse::<u64>().ok()?;
    let minor = caps[2].parse::<u64>().ok()?;
    let patch = caps[3].parse::<u64>().ok()?;
    let stage = match caps.get(4) {
        None => Stage::Release,
        Some(pre) => {
            let ids = pre
                .as_str()
                .split('.')
                .map(|part| {
                    if !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()) {
                        if let Ok(n) = part.parse::<u64>() {
                            return PreId::Num(n);
                        }
                    }
                    PreId::Text(part.to_string())
                })
                .collect();
            Stage::Pre(ids)
        }
    };
    Some(SemverKey {
        major,
        minor,
        patch,
        stage,
    })
}

pub fn replacement<'a>(refused: &str, clean: impl IntoIterator<Item = &'a str>) -> Option<String> {
    let all: Vec<(SemverKey, &str)> = clean
        .into_iter()
        .filter_map(|cand| semver_key(cand).map(|k| (k, cand)))
        .collect();
    if all.is_empty() {
        return None;
    }
    let has_release = all.iter().any(|(k, _)| matches!(k.stage, Stage::Release));
    let limit = semver_key(refused);
    let pick = |only_older: bool| {
        all.iter()
            .filter(|(k, _)| !has_release || matches!(k.stage, Stage::Release))
            .filter(|(k, _)| !only_older || limit.as_ref().is_some_and(|lim| k < lim))
            .max_by(|a, b| a.0.cmp(&b.0))
            .map(|(_, cand)| (*cand).to_string())
    };
    pick(true).or_else(|| pick(false))
}

pub fn is_self_test(ecosystem: &str, name: &str) -> bool {
    package_name(ecosystem, name).is_ok_and(|n| n.eq_ignore_ascii_case(TEST_PACKAGE))
}

pub fn whole_package(verdicts: &[Value]) -> Value {
    match verdicts {
        [] => Value::Null,
        [only] => only.clone(),
        [first, ..] => {
            let mut copy = first.clone();
            if let Some(obj) = copy.as_object_mut() {
                obj.insert("version".into(), Value::Null);
            }
            copy
        }
    }
}

/// Parse a PEP 427 wheel filename into `(normalized_name, canonical_version)`.
pub fn parse_wheel_filename(filename: &str) -> Result<(String, String), String> {
    let stem = filename
        .strip_suffix(".whl")
        .ok_or_else(|| "Unsupported Python distribution filename".to_string())?;
    let parts: Vec<&str> = stem.split('-').collect();
    if parts.len() != 5 && parts.len() != 6 {
        return Err("Unsupported Python distribution filename".into());
    }
    let name_part = parts[0];
    let ver_part = parts[1];
    if parts.len() == 6 {
        let build = parts[2];
        if build.is_empty() || !build.as_bytes()[0].is_ascii_digit() {
            return Err("Unsupported Python distribution filename".into());
        }
    }
    let name = package_name("PyPI", name_part)?;
    let parsed = parse_version("PyPI", ver_part)?;
    let ver_str = match parsed {
        crate::package_intelligence::ParsedVersion::PyPI(v) => v.to_string(),
        _ => return Err("Unsupported Python distribution filename".into()),
    };
    Ok((name, ver_str))
}

/// Parse PyPI sdist filename (`.tar.gz` or `.zip`) matching `packaging.utils.parse_sdist_filename`.
pub fn parse_sdist_filename(filename: &str) -> Result<(String, String), String> {
    let stem = filename
        .strip_suffix(".tar.gz")
        .or_else(|| filename.strip_suffix(".zip"))
        .ok_or_else(|| "Unsupported Python distribution filename".to_string())?;
    let (name_part, ver_part) = stem
        .rsplit_once('-')
        .ok_or_else(|| "Unsupported Python distribution filename".to_string())?;
    let name = package_name("PyPI", name_part)?;
    let parsed = parse_version("PyPI", ver_part)?;
    let ver_str = match parsed {
        crate::package_intelligence::ParsedVersion::PyPI(v) => v.to_string(),
        _ => return Err("Unsupported Python distribution filename".into()),
    };
    Ok((name, ver_str))
}

#[derive(Debug)]
pub enum FirewallError {
    Blocked(Value),
    Missing,
    Upstream(UpstreamError),
    Invalid(String),
}

impl From<UpstreamError> for FirewallError {
    fn from(e: UpstreamError) -> Self {
        FirewallError::Upstream(e)
    }
}

impl From<String> for FirewallError {
    fn from(e: String) -> Self {
        FirewallError::Invalid(e)
    }
}

pub struct Firewall {
    pub store: Arc<RwLock<PolicyStore>>,
    pub secret: Vec<u8>,
    pub upstream: Arc<dyn UpstreamClient>,
    pub blocks: AtomicU64,
    pub log: Option<EventLog>,
    pub exceptions: Option<Arc<Exceptions>>,
}

impl Firewall {
    pub fn new(
        store: Arc<RwLock<PolicyStore>>,
        secret: Vec<u8>,
        upstream: Option<Arc<dyn UpstreamClient>>,
        log: Option<EventLog>,
        exceptions: Option<Arc<Exceptions>>,
    ) -> Self {
        Self {
            store,
            secret,
            upstream: upstream.unwrap_or_else(|| Arc::new(HttpUpstream::new())),
            blocks: AtomicU64::new(0),
            log,
            exceptions,
        }
    }

    pub fn block_count(&self) -> u64 {
        self.blocks.load(Ordering::Relaxed)
    }

    pub fn verdict(&self, ecosystem: &str, name: &str, candidate: Option<&str>) -> Value {
        let mut result = if is_self_test(ecosystem, name) {
            json!({
                "decision": "block",
                "reports": [test_report()],
                "self_test": true,
            })
        } else {
            let guard = self.store.read().unwrap_or_else(|e| e.into_inner());
            match (&guard.policy, candidate) {
                (Some(policy), Some(cand)) => policy.assess(ecosystem, name, cand),
                _ => json!({"decision": "unknown", "reports": []}),
            }
        };
        let mut refused = match result["decision"].as_str() {
            Some("block") => Some("confirmed"),
            Some("review") => Some("reported"),
            _ => None,
        };
        if refused == Some("reported") {
            if let (Some(ref exc), Some(cand)) = (&self.exceptions, candidate) {
                if exc.allows(ecosystem, name, cand) {
                    refused = None;
                }
            }
        }
        if let Some(obj) = result.as_object_mut() {
            obj.insert("ecosystem".into(), Value::String(ecosystem.to_string()));
            obj.insert("name".into(), Value::String(name.to_string()));
            obj.insert(
                "version".into(),
                candidate
                    .map(|c| Value::String(c.to_string()))
                    .unwrap_or(Value::Null),
            );
            obj.insert(
                "refused".into(),
                refused
                    .map(|r| Value::String(r.to_string()))
                    .unwrap_or(Value::Null),
            );
        }
        result
    }

    pub fn record_blocked(&self, verdict: &Value) {
        self.blocks.fetch_add(1, Ordering::Relaxed);
        let Some(ref log) = self.log else {
            return;
        };
        let Some(name) = verdict["name"].as_str() else {
            return;
        };
        let eco = verdict["ecosystem"].as_str();
        let pkg: String = name.chars().take(214).collect();
        let ver: Option<String> = verdict["version"]
            .as_str()
            .map(|v| v.chars().take(128).collect());
        let mut sources = BTreeSet::new();
        if let Some(arr) = verdict["reports"].as_array() {
            for row in arr {
                if let Some(s) = row.get("source").and_then(|v| v.as_str()) {
                    sources.insert(s.chars().take(32).collect::<String>());
                }
            }
        }
        let sources_vec: Vec<Value> = sources.into_iter().take(8).map(Value::String).collect();
        let self_test = verdict["self_test"].as_bool().unwrap_or(false);
        let tier = verdict["refused"].as_str().unwrap_or("confirmed");

        let mut entry = Map::new();
        entry.insert(
            "ecosystem".into(),
            eco.map(|e| Value::String(e.to_string()))
                .unwrap_or(Value::Null),
        );
        entry.insert("package".into(), Value::String(pkg.clone()));
        entry.insert(
            "version".into(),
            ver.clone().map(Value::String).unwrap_or(Value::Null),
        );
        entry.insert("sources".into(), Value::Array(sources_vec));
        entry.insert("self_test".into(), Value::Bool(self_test));
        entry.insert("tier".into(), Value::String(tier.to_string()));
        let repeat_key = format!(
            "{}|{}|{}|{}",
            eco.unwrap_or("None"),
            pkg,
            ver.as_deref().unwrap_or("None"),
            tier
        );
        log.append(entry, Some(&repeat_key));
    }

    pub fn refusal_link(&self, base: &str, verdict: &Value, filename: &str) -> String {
        let tier = verdict["refused"].as_str().unwrap_or("confirmed");
        let code = refusal_code(tier);
        let eco = verdict["ecosystem"].as_str().unwrap_or("");
        let name = verdict["name"].as_str().unwrap_or("");
        let ver = verdict["version"].as_str().unwrap_or("");
        format!(
            "{base}/refused/{code}/{eco}/{}/{}/{}",
            quote_all(name),
            quote_all(ver),
            quote_all(filename)
        )
    }

    pub fn refusal(&self, path: &str) -> Result<Value, String> {
        let parts: Vec<&str> = path.split('/').collect();
        if parts.len() != 7 || !matches!(parts[3], "npm" | "PyPI") {
            return Err("Invalid refusal link".into());
        }
        let eco = parts[3];
        let raw_name = percent_decode_str(parts[4])
            .decode_utf8()
            .map_err(|_| "Invalid refusal link".to_string())?;
        let raw_ver = percent_decode_str(parts[5])
            .decode_utf8()
            .map_err(|_| "Invalid refusal link".to_string())?;
        let name = package_name(eco, &raw_name)?;
        parse_version(eco, &raw_ver)?;
        Ok(self.verdict(eco, &name, Some(&raw_ver)))
    }

    pub fn link(
        &self,
        base: &str,
        ecosystem: &str,
        name: &str,
        candidate: &str,
        url_str: &str,
    ) -> Result<String, String> {
        let norm_name = package_name(ecosystem, name)?;
        parse_version(ecosystem, candidate)?;
        let clean_url = artifact_url(ecosystem, url_str)?;
        let data = canonical(&json!({
            "ecosystem": ecosystem,
            "name": norm_name,
            "version": candidate,
            "url": clean_url,
        }))?;
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&data);
        let mut mac =
            HmacSha256::new_from_slice(&self.secret).map_err(|_| "Invalid MAC key".to_string())?;
        mac.update(&data);
        let signature = hex::encode(mac.finalize().into_bytes());
        let parsed = Url::parse(url_str).map_err(|_| "Invalid artifact URL".to_string())?;
        let raw_fname = parsed.path().rsplit('/').next().unwrap_or("");
        let dec_fname = percent_decode_str(raw_fname).decode_utf8_lossy();
        let filename = quote_all(&dec_fname);
        Ok(format!("{base}/artifacts/{encoded}/{signature}/{filename}"))
    }

    pub fn resolve(&self, path: &str) -> Result<Value, String> {
        let parts: Vec<&str> = path.split('/').collect();
        if parts.len() != 5 || parts[1] != "artifacts" {
            return Err("Invalid artifact link".into());
        }
        let data = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(parts[2])
            .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(parts[2]))
            .map_err(|_| "Invalid artifact link".to_string())?;
        let mut mac =
            HmacSha256::new_from_slice(&self.secret).map_err(|_| "Invalid MAC key".to_string())?;
        mac.update(&data);
        let sig_bytes =
            hex::decode(parts[3]).map_err(|_| "Invalid artifact signature".to_string())?;
        mac.verify_slice(&sig_bytes)
            .map_err(|_| "Invalid artifact signature".to_string())?;
        let item: Value =
            serde_json::from_slice(&data).map_err(|_| "Invalid artifact link".to_string())?;
        let eco = item["ecosystem"]
            .as_str()
            .ok_or_else(|| "Invalid artifact link".to_string())?;
        let url_str = item["url"]
            .as_str()
            .ok_or_else(|| "Invalid artifact link".to_string())?;
        artifact_url(eco, url_str)?;
        let parsed = Url::parse(url_str).map_err(|_| "Invalid artifact URL".to_string())?;
        let raw_fname = parsed.path().rsplit('/').next().unwrap_or("");
        let dec_fname = percent_decode_str(raw_fname).decode_utf8_lossy();
        let expected = quote_all(&dec_fname);
        if parts[4] != expected {
            return Err("Artifact filename mismatch".into());
        }
        Ok(item)
    }

    pub fn npm(
        &self,
        path: &str,
        base: &str,
        pnpm_client: bool,
        compact: bool,
    ) -> Result<Value, FirewallError> {
        let prefix = if path.starts_with("/pnpm/") {
            "/pnpm/"
        } else {
            "/npm/"
        };
        let pnpm = prefix == "/pnpm/" || pnpm_client;
        let stripped = path.strip_prefix(prefix).unwrap_or(path);
        let decoded = percent_decode_str(stripped)
            .decode_utf8()
            .map_err(|_| FirewallError::Invalid("Invalid UTF-8".into()))?;
        let parts: Vec<&str> = decoded.split('/').collect();
        let length = if decoded.starts_with('@') { 2 } else { 1 };
        if parts.len() < length || parts.len() > length + 1 {
            return Err(FirewallError::Invalid("Unsupported registry path".into()));
        }
        let name = parts[..length].join("/");
        package_name("npm", &name)?;
        let requested = if parts.len() > length {
            Some(parts[length])
        } else {
            None
        };
        if is_self_test("npm", &name) {
            return Err(FirewallError::Blocked(self.verdict("npm", &name, None)));
        }
        if let Some(req_ver) = requested {
            let v = self.verdict("npm", &name, Some(req_ver));
            if v["refused"].is_string() {
                return Err(FirewallError::Blocked(v));
            }
        }
        let upstream_url = format!("https://registry.npmjs.org/{}", quote_all(&name));
        let metadata = self.upstream.metadata(&upstream_url, compact)?;
        if metadata["name"].as_str() != Some(name.as_str()) {
            return Err(FirewallError::Invalid("Package identity mismatch".into()));
        }
        let raw_versions = metadata["versions"]
            .as_object()
            .ok_or_else(|| FirewallError::Invalid("Missing versions".into()))?;
        let mut versions = Map::new();
        let mut clean: HashMap<String, Value> = HashMap::new();
        let mut blocked: HashMap<String, Value> = HashMap::new();
        let short_name = name.rsplit('/').next().unwrap_or(&name);

        for (candidate, manifest_val) in raw_versions {
            let mut manifest = manifest_val
                .as_object()
                .ok_or_else(|| FirewallError::Invalid("Invalid version manifest".into()))?
                .clone();
            if manifest.get("name").and_then(|v| v.as_str()) != Some(name.as_str())
                || manifest.get("version").and_then(|v| v.as_str()) != Some(candidate.as_str())
            {
                return Err(FirewallError::Invalid("Version identity mismatch".into()));
            }
            let mut dist = manifest
                .get("dist")
                .and_then(|v| v.as_object())
                .ok_or_else(|| FirewallError::Invalid("Missing dist".into()))?
                .clone();
            let verdict = self.verdict("npm", &name, Some(candidate));
            if let Some(tier) = verdict["refused"].as_str() {
                blocked.insert(candidate.clone(), verdict.clone());
                manifest.insert(
                    "deprecated".into(),
                    Value::String(refusal_notice(tier).to_string()),
                );
                let tgz = format!("{short_name}-{candidate}.tgz");
                dist.insert(
                    "tarball".into(),
                    Value::String(self.refusal_link(base, &verdict, &tgz)),
                );
                manifest.insert("dist".into(), Value::Object(dist));
                versions.insert(candidate.clone(), Value::Object(manifest));
                continue;
            }
            let raw_tarball = dist
                .get("tarball")
                .and_then(|v| v.as_str())
                .ok_or_else(|| FirewallError::Invalid("Missing tarball".into()))?;
            let mut clean_tarball = artifact_url("npm", raw_tarball)?;
            if pnpm {
                let parsed = Url::parse(&clean_tarball)
                    .map_err(|_| FirewallError::Invalid("Invalid URL".into()))?;
                clean_tarball = format!("{base}{}{}", prefix.trim_end_matches('/'), parsed.path());
            }
            dist.insert("tarball".into(), Value::String(clean_tarball));
            manifest.insert("dist".into(), Value::Object(dist));
            let val = Value::Object(manifest);
            clean.insert(candidate.clone(), val.clone());
            versions.insert(candidate.clone(), val);
        }

        let mut tags = Map::new();
        if let Some(dist_tags) = metadata.get("dist-tags").and_then(|v| v.as_object()) {
            for (tag, cand_val) in dist_tags {
                let Some(mut cand) = cand_val.as_str().map(|s| s.to_string()) else {
                    continue;
                };
                if blocked.contains_key(&cand) {
                    if let Some(rep) = replacement(&cand, clean.keys().map(|s| s.as_str())) {
                        cand = rep;
                    } else {
                        continue;
                    }
                }
                if clean.contains_key(&cand) {
                    tags.insert(tag.clone(), Value::String(cand));
                }
            }
        }

        if let Some(req_ver) = requested {
            let selected = tags
                .get(req_ver)
                .and_then(|v| v.as_str())
                .unwrap_or(req_ver);
            if let Some(v) = blocked.get(selected) {
                return Err(FirewallError::Blocked(v.clone()));
            }
            if let Some(m) = clean.get(selected) {
                return Ok(m.clone());
            }
            return Err(FirewallError::Missing);
        }

        if clean.is_empty() && !blocked.is_empty() {
            let all_blocked: Vec<Value> = blocked.into_values().collect();
            return Err(FirewallError::Blocked(whole_package(&all_blocked)));
        }

        let mut out = metadata.as_object().cloned().unwrap_or_default();
        out.insert("versions".into(), Value::Object(versions));
        out.insert("dist-tags".into(), Value::Object(tags));
        Ok(Value::Object(out))
    }

    pub fn npm_artifact(&self, path: &str) -> Result<Value, FirewallError> {
        let stripped = if path.starts_with("/npm/") {
            &path["/npm".len()..]
        } else if path.starts_with("/pnpm/") {
            &path["/pnpm".len()..]
        } else {
            path
        };
        let decoded = percent_decode_str(stripped)
            .decode_utf8()
            .map_err(|_| FirewallError::Invalid("Invalid npm artifact path".into()))?;
        if decoded.matches("/-/").count() != 1 || !decoded.starts_with('/') {
            return Err(FirewallError::Invalid("Invalid npm artifact path".into()));
        }
        let (name, filename) = decoded[1..]
            .split_once("/-/")
            .ok_or_else(|| FirewallError::Invalid("Invalid npm artifact path".into()))?;
        package_name("npm", name)?;
        if filename.is_empty() || filename.contains('/') || !filename.ends_with(".tgz") {
            return Err(FirewallError::Invalid(
                "Invalid npm artifact filename".into(),
            ));
        }
        if is_self_test("npm", name) {
            return Err(FirewallError::Blocked(self.verdict("npm", name, None)));
        }
        let upstream_url = format!("https://registry.npmjs.org/{}", quote_all(name));
        let metadata = self.upstream.metadata(&upstream_url, true)?;
        if metadata["name"].as_str() != Some(name) {
            return Err(FirewallError::Invalid("Package identity mismatch".into()));
        }
        let raw_versions = metadata["versions"]
            .as_object()
            .ok_or_else(|| FirewallError::Invalid("Missing versions".into()))?;
        let mut candidates = Vec::new();
        for (candidate, manifest_val) in raw_versions {
            let manifest = manifest_val
                .as_object()
                .ok_or_else(|| FirewallError::Invalid("Invalid manifest".into()))?;
            let tarball = manifest
                .get("dist")
                .and_then(|d| d.get("tarball"))
                .and_then(|t| t.as_str())
                .ok_or_else(|| FirewallError::Invalid("Missing tarball".into()))?;
            let url = artifact_url("npm", tarball)?;
            let parsed =
                Url::parse(&url).map_err(|_| FirewallError::Invalid("Invalid URL".into()))?;
            let url_path = percent_decode_str(parsed.path()).decode_utf8_lossy();
            if url_path == decoded {
                if manifest.get("name").and_then(|v| v.as_str()) != Some(name)
                    || manifest.get("version").and_then(|v| v.as_str()) != Some(candidate.as_str())
                {
                    return Err(FirewallError::Invalid("Version identity mismatch".into()));
                }
                candidates.push(json!({
                    "ecosystem": "npm",
                    "name": name,
                    "version": candidate,
                    "url": url,
                }));
            }
        }
        if candidates.is_empty() {
            return Err(FirewallError::Missing);
        }
        for item in &candidates {
            let ver = item["version"].as_str().unwrap_or("");
            let verdict = self.verdict("npm", name, Some(ver));
            if verdict["refused"].is_string() {
                return Err(FirewallError::Blocked(verdict));
            }
        }
        if candidates.len() != 1 {
            return Err(FirewallError::Invalid("Ambiguous artifact identity".into()));
        }
        Ok(candidates.remove(0))
    }

    pub fn pypi(&self, path: &str, base: &str) -> Result<Value, FirewallError> {
        let stripped = path
            .strip_prefix("/pypi/simple/")
            .unwrap_or(path)
            .trim_end_matches('/');
        let decoded = percent_decode_str(stripped)
            .decode_utf8()
            .map_err(|_| FirewallError::Invalid("Invalid PyPI path".into()))?;
        let name = package_name("PyPI", &decoded)?;
        if is_self_test("PyPI", &name) {
            return Err(FirewallError::Blocked(self.verdict("PyPI", &name, None)));
        }
        let upstream_url = format!("https://pypi.org/simple/{}/", quote_all(&name));
        let metadata = self.upstream.metadata(&upstream_url, false)?;
        let meta_name = metadata["name"]
            .as_str()
            .ok_or_else(|| FirewallError::Invalid("Package identity mismatch".into()))?;
        if package_name("PyPI", meta_name)? != name {
            return Err(FirewallError::Invalid("Package identity mismatch".into()));
        }
        let raw_files = metadata["files"]
            .as_array()
            .ok_or_else(|| FirewallError::Invalid("Missing files".into()))?;
        let mut files = Vec::with_capacity(raw_files.len());
        let mut blocked: HashMap<String, Value> = HashMap::new();
        let mut served: usize = 0;
        for item_val in raw_files {
            let item = item_val
                .as_object()
                .ok_or_else(|| FirewallError::Invalid("Invalid file entry".into()))?;
            let filename = item
                .get("filename")
                .and_then(|v| v.as_str())
                .ok_or_else(|| FirewallError::Invalid("Missing filename".into()))?;
            let parsed = if filename.ends_with(".whl") {
                parse_wheel_filename(filename)
            } else {
                parse_sdist_filename(filename)
            };
            // Long-lived projects still list eggs, Windows installers, `.tar.bz2` sdists
            // and pre-PEP 440 versions. A file whose release cannot be identified cannot
            // be checked against the feed, so it is left out rather than failing the
            // whole project or serving it unchecked.
            let candidate = match parsed {
                Ok((parsed_name, candidate)) if parsed_name == name => candidate,
                _ => continue,
            };
            let verdict = self.verdict("PyPI", &name, Some(&candidate));
            let mut rewritten = Map::new();
            for key in [
                "filename",
                "hashes",
                "requires-python",
                "yanked",
                "size",
                "upload-time",
            ] {
                if let Some(val) = item.get(key) {
                    rewritten.insert(key.to_string(), val.clone());
                }
            }
            if let Some(tier) = verdict["refused"].as_str() {
                blocked.insert(candidate.clone(), verdict.clone());
                rewritten.insert(
                    "yanked".into(),
                    Value::String(refusal_notice(tier).to_string()),
                );
                rewritten.insert(
                    "url".into(),
                    Value::String(self.refusal_link(base, &verdict, filename)),
                );
            } else {
                served += 1;
                let item_url = item
                    .get("url")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| FirewallError::Invalid("Missing file URL".into()))?;
                rewritten.insert(
                    "url".into(),
                    Value::String(self.link(base, "PyPI", &name, &candidate, item_url)?),
                );
            }
            files.push(Value::Object(rewritten));
        }
        if served == 0 && !blocked.is_empty() {
            let all_blocked: Vec<Value> = blocked.into_values().collect();
            return Err(FirewallError::Blocked(whole_package(&all_blocked)));
        }
        Ok(json!({
            "meta": {"api-version": "1.0"},
            "name": name,
            "files": files,
        }))
    }
}

static NPM_FAILURE_PATH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^/((?:@[^/]+/)?[^/]+)(?:/-/[^/]+|/[^/]+)?$").unwrap());

pub struct RegistryServer {
    pub firewall: Arc<Firewall>,
    pub port: u16,
    stop: Arc<AtomicBool>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl RegistryServer {
    pub fn start(firewall: Arc<Firewall>, port: u16) -> io::Result<Self> {
        let (listener, actual_port) = bind_loopback(port)?;
        let stop = Arc::new(AtomicBool::new(false));
        let slots = Arc::new(Semaphore::new(16));
        let fw = firewall.clone();
        let stop_clone = stop.clone();
        let handle = thread::Builder::new()
            .name("boxcop-registry-server".to_string())
            .spawn(move || {
                Self::serve_loop(listener, actual_port, fw, slots, stop_clone);
            })?;
        Ok(Self {
            firewall,
            port: actual_port,
            stop,
            handle: Mutex::new(Some(handle)),
        })
    }

    pub fn shutdown(&self) {
        if !self.stop.swap(true, Ordering::SeqCst) {
            wake_loopback(self.port);
        }
        if let Some(handle) = self.handle.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = handle.join();
        }
    }

    fn serve_loop(
        listener: TcpListener,
        port: u16,
        firewall: Arc<Firewall>,
        slots: Arc<Semaphore>,
        stop: Arc<AtomicBool>,
    ) {
        let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        for stream in listener.incoming() {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            let Ok(stream) = stream else {
                accept_backoff();
                continue;
            };
            // Over the limit the connection is closed unanswered; npm and pnpm retry.
            let Some(permit) = connections.try_acquire() else {
                continue;
            };
            let fw = firewall.clone();
            let sl = slots.clone();
            let _ = thread::Builder::new()
                .name("boxcop-registry-conn".to_string())
                .spawn(move || {
                    let _permit = permit;
                    handle_connection(stream, port, fw, sl);
                });
        }
    }
}

impl Drop for RegistryServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn respond_json(
    stream: &mut TcpStream,
    is_head: bool,
    status: u16,
    value: &Value,
    content_type: &str,
    reason: Option<&str>,
) {
    let body = canonical(value).unwrap_or_else(|_| b"{}".to_vec());
    let len_str = body.len().to_string();
    let headers = [
        ("Content-Type", content_type),
        ("Content-Length", len_str.as_str()),
        ("Cache-Control", "no-store"),
        ("X-Content-Type-Options", "nosniff"),
    ];
    let _ = write_http_response(
        stream,
        status,
        reason,
        &headers,
        if is_head { None } else { Some(&body) },
    );
}

fn record_registry_failure(
    firewall: &Firewall,
    req_path: &str,
    status: u16,
    message: &str,
    item: Option<&Value>,
    respond: Option<(&mut TcpStream, bool)>,
) {
    let (eco, raw_name) = if let Some(it) = item {
        (
            it.get("ecosystem").and_then(|v| v.as_str()),
            it.get("name")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
        )
    } else {
        let dec = percent_decode_str(req_path)
            .decode_utf8_lossy()
            .into_owned();
        if let Some(rest) = dec.strip_prefix("/pypi/simple/") {
            (Some("PyPI"), Some(rest.trim_end_matches('/').to_string()))
        } else {
            let trimmed = if let Some(r) = dec.strip_prefix("/npm/") {
                format!("/{r}")
            } else if let Some(r) = dec.strip_prefix("/pnpm/") {
                format!("/{r}")
            } else {
                dec.clone()
            };
            if req_path.starts_with("/npm/")
                || req_path.starts_with("/pnpm/")
                || trimmed.contains("/-/")
            {
                match NPM_FAILURE_PATH_RE.captures(&trimmed) {
                    Some(cap) => (Some("npm"), Some(cap[1].to_string())),
                    None => (None, None),
                }
            } else {
                (None, None)
            }
        }
    };
    let valid_name = match (eco, raw_name) {
        (Some(e), Some(n)) => package_name(e, &n).ok(),
        _ => None,
    };
    if let (Some(ref name), Some(ref log)) = (&valid_name, &firewall.log) {
        let eco_str = eco.unwrap_or("");
        let mut entry = Map::new();
        entry.insert("kind".into(), Value::String("registry_failure".into()));
        entry.insert("ecosystem".into(), Value::String(eco_str.into()));
        entry.insert("package".into(), Value::String(name.clone()));
        entry.insert("message".into(), Value::String(message.into()));
        let key = format!("failure|{eco_str}|{name}|{message}");
        log.append(entry, Some(&key));
    }
    if let Some((stream, is_head)) = respond {
        respond_json(
            stream,
            is_head,
            status,
            &json!({"error": message, "package": valid_name}),
            "application/json",
            Some(message),
        );
    }
}

fn handle_connection(
    mut stream: TcpStream,
    port: u16,
    firewall: Arc<Firewall>,
    slots: Arc<Semaphore>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let Ok(read_clone) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(read_clone);
    let Ok(Some(req)) = read_http_request(&mut reader) else {
        return;
    };
    handle_request(&req, &mut stream, port, &firewall, &slots);
    let _ = stream.flush();
    // Graceful HTTP/1.1 teardown (RFC 7230 §6.6): half-close write and drain a small
    // bounded pending request body so the OS sends FIN rather than RST on rejected POSTs.
    let _ = stream.shutdown(std::net::Shutdown::Write);
    let _ = reader
        .get_ref()
        .set_read_timeout(Some(Duration::from_millis(200)));
    let mut discard = [0u8; 4096];
    let mut drained = 0usize;
    while drained < 65536 {
        match reader.read(&mut discard) {
            Ok(0) | Err(_) => break,
            Ok(n) => drained += n,
        }
    }
}

fn is_scoped_npm_target(target: &str) -> bool {
    let decoded = percent_decode_str(target).decode_utf8_lossy();
    let stripped = decoded
        .strip_prefix("/npm/")
        .or_else(|| decoded.strip_prefix("/pnpm/"))
        .or_else(|| decoded.strip_prefix('/'))
        .unwrap_or(&decoded);
    stripped.starts_with('@')
}

fn handle_request(
    req: &HttpRequest,
    stream: &mut TcpStream,
    port: u16,
    firewall: &Firewall,
    slots: &Arc<Semaphore>,
) {
    if !matches!(req.method.as_str(), "GET" | "HEAD") {
        respond_json(
            stream,
            false,
            501,
            &json!({
                "error": "BoxCop's local registry proxy is read-only. Pass --registry=https://registry.npmjs.org/ or set publishConfig.registry for write requests."
            }),
            "application/json",
            Some("BoxCop local registry proxy is read-only"),
        );
        return;
    }
    let is_head = req.method == "HEAD";
    let expected_host = format!("127.0.0.1:{port}");
    let content_length_ok = matches!(req.header("Content-Length"), None | Some("0"));
    if req.header("Host") != Some(expected_host.as_str())
        || req.header_count("Host") != 1
        || req.header("Origin").is_some()
        || req.header("Transfer-Encoding").is_some()
        || !content_length_ok
    {
        respond_json(
            stream,
            is_head,
            400,
            &json!({"error": "Only credential-free local registry requests are supported"}),
            "application/json",
            None,
        );
        return;
    }
    if req.header("Authorization").is_some() || req.header("Cookie").is_some() {
        let (message, reason) = if req.header("Authorization").is_some() {
            (
                "BoxCop's local registry proxy does not accept credentials. Scope auth tokens to their registry host in .npmrc (for example //registry.example/:_authToken=...) or bypass the proxy for authenticated requests.",
                Some("Credentials not accepted by BoxCop local proxy"),
            )
        } else {
            (
                "Only credential-free local registry requests are supported",
                None,
            )
        };
        respond_json(
            stream,
            is_head,
            400,
            &json!({"error": message}),
            "application/json",
            reason,
        );
        return;
    }
    let target = req.target.as_str();
    if target.len() > 8192
        || target.contains('?')
        || !target.starts_with('/')
        || target.starts_with("//")
    {
        respond_json(
            stream,
            is_head,
            400,
            &json!({"error": "Unsupported request target"}),
            "application/json",
            None,
        );
        return;
    }
    let Some(_slot_guard) = slots.try_acquire() else {
        record_registry_failure(
            firewall,
            target,
            503,
            "BoxCop registry is busy. Retry the install shortly.",
            None,
            Some((stream, is_head)),
        );
        return;
    };
    let base = format!("http://{expected_host}");
    let mut current_item: Option<Value> = None;

    let outcome: Result<(), FirewallError> = (|| {
        if target == "/status" {
            let mut status_val = firewall
                .store
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .status();
            if let Some(obj) = status_val.as_object_mut() {
                obj.insert(
                    "blocked_requests".into(),
                    Value::Number(firewall.block_count().into()),
                );
                obj.insert(
                    "scope".into(),
                    Value::String("Public npm/PyPI requests routed through this proxy only".into()),
                );
            }
            respond_json(stream, is_head, 200, &status_val, "application/json", None);
            return Ok(());
        }
        if target.starts_with("/refused/") {
            let verdict = firewall.refusal(target)?;
            if verdict["refused"].is_string() {
                return Err(FirewallError::Blocked(verdict));
            }
            respond_json(
                stream,
                is_head,
                409,
                &json!({"error": "This release is no longer blocked. Run the install again."}),
                "application/json",
                None,
            );
            return Ok(());
        }
        let decoded_target = percent_decode_str(target).decode_utf8_lossy();
        if decoded_target.contains("/-/") {
            let item = firewall.npm_artifact(target)?;
            current_item = Some(item.clone());
            return stream_artifact_response(stream, is_head, target, firewall, &item);
        }
        if target.starts_with("/npm/") || target.starts_with("/pnpm/") {
            let accept = req.header("Accept").unwrap_or("");
            let preferred = accept.split(',').next().unwrap_or("");
            let (media_type, parameter) = preferred.split_once(';').unwrap_or((preferred, ""));
            let compact = media_type.trim() == NPM_INSTALL_MEDIA_TYPE
                && matches!(parameter.trim(), "" | "q=1" | "q=1.0");
            let pnpm_client = req
                .header("User-Agent")
                .is_some_and(|ua| ua.contains("pnpm/"));
            let value = firewall.npm(target, &base, pnpm_client, compact)?;
            respond_json(stream, is_head, 200, &value, "application/json", None);
            return Ok(());
        }
        if target.starts_with("/pypi/simple/") {
            let value = firewall.pypi(target, &base)?;
            respond_json(
                stream,
                is_head,
                200,
                &value,
                "application/vnd.pypi.simple.v1+json",
                None,
            );
            return Ok(());
        }
        if target.starts_with("/artifacts/") {
            let item = firewall.resolve(target)?;
            current_item = Some(item.clone());
            let eco = item["ecosystem"].as_str().unwrap_or("");
            let name = item["name"].as_str().unwrap_or("");
            let ver = item["version"].as_str();
            let verdict = firewall.verdict(eco, name, ver);
            if verdict["refused"].is_string() {
                return Err(FirewallError::Blocked(verdict));
            }
            return stream_artifact_response(stream, is_head, target, firewall, &item);
        }
        respond_json(
            stream,
            is_head,
            404,
            &json!({"error": "Unsupported registry endpoint"}),
            "application/json",
            None,
        );
        Ok(())
    })();

    if let Err(err) = outcome {
        match err {
            FirewallError::Blocked(verdict) => {
                firewall.record_blocked(&verdict);
                let tier = verdict["refused"].as_str().unwrap_or("confirmed");
                let code = refusal_code(tier);
                let message = refusal_message(&verdict);
                let reports: Vec<Value> = verdict["reports"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .map(|row| {
                                json!({
                                    "source": row["source"],
                                    "id": row["id"],
                                    "url": row["url"],
                                })
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let sanitized_reason: String = message
                    .chars()
                    .take(500)
                    .map(|c| {
                        if c.is_ascii_graphic() || c == ' ' {
                            c
                        } else {
                            '?'
                        }
                    })
                    .collect();
                let reason = format!("{code} - {sanitized_reason}");
                respond_json(
                    stream,
                    is_head,
                    403,
                    &json!({"error": code, "message": message, "reports": reports}),
                    "application/json",
                    Some(&reason),
                );
            }
            FirewallError::Missing => {
                respond_json(
                    stream,
                    is_head,
                    404,
                    &json!({"error": "Release not found"}),
                    "application/json",
                    None,
                );
            }
            FirewallError::Upstream(UpstreamError::Status(404)) => {
                let (message, reason) = if is_scoped_npm_target(target) {
                    (
                        "Package not found on public registry.npmjs.org. BoxCop's proxy does not forward credentials; configure @scope:registry for a separate private registry, or set registry=https://registry.npmjs.org/ for private npmjs.org packages.",
                        Some("Not Found on public npmjs.org (BoxCop proxy is unauthenticated)"),
                    )
                } else {
                    ("Package or artifact not found upstream", None)
                };
                respond_json(
                    stream,
                    is_head,
                    404,
                    &json!({"error": message}),
                    "application/json",
                    reason,
                );
            }
            FirewallError::Upstream(UpstreamError::Status(_)) => {
                record_registry_failure(
                    firewall,
                    target,
                    502,
                    "Upstream registry unavailable. Retry the install shortly.",
                    current_item.as_ref(),
                    Some((stream, is_head)),
                );
            }
            FirewallError::Upstream(UpstreamError::SizeLimit(msg)) => {
                let full = format!("{msg}. Check for a BoxCop update.");
                record_registry_failure(
                    firewall,
                    target,
                    502,
                    &full,
                    current_item.as_ref(),
                    Some((stream, is_head)),
                );
            }
            FirewallError::Upstream(UpstreamError::Transport(_)) => {
                record_registry_failure(
                    firewall,
                    target,
                    502,
                    "Registry connection failed. Retry the install shortly.",
                    current_item.as_ref(),
                    Some((stream, is_head)),
                );
            }
            FirewallError::Upstream(UpstreamError::Invalid(_)) | FirewallError::Invalid(_) => {
                record_registry_failure(
                    firewall,
                    target,
                    502,
                    "BoxCop could not validate the registry request or response. Check for a BoxCop update.",
                    current_item.as_ref(),
                    Some((stream, is_head)),
                );
            }
        }
    }
}

fn stream_artifact_response(
    stream: &mut TcpStream,
    is_head: bool,
    target: &str,
    firewall: &Firewall,
    item: &Value,
) -> Result<(), FirewallError> {
    let url = item["url"]
        .as_str()
        .ok_or_else(|| FirewallError::Invalid("Missing artifact URL".into()))?;
    let mut art = firewall
        .upstream
        .stream_artifact(if is_head { "HEAD" } else { "GET" }, url)?;
    if let Some(size) = art.content_length {
        if size > ARTIFACT_LIMIT {
            return Err(FirewallError::Upstream(UpstreamError::SizeLimit(
                "Artifact exceeds size limit of 1 GiB".into(),
            )));
        }
    }
    let eco = item["ecosystem"].as_str().unwrap_or("");
    let name = item["name"].as_str().unwrap_or("");
    let ver = item["version"].as_str();
    let verdict = firewall.verdict(eco, name, ver);
    if verdict["refused"].is_string() {
        return Err(FirewallError::Blocked(verdict));
    }
    let len_str = art.content_length.map(|s| s.to_string());
    let mut headers = vec![
        ("Content-Type", "application/octet-stream"),
        ("Cache-Control", "no-store"),
    ];
    if let Some(ref ls) = len_str {
        if !art.has_content_encoding {
            headers.push(("Content-Length", ls.as_str()));
        }
    }
    if write_http_response(stream, 200, None, &headers, None).is_err() {
        return Ok(());
    }
    if is_head {
        return Ok(());
    }
    let mut total: u64 = 0;
    let mut buf = [0u8; 65536];
    loop {
        match art.reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total += n as u64;
                if total > ARTIFACT_LIMIT {
                    record_registry_failure(
                        firewall,
                        target,
                        502,
                        "Artifact exceeds size limit of 1 GiB.",
                        Some(item),
                        None,
                    );
                    break;
                }
                if stream.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            Err(_) => {
                record_registry_failure(
                    firewall,
                    target,
                    502,
                    "Registry download interrupted. Retry the install.",
                    Some(item),
                    None,
                );
                break;
            }
        }
    }
    let _ = stream.flush();
    Ok(())
}

fn refresh_conditional_inner<F>(
    store: &RwLock<PolicyStore>,
    url_str: &str,
    allow_loopback_http: bool,
    fetch: F,
) -> Result<(), String>
where
    F: FnOnce(&str, Option<&str>) -> Result<ConditionalDownload, String>,
{
    let parsed = Url::parse(url_str).map_err(|_| "Snapshot updates require HTTPS".to_string())?;
    let scheme_ok = if allow_loopback_http {
        parsed.scheme() == "https"
            || (parsed.scheme() == "http" && parsed.host_str() == Some("127.0.0.1"))
    } else {
        parsed.scheme() == "https"
    };
    if !scheme_ok || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Snapshot updates require HTTPS".into());
    }
    let if_none_match = store
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .etag_for_url(url_str)
        .map(str::to_string);
    let result = fetch(url_str, if_none_match.as_deref());
    let mut guard = store.write().unwrap_or_else(|e| e.into_inner());
    match result {
        Ok(ConditionalDownload::NotModified { etag }) => {
            if guard.disk_matches_verified() {
                guard.error = None;
                if let Some(new_etag) = etag {
                    guard.record_etag(url_str, Some(&new_etag));
                }
            } else {
                guard.clear_etag();
                guard.error = Some("Update failed; retaining last verified policy".to_string());
            }
        }
        Ok(ConditionalDownload::Modified(resp)) => match guard.install(&resp.body) {
            Ok(()) => {
                let etag = resp.headers.get("etag").map(String::as_str);
                guard.record_etag(url_str, etag);
            }
            Err(_) => {
                guard.error = Some("Update failed; retaining last verified policy".to_string());
            }
        },
        Err(_) => {
            guard.error = Some("Update failed; retaining last verified policy".to_string());
        }
    }
    Ok(())
}

pub fn refresh_conditional_with<F>(
    store: &RwLock<PolicyStore>,
    url_str: &str,
    fetch: F,
) -> Result<(), String>
where
    F: FnOnce(&str, Option<&str>) -> Result<ConditionalDownload, String>,
{
    refresh_conditional_inner(store, url_str, false, fetch)
}

pub fn refresh_with<F>(store: &RwLock<PolicyStore>, url_str: &str, fetch: F) -> Result<(), String>
where
    F: FnOnce(&str) -> Result<Vec<u8>, String>,
{
    refresh_conditional_with(store, url_str, |u, _| {
        fetch(u).map(|body| {
            ConditionalDownload::Modified(DownloadResponse {
                body,
                headers: HashMap::new(),
            })
        })
    })
}

pub fn refresh(store: &RwLock<PolicyStore>, url_str: &str) -> Result<(), String> {
    refresh_conditional_with(store, url_str, |u, etag| {
        download_conditional(u, MAX_BYTES, etag)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs_util::now_iso_utc;
    use crate::package_intelligence::{report, sign, SCHEMA};
    use crate::package_transport::download_conditional_loopback_for_test;
    use ed25519_dalek::SigningKey;
    use sha2::Digest;
    use std::collections::VecDeque;
    use tempfile::TempDir;

    struct FixtureResponse {
        status: u16,
        etag: Option<String>,
        body: Vec<u8>,
    }

    struct HttpFeedFixture {
        url: String,
        received_if_none_match: Arc<Mutex<Vec<Option<String>>>>,
        responses: Arc<Mutex<VecDeque<FixtureResponse>>>,
        shutdown: Arc<AtomicBool>,
        port: u16,
        handle: Option<JoinHandle<()>>,
    }

    impl HttpFeedFixture {
        fn start(path: &str, initial: Vec<FixtureResponse>) -> Self {
            let (listener, port) = bind_loopback(0).unwrap();
            let responses = Arc::new(Mutex::new(VecDeque::from(initial)));
            let received = Arc::new(Mutex::new(Vec::new()));
            let shutdown = Arc::new(AtomicBool::new(false));
            let resp_clone = responses.clone();
            let recv_clone = received.clone();
            let stop_clone = shutdown.clone();
            let handle = thread::spawn(move || {
                while !stop_clone.load(Ordering::Acquire) {
                    let Ok((mut stream, _)) = listener.accept() else {
                        break;
                    };
                    if stop_clone.load(Ordering::Acquire) {
                        break;
                    }
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let Ok(Some(req)) = read_http_request(&mut BufReader::new(&stream)) else {
                        continue;
                    };
                    let inm = req.header("If-None-Match").map(str::to_string);
                    recv_clone.lock().unwrap().push(inm);
                    let next = resp_clone
                        .lock()
                        .unwrap()
                        .pop_front()
                        .unwrap_or(FixtureResponse {
                            status: 500,
                            etag: None,
                            body: b"no response queued".to_vec(),
                        });
                    let mut headers = Vec::new();
                    if let Some(etag) = next.etag {
                        headers.push(("ETag".to_string(), etag));
                    }
                    let reason = match next.status {
                        200 => "OK",
                        304 => "Not Modified",
                        _ => "Error",
                    };
                    let mut head = format!("HTTP/1.1 {} {}\r\n", next.status, reason);
                    for (k, v) in headers {
                        head.push_str(&format!("{k}: {v}\r\n"));
                    }
                    if next.status != 304 {
                        head.push_str(&format!(
                            "Content-Type: application/json\r\nContent-Length: {}\r\n",
                            next.body.len()
                        ));
                    }
                    head.push_str("Connection: close\r\n\r\n");
                    let _ = stream.write_all(head.as_bytes());
                    if next.status != 304 && !next.body.is_empty() {
                        let _ = stream.write_all(&next.body);
                    }
                    let _ = stream.flush();
                }
            });
            Self {
                url: format!("http://127.0.0.1:{port}{path}"),
                received_if_none_match: received,
                responses,
                shutdown,
                port,
                handle: Some(handle),
            }
        }

        fn push(&self, resp: FixtureResponse) {
            self.responses.lock().unwrap().push_back(resp);
        }

        fn recorded_headers(&self) -> Vec<Option<String>> {
            self.received_if_none_match.lock().unwrap().clone()
        }
    }

    impl Drop for HttpFeedFixture {
        fn drop(&mut self) {
            self.shutdown.store(true, Ordering::Release);
            wake_loopback(self.port);
            if let Some(h) = self.handle.take() {
                let _ = h.join();
            }
        }
    }

    fn signed_feed(key: &SigningKey, sequence: i64, pkg: &str, ver: &str) -> Vec<u8> {
        let row = report(
            "datadog",
            &format!("DD-{pkg}-{sequence}"),
            "npm",
            pkg,
            vec![json!({"kind": "exact", "versions": [ver]})],
            "block",
            None,
            &[],
            None,
            None,
            None,
        )
        .unwrap();
        let payload = json!({
            "schema": SCHEMA,
            "sequence": sequence,
            "generated_at": now_iso_utc(),
            "sources": {},
            "records": [row],
            "unknown_policy": "allow",
            "release_age_policy": null,
        });
        sign(&payload, key).unwrap()
    }

    fn refresh_fixture(store: &RwLock<PolicyStore>, url: &str) {
        refresh_conditional_inner(store, url, true, |u, etag| {
            download_conditional_loopback_for_test(u, MAX_BYTES, etag)
        })
        .unwrap();
    }

    #[test]
    fn conditional_feed_refresh_handles_200_304_changed_200_rejected_and_missing_cache() {
        let dir = TempDir::new().unwrap();
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let wrong_key = SigningKey::from_bytes(&[9u8; 32]);
        let feed_v1 = signed_feed(&key, 1, "evil-one", "1.0.0");
        let feed_v2 = signed_feed(&key, 2, "evil-two", "2.0.0");
        let bad_feed = signed_feed(&wrong_key, 3, "evil-three", "3.0.0");

        let fixture = HttpFeedFixture::start(
            "/policy.json",
            vec![
                // 1. Initial 200 with ETag
                FixtureResponse {
                    status: 200,
                    etag: Some("\"etag-v1\"".into()),
                    body: feed_v1.clone(),
                },
                // 2. Subsequent 304 Not Modified
                FixtureResponse {
                    status: 304,
                    etag: Some("\"etag-v1\"".into()),
                    body: Vec::new(),
                },
                // 3. Changed 200 with new signed feed + ETag
                FixtureResponse {
                    status: 200,
                    etag: Some("W/\"etag-v2\"".into()),
                    body: feed_v2.clone(),
                },
                // 4. Changed 200 with invalid signature + new ETag (must be rejected)
                FixtureResponse {
                    status: 200,
                    etag: Some("\"etag-bad\"".into()),
                    body: bad_feed,
                },
                // 5. After rejecting bad feed, client still sends v2's ETag and gets 304
                FixtureResponse {
                    status: 304,
                    etag: None,
                    body: Vec::new(),
                },
            ],
        );

        let policy_path = dir.path().join("policy.json");
        let store = RwLock::new(
            PolicyStore::open(&policy_path, key.verifying_key().to_bytes().to_vec()).unwrap(),
        );

        // 1. Initial 200 (unconditional)
        refresh_fixture(&store, &fixture.url);
        {
            let guard = store.read().unwrap();
            let pol = guard.policy.as_ref().unwrap();
            assert_eq!(pol.sequence(), 1);
            assert_eq!(pol.assess("npm", "evil-one", "1.0.0")["decision"], "block");
            assert!(guard.error.is_none());
            assert_eq!(guard.etag_for_url(&fixture.url), Some("\"etag-v1\""));
        }

        // 2. 304 Not Modified keeps policy and ETag
        refresh_fixture(&store, &fixture.url);
        {
            let guard = store.read().unwrap();
            assert_eq!(guard.policy.as_ref().unwrap().sequence(), 1);
            assert!(guard.error.is_none());
            assert_eq!(guard.etag_for_url(&fixture.url), Some("\"etag-v1\""));
        }

        // 3. Changed 200 verifies signature and installs sequence 2
        refresh_fixture(&store, &fixture.url);
        {
            let guard = store.read().unwrap();
            let pol = guard.policy.as_ref().unwrap();
            assert_eq!(pol.sequence(), 2);
            assert_eq!(pol.assess("npm", "evil-two", "2.0.0")["decision"], "block");
            assert!(guard.error.is_none());
            assert_eq!(guard.etag_for_url(&fixture.url), Some("W/\"etag-v2\""));
        }

        // 4. Rejected 200 (wrong signing key) leaves sequence 2 usable and does not save bad ETag
        refresh_fixture(&store, &fixture.url);
        {
            let guard = store.read().unwrap();
            let pol = guard.policy.as_ref().unwrap();
            assert_eq!(pol.sequence(), 2);
            assert_eq!(pol.assess("npm", "evil-two", "2.0.0")["decision"], "block");
            assert_eq!(
                pol.assess("npm", "evil-three", "3.0.0")["decision"],
                "unknown"
            );
            assert!(guard.error.is_some());
            assert_eq!(guard.etag_for_url(&fixture.url), Some("W/\"etag-v2\""));
        }

        // 5. Next 304 clears the transient error and keeps sequence 2 + v2 ETag
        refresh_fixture(&store, &fixture.url);
        {
            let guard = store.read().unwrap();
            assert_eq!(guard.policy.as_ref().unwrap().sequence(), 2);
            assert!(guard.error.is_none());
            assert_eq!(guard.etag_for_url(&fixture.url), Some("W/\"etag-v2\""));
        }

        // 6. Restart persistence: reopening PolicyStore preserves the ETag for the same URL
        fixture.push(FixtureResponse {
            status: 304,
            etag: None,
            body: Vec::new(),
        });
        let reopened = RwLock::new(
            PolicyStore::open(&policy_path, key.verifying_key().to_bytes().to_vec()).unwrap(),
        );
        assert_eq!(
            reopened.read().unwrap().etag_for_url(&fixture.url),
            Some("W/\"etag-v2\"")
        );
        assert_eq!(
            reopened
                .read()
                .unwrap()
                .etag_for_url(&format!("http://127.0.0.1:{}/other.json", fixture.port)),
            None
        );
        refresh_fixture(&reopened, &fixture.url);
        assert!(reopened.read().unwrap().error.is_none());

        // 7. Missing local cache on disk forces an unconditional download and restores policy.json
        std::fs::remove_file(&policy_path).unwrap();
        fixture.push(FixtureResponse {
            status: 200,
            etag: Some("\"etag-v2-restored\"".into()),
            body: feed_v2.clone(),
        });
        refresh_fixture(&reopened, &fixture.url);
        assert!(policy_path.is_file());
        assert_eq!(
            reopened.read().unwrap().etag_for_url(&fixture.url),
            Some("\"etag-v2-restored\"")
        );

        // 8. Missing local cache at startup (stale .etag without policy.json) also downloads unconditionally
        std::fs::remove_file(&policy_path).unwrap();
        assert!(dir.path().join("policy.json.etag").is_file());
        let cold = RwLock::new(
            PolicyStore::open(&policy_path, key.verifying_key().to_bytes().to_vec()).unwrap(),
        );
        assert_eq!(cold.read().unwrap().etag_for_url(&fixture.url), None);
        fixture.push(FixtureResponse {
            status: 200,
            etag: None, // Server without an ETag
            body: feed_v2.clone(),
        });
        refresh_fixture(&cold, &fixture.url);
        {
            let guard = cold.read().unwrap();
            assert_eq!(guard.policy.as_ref().unwrap().sequence(), 2);
            assert!(guard.error.is_none());
            assert_eq!(guard.etag_for_url(&fixture.url), None);
        }

        // 9. Server without an ETag continues to work on subsequent refreshes (no If-None-Match)
        let feed_v3 = signed_feed(&key, 3, "evil-four", "4.0.0");
        fixture.push(FixtureResponse {
            status: 200,
            etag: None,
            body: feed_v3,
        });
        refresh_fixture(&cold, &fixture.url);
        {
            let guard = cold.read().unwrap();
            assert_eq!(guard.policy.as_ref().unwrap().sequence(), 3);
            assert!(guard.error.is_none());
            assert_eq!(guard.etag_for_url(&fixture.url), None);
        }

        assert_eq!(
            fixture.recorded_headers(),
            vec![
                None,
                Some("\"etag-v1\"".into()),
                Some("\"etag-v1\"".into()),
                Some("W/\"etag-v2\"".into()),
                Some("W/\"etag-v2\"".into()),
                Some("W/\"etag-v2\"".into()),
                None,
                None,
                None,
            ]
        );
    }

    #[test]
    fn unconditional_request_rejects_unexpected_304_and_production_rejects_http() {
        let dir = TempDir::new().unwrap();
        let key = SigningKey::from_bytes(&[11u8; 32]);
        let fixture = HttpFeedFixture::start(
            "/policy.json",
            vec![FixtureResponse {
                status: 304,
                etag: Some("\"bogus\"".into()),
                body: Vec::new(),
            }],
        );
        let store = RwLock::new(
            PolicyStore::open(
                dir.path().join("policy.json"),
                key.verifying_key().to_bytes().to_vec(),
            )
            .unwrap(),
        );
        refresh_fixture(&store, &fixture.url);
        assert!(store.read().unwrap().policy.is_none());
        assert!(store.read().unwrap().error.is_some());

        // Production entry points still strictly require HTTPS.
        assert!(refresh(&store, &fixture.url).is_err());
        assert!(download_conditional(&fixture.url, MAX_BYTES, None).is_err());
    }

    #[test]
    fn etag_is_not_reused_when_disk_cache_diverges_or_sidecar_is_tampered() {
        let dir = TempDir::new().unwrap();
        let key = SigningKey::from_bytes(&[13u8; 32]);
        let public = key.verifying_key().to_bytes().to_vec();
        let feed_v1 = signed_feed(&key, 1, "evil-one", "1.0.0");
        let feed_v2 = signed_feed(&key, 2, "evil-two", "2.0.0");
        let url = "https://example.invalid/policy.json";
        let policy_path = dir.path().join("policy.json");
        let sidecar = dir.path().join("policy.json.etag");

        let store = RwLock::new(PolicyStore::open(&policy_path, public.clone()).unwrap());
        refresh_conditional_with(&store, url, |_, inm| {
            assert_eq!(inm, None);
            Ok(ConditionalDownload::Modified(DownloadResponse {
                body: feed_v1.clone(),
                headers: HashMap::from([("etag".to_string(), "\"v1\"".to_string())]),
            }))
        })
        .unwrap();
        assert_eq!(store.read().unwrap().etag_for_url(url), Some("\"v1\""));

        // Another valid signed policy replaces the file on disk: the in-memory ETag no
        // longer describes the cache, so the next request must be unconditional and a
        // 304 must not be accepted as confirming the cache.
        std::fs::write(&policy_path, &feed_v2).unwrap();
        assert_eq!(store.read().unwrap().etag_for_url(url), None);
        refresh_conditional_with(&store, url, |_, inm| {
            assert_eq!(inm, None);
            Ok(ConditionalDownload::NotModified { etag: None })
        })
        .unwrap();
        assert!(store.read().unwrap().error.is_some());
        assert!(!sidecar.exists());

        // Sidecar binding: a sidecar for a different policy digest, an injected header
        // value, or an oversized file is ignored on open.
        std::fs::write(&policy_path, &feed_v1).unwrap();
        let v1_sha = hex::encode(Sha256::digest(&feed_v1));
        let write_sidecar = |etag: &str, sha: &str| {
            std::fs::write(
                &sidecar,
                serde_json::to_vec(&json!({"url": url, "etag": etag, "policy_sha256": sha}))
                    .unwrap(),
            )
            .unwrap();
        };
        let reopen = || PolicyStore::open(&policy_path, public.clone()).unwrap();

        write_sidecar("\"v1\"", &v1_sha);
        assert_eq!(reopen().etag_for_url(url), Some("\"v1\""));
        assert_eq!(
            reopen().etag_for_url("https://example.invalid/other.json"),
            None
        );

        write_sidecar("\"v1\"", &hex::encode(Sha256::digest(&feed_v2)));
        assert_eq!(reopen().etag_for_url(url), None);

        write_sidecar("\"v1\"\r\nX-Injected: 1", &v1_sha);
        assert_eq!(reopen().etag_for_url(url), None);

        std::fs::write(&sidecar, vec![b' '; 8192]).unwrap();
        assert_eq!(reopen().etag_for_url(url), None);
    }
}
