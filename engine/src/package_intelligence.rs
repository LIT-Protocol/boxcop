//! Offline, ecosystem-aware malware policy and authenticated snapshot storage.

use crate::fs_util::{atomic_write, now_iso_utc, parse_timestamp};
use crate::json_util::{as_exact_i64, canonical};
use base64::Engine as _;
use chrono::Utc;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use node_semver::{Range as NpmRange, Version as NpmVersion};
use pep440_rs::{Version as PyVersion, VersionSpecifiers as PySpecifiers};
use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::LazyLock;

pub const SCHEMA: &str = "boxcop.package-policy.v1";
pub const MAX_BYTES: usize = 128 * 1024 * 1024;
pub const MAX_PAYLOAD_BYTES: usize = 512 * 1024 * 1024;
pub const MAX_RECORDS: usize = 1_000_000;
pub const COMPRESSED_CONTEXT: &[u8] = b"boxcop.package-policy.zlib.v1\x00";

pub const APACHE_2_LICENSE: &str = include_str!("../assets/package-intelligence/Apache-2.0.txt");
pub const CC_BY_4_LICENSE: &str = include_str!("../assets/package-intelligence/CC-BY-4.0.txt");
pub const NOTICE_TEXT: &str = include_str!("../assets/package-intelligence/NOTICE.txt");
pub const REVIEWED_MALWARE_JSON: &str =
    include_str!("../assets/package-intelligence/reviewed-malware.json");

pub fn source_info(source: &str) -> Option<(&'static str, &'static str)> {
    match source {
        "openssf" => Some(("Apache-2.0", "https://github.com/ossf/malicious-packages")),
        "github" => Some(("CC-BY-4.0", "https://github.com/github/advisory-database")),
        "datadog" => Some((
            "Apache-2.0",
            "https://github.com/DataDog/malicious-software-packages-dataset",
        )),
        _ => None,
    }
}

static NPM_OP_SPACE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"([<>=~^]+)\s+").unwrap());

fn is_npm_seg(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

pub fn package_name(ecosystem: &str, name: &str) -> Result<String, String> {
    if name.len() > 214 {
        return Err("Invalid package name".into());
    }
    match ecosystem {
        "PyPI" => {
            let bytes = name.as_bytes();
            if bytes.is_empty()
                || !bytes[0].is_ascii_alphanumeric()
                || !bytes[bytes.len() - 1].is_ascii_alphanumeric()
                || !bytes
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            {
                return Err("Invalid Python package name".into());
            }
            let mut out = String::with_capacity(bytes.len());
            let mut in_sep = false;
            for &b in bytes {
                if matches!(b, b'.' | b'_' | b'-') {
                    if !in_sep {
                        out.push('-');
                        in_sep = true;
                    }
                } else {
                    out.push(b.to_ascii_lowercase() as char);
                    in_sep = false;
                }
            }
            Ok(out)
        }
        "npm" => {
            let valid = if let Some(rest) = name.strip_prefix('@') {
                rest.split_once('/')
                    .map(|(scope, pkg)| is_npm_seg(scope) && is_npm_seg(pkg))
                    .unwrap_or(false)
            } else {
                is_npm_seg(name)
            };
            if !valid {
                return Err("Invalid npm package name".into());
            }
            Ok(name.to_string())
        }
        _ => Err("Unsupported ecosystem".into()),
    }
}

fn cmp_decimal(a: &str, b: &str) -> std::cmp::Ordering {
    let a = a.trim_start_matches('0');
    let b = b.trim_start_matches('0');
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn valid_semver_num(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| b.is_ascii_digit())
        && (s.len() == 1 || !s.starts_with('0'))
}

fn valid_semver_ident(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

#[derive(Debug, Clone)]
pub enum PreId {
    Numeric(String),
    Alpha(String),
}

impl PartialEq for PreId {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == std::cmp::Ordering::Equal
    }
}

impl Eq for PreId {}

impl PartialOrd for PreId {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for PreId {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        match (self, other) {
            (PreId::Numeric(a), PreId::Numeric(b)) => cmp_decimal(a, b),
            (PreId::Numeric(_), PreId::Alpha(_)) => std::cmp::Ordering::Less,
            (PreId::Alpha(_), PreId::Numeric(_)) => std::cmp::Ordering::Greater,
            (PreId::Alpha(a), PreId::Alpha(b)) => a.cmp(b),
        }
    }
}

/// Arbitrary-precision SemVer 2.0 version matching Python's `semantic_version.Version`.
/// Required because real-world dependency-confusion malware publishes versions such as
/// `999999999999999.0.0` or `8999999999999999.99999999.99999999999`, which exceed
/// `node-semver`'s fixed integer limits.
#[derive(Debug, Clone)]
pub struct NpmSemVer {
    pub raw: String,
    pub major: String,
    pub minor: String,
    pub patch: String,
    pub prerelease: Vec<PreId>,
}

impl NpmSemVer {
    pub fn parse(value: &str) -> Result<Self, String> {
        if value.is_empty() || value.len() > 128 {
            return Err("Invalid version".into());
        }
        if value.starts_with('v') || value.starts_with('V') || value.starts_with('=') {
            return Err("Invalid version".into());
        }
        let (before_build, build) = match value.split_once('+') {
            Some((left, right)) => (left, Some(right)),
            None => (value, None),
        };
        if let Some(b) = build {
            if b.is_empty() || !b.split('.').all(valid_semver_ident) {
                return Err("Invalid version".into());
            }
        }
        let (core, pre_str) = match before_build.split_once('-') {
            Some((left, right)) => (left, Some(right)),
            None => (before_build, None),
        };
        let mut parts = core.split('.');
        let major = parts.next().ok_or_else(|| "Invalid version".to_string())?;
        let minor = parts.next().ok_or_else(|| "Invalid version".to_string())?;
        let patch = parts.next().ok_or_else(|| "Invalid version".to_string())?;
        if parts.next().is_some()
            || !valid_semver_num(major)
            || !valid_semver_num(minor)
            || !valid_semver_num(patch)
        {
            return Err("Invalid version".into());
        }
        let mut prerelease = Vec::new();
        if let Some(pre) = pre_str {
            if pre.is_empty() {
                return Err("Invalid version".into());
            }
            for seg in pre.split('.') {
                if !valid_semver_ident(seg) {
                    return Err("Invalid version".into());
                }
                if seg.bytes().all(|b| b.is_ascii_digit()) {
                    if seg.len() > 1 && seg.starts_with('0') {
                        return Err("Invalid version".into());
                    }
                    prerelease.push(PreId::Numeric(seg.to_string()));
                } else {
                    prerelease.push(PreId::Alpha(seg.to_string()));
                }
            }
        }
        Ok(Self {
            raw: value.to_string(),
            major: major.to_string(),
            minor: minor.to_string(),
            patch: patch.to_string(),
            prerelease,
        })
    }
}

impl PartialEq for NpmSemVer {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == std::cmp::Ordering::Equal
    }
}

impl Eq for NpmSemVer {}

impl PartialOrd for NpmSemVer {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for NpmSemVer {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        cmp_decimal(&self.major, &other.major)
            .then_with(|| cmp_decimal(&self.minor, &other.minor))
            .then_with(|| cmp_decimal(&self.patch, &other.patch))
            .then_with(|| match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                (true, true) => std::cmp::Ordering::Equal,
                (true, false) => std::cmp::Ordering::Greater,
                (false, true) => std::cmp::Ordering::Less,
                (false, false) => self.prerelease.cmp(&other.prerelease),
            })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ParsedVersion {
    PyPI(PyVersion),
    Npm(NpmSemVer),
}

pub fn parse_version(ecosystem: &str, value: &str) -> Result<ParsedVersion, String> {
    if value.is_empty() || value.len() > 128 {
        return Err("Invalid version".into());
    }
    match ecosystem {
        "PyPI" => PyVersion::from_str(value)
            .map(ParsedVersion::PyPI)
            .map_err(|_| "Invalid version".to_string()),
        "npm" => NpmSemVer::parse(value).map(ParsedVersion::Npm),
        _ => Err("Unsupported ecosystem".into()),
    }
}

#[derive(Debug, Clone, Copy)]
enum CmpOp {
    Eq,
    Lt,
    Le,
    Gt,
    Ge,
}

fn parse_big_npm_clauses(normalized: &str) -> Result<Vec<Vec<(CmpOp, NpmSemVer)>>, String> {
    let mut clauses = Vec::new();
    for raw_clause in normalized.split("||") {
        let clause_str = raw_clause.trim();
        if clause_str.is_empty() {
            return Err("Invalid version range".into());
        }
        let mut comparators = Vec::new();
        for tok in clause_str.split_whitespace() {
            let (op, rest) = if let Some(r) = tok.strip_prefix(">=") {
                (CmpOp::Ge, r)
            } else if let Some(r) = tok.strip_prefix("<=") {
                (CmpOp::Le, r)
            } else if let Some(r) = tok.strip_prefix('>') {
                (CmpOp::Gt, r)
            } else if let Some(r) = tok.strip_prefix('<') {
                (CmpOp::Lt, r)
            } else if let Some(r) = tok.strip_prefix('=') {
                (CmpOp::Eq, r)
            } else {
                (CmpOp::Eq, tok)
            };
            let ver = NpmSemVer::parse(rest).map_err(|_| "Invalid version range".to_string())?;
            comparators.push((op, ver));
        }
        clauses.push(comparators);
    }
    Ok(clauses)
}

fn matches_big_npm_clauses(clauses: &[Vec<(CmpOp, NpmSemVer)>], candidate: &NpmSemVer) -> bool {
    clauses.iter().any(|clause| {
        clause.iter().all(|(op, target)| match op {
            CmpOp::Eq => candidate == target,
            CmpOp::Lt => candidate < target,
            CmpOp::Le => candidate <= target,
            CmpOp::Gt => candidate > target,
            CmpOp::Ge => candidate >= target,
        })
    })
}

pub struct BigNpmSpec(Vec<Vec<(CmpOp, NpmSemVer)>>);

pub enum ParsedSpecifier {
    PyPI(PySpecifiers),
    Npm(NpmRange, String),
    NpmBig(BigNpmSpec),
}

pub fn parse_specifier(ecosystem: &str, value: &str) -> Result<ParsedSpecifier, String> {
    if value.is_empty() || value.len() > 2048 {
        return Err("Invalid version range".into());
    }
    match ecosystem {
        "PyPI" => PySpecifiers::from_str(value)
            .map(ParsedSpecifier::PyPI)
            .map_err(|_| "Invalid version range".to_string()),
        "npm" => {
            let replaced = value.replace(',', " ");
            let tight = NPM_OP_SPACE_RE.replace_all(&replaced, "$1");
            let normalized = tight.split_whitespace().collect::<Vec<_>>().join(" ");
            if normalized.is_empty() {
                return Err("Invalid version range".into());
            }
            if let Ok(r) = NpmRange::parse(&normalized) {
                Ok(ParsedSpecifier::Npm(r, normalized))
            } else {
                parse_big_npm_clauses(&normalized).map(|c| ParsedSpecifier::NpmBig(BigNpmSpec(c)))
            }
        }
        _ => Err("Unsupported ecosystem".into()),
    }
}

pub fn validate_selector(ecosystem: &str, selector: &Value) -> Result<(), String> {
    let obj = selector
        .as_object()
        .ok_or_else(|| "Unsupported selector".to_string())?;
    let kind = obj
        .get("kind")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Unsupported selector".to_string())?;
    match kind {
        "all" if obj.len() == 1 => Ok(()),
        "exact" if obj.len() == 2 && obj.contains_key("versions") => {
            let versions = obj["versions"]
                .as_array()
                .ok_or_else(|| "Empty exact selector".to_string())?;
            if versions.is_empty() {
                return Err("Empty exact selector".into());
            }
            for item in versions {
                let s = item
                    .as_str()
                    .ok_or_else(|| "Invalid version".to_string())?;
                parse_version(ecosystem, s)?;
            }
            Ok(())
        }
        "range" if obj.len() == 2 && obj.contains_key("value") => {
            let val = obj["value"]
                .as_str()
                .ok_or_else(|| "Invalid version range".to_string())?;
            parse_specifier(ecosystem, val)?;
            Ok(())
        }
        "interval"
            if obj.len() == 4
                && obj.contains_key("introduced")
                && obj.contains_key("end")
                && obj.contains_key("inclusive") =>
        {
            let start = match &obj["introduced"] {
                Value::Null => None,
                Value::String(s) => Some(parse_version(ecosystem, s)?),
                _ => return Err("Invalid interval".into()),
            };
            let end = match &obj["end"] {
                Value::Null => None,
                Value::String(s) => Some(parse_version(ecosystem, s)?),
                _ => return Err("Invalid interval".into()),
            };
            if !obj["inclusive"].is_boolean() {
                return Err("Invalid interval".into());
            }
            if let (Some(s), Some(e)) = (start, end) {
                if s > e {
                    return Err("Reversed interval".into());
                }
            }
            Ok(())
        }
        _ => Err("Unsupported selector".into()),
    }
}

pub fn matches_selector(ecosystem: &str, selector: &Value, candidate: &str) -> Result<bool, String> {
    let parsed = parse_version(ecosystem, candidate)?;
    let obj = selector
        .as_object()
        .ok_or_else(|| "Unsupported selector".to_string())?;
    let kind = obj
        .get("kind")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Unsupported selector".to_string())?;
    match kind {
        "all" => Ok(true),
        "exact" => {
            let versions = obj["versions"]
                .as_array()
                .ok_or_else(|| "Invalid exact selector".to_string())?;
            for item in versions {
                let s = item.as_str().ok_or_else(|| "Invalid version".to_string())?;
                if parsed == parse_version(ecosystem, s)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        "range" => {
            let val = obj["value"]
                .as_str()
                .ok_or_else(|| "Invalid range".to_string())?;
            let spec = parse_specifier(ecosystem, val)?;
            match (spec, parsed) {
                (ParsedSpecifier::PyPI(s), ParsedVersion::PyPI(v)) => {
                    // Match Python packaging SpecifierSet.contains(parsed, prereleases=True).
                    Ok(s.iter().all(|item| item.contains(&v)))
                }
                (ParsedSpecifier::Npm(r, normalized), ParsedVersion::Npm(v)) => {
                    if let Ok(nv) = NpmVersion::parse(&v.raw) {
                        Ok(r.satisfies(&nv))
                    } else if let Ok(clauses) = parse_big_npm_clauses(&normalized) {
                        Ok(matches_big_npm_clauses(&clauses, &v))
                    } else {
                        Ok(false)
                    }
                }
                (ParsedSpecifier::NpmBig(BigNpmSpec(clauses)), ParsedVersion::Npm(v)) => {
                    Ok(matches_big_npm_clauses(&clauses, &v))
                }
                _ => Ok(false),
            }
        }
        "interval" => {
            let start = match &obj["introduced"] {
                Value::Null => None,
                Value::String(s) => Some(parse_version(ecosystem, s)?),
                _ => return Err("Invalid interval".into()),
            };
            let end = match &obj["end"] {
                Value::Null => None,
                Value::String(s) => Some(parse_version(ecosystem, s)?),
                _ => return Err("Invalid interval".into()),
            };
            let inclusive = obj["inclusive"]
                .as_bool()
                .ok_or_else(|| "Invalid interval".to_string())?;
            let after_start = start.map(|s| parsed >= s).unwrap_or(true);
            let before_end = end
                .map(|e| if inclusive { parsed <= e } else { parsed < e })
                .unwrap_or(true);
            Ok(after_start && before_end)
        }
        _ => Err("Unsupported selector".into()),
    }
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub payload: Value,
    index: HashMap<(String, String), Vec<usize>>,
}

impl Policy {
    pub fn from_payload(payload: Value) -> Result<Self, String> {
        let index = {
            let obj = payload
                .as_object()
                .ok_or_else(|| "Invalid policy schema or sequence".to_string())?;
            if obj.get("schema").and_then(|v| v.as_str()) != Some(SCHEMA) {
                return Err("Invalid policy schema or sequence".into());
            }
            let seq = obj
                .get("sequence")
                .and_then(as_exact_i64)
                .ok_or_else(|| "Invalid policy schema or sequence".to_string())?;
            if seq < 1 {
                return Err("Invalid policy schema or sequence".into());
            }
            let generated_at = obj
                .get("generated_at")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Invalid generated_at".to_string())?;
            let gen_dt = parse_timestamp(generated_at)?;
            if gen_dt.timestamp() > Utc::now().timestamp() + 300 {
                return Err("Policy is from the future".into());
            }
            let records = obj
                .get("records")
                .and_then(|v| v.as_array())
                .ok_or_else(|| "Invalid record count".to_string())?;
            if records.len() > MAX_RECORDS {
                return Err("Invalid record count".into());
            }

            let mut index: HashMap<(String, String), Vec<usize>> =
                HashMap::with_capacity(records.len());
            let mut seen: HashSet<(&str, &str, &str, &str)> = HashSet::with_capacity(records.len());
            for (row_idx, row) in records.iter().enumerate() {
                let r = row
                    .as_object()
                    .ok_or_else(|| "Invalid record".to_string())?;
                let eco = r
                    .get("ecosystem")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "Invalid package or source".to_string())?;
                let name = r
                    .get("name")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "Invalid package or source".to_string())?;
                let source = r
                    .get("source")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "Invalid package or source".to_string())?;
                let Some((expected_license, _)) = source_info(source) else {
                    return Err("Invalid package or source".into());
                };
                if package_name(eco, name)? != name {
                    return Err("Invalid package or source".into());
                }
                let disposition = r
                    .get("disposition")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "Invalid disposition or identity".to_string())?;
                let id = r
                    .get("id")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| "Invalid disposition or identity".to_string())?;
                if !matches!(disposition, "block" | "review") || id.is_empty() {
                    return Err("Invalid disposition or identity".into());
                }
                let license = r.get("license").and_then(|v| v.as_str()).unwrap_or("");
                let url = r.get("url").and_then(|v| v.as_str()).unwrap_or("");
                if license != expected_license || !url.starts_with("https://") {
                    return Err("Missing provenance".into());
                }
                let withdrawn = r
                    .get("withdrawn")
                    .ok_or_else(|| "Invalid withdrawn".to_string())?;
                if !withdrawn.is_null() {
                    let w = withdrawn
                        .as_str()
                        .ok_or_else(|| "Invalid withdrawn".to_string())?;
                    parse_timestamp(w)?;
                }
                let selectors = r
                    .get("selectors")
                    .and_then(|v| v.as_array())
                    .ok_or_else(|| "Invalid selectors".to_string())?;
                for sel in selectors {
                    validate_selector(eco, sel)?;
                }
                if disposition == "block" && selectors.is_empty() && withdrawn.is_null() {
                    return Err("A blocking report needs a selector".into());
                }
                if !seen.insert((source, id, eco, name)) {
                    return Err("Duplicate report".into());
                }
                if withdrawn.is_null() {
                    index
                        .entry((eco.to_string(), name.to_string()))
                        .or_default()
                        .push(row_idx);
                }
            }
            index
        };
        Ok(Self { payload, index })
    }

    pub fn sequence(&self) -> i64 {
        self.payload["sequence"].as_i64().unwrap_or(0)
    }

    pub fn generated_at(&self) -> &str {
        self.payload["generated_at"].as_str().unwrap_or("")
    }

    pub fn assess(&self, ecosystem: &str, name: &str, candidate: &str) -> Value {
        let Ok(norm_name) = package_name(ecosystem, name) else {
            return json!({"decision": "unknown", "reports": []});
        };
        if parse_version(ecosystem, candidate).is_err() {
            return json!({"decision": "unknown", "reports": []});
        }
        let mut reports = Vec::new();
        if let Some(indices) = self.index.get(&(ecosystem.to_string(), norm_name)) {
            if let Some(all_records) = self.payload.get("records").and_then(|v| v.as_array()) {
                for &idx in indices {
                    if let Some(row) = all_records.get(idx) {
                        if let Some(selectors) = row["selectors"].as_array() {
                            let matched = selectors.iter().any(|sel| {
                                matches_selector(ecosystem, sel, candidate).unwrap_or(false)
                            });
                            if matched {
                                reports.push(row.clone());
                            }
                        }
                    }
                }
            }
        }
        let decision = if reports
            .iter()
            .any(|r| r["disposition"].as_str() == Some("block"))
        {
            "block"
        } else if !reports.is_empty() {
            "review"
        } else {
            "unknown"
        };
        json!({"decision": decision, "reports": reports})
    }

    pub fn status(&self) -> Value {
        let gen = parse_timestamp(self.generated_at())
            .map(|dt| dt.timestamp() as f64)
            .unwrap_or(0.0);
        let age = (Utc::now().timestamp() as f64 - gen).max(0.0);
        let records = self.payload["records"]
            .as_array()
            .map(|a| a.len())
            .unwrap_or(0);
        let sources = self
            .payload
            .get("sources")
            .cloned()
            .unwrap_or_else(|| json!({}));
        json!({
            "sequence": self.sequence(),
            "generated_at": self.generated_at(),
            "records": records,
            "stale": age > 86400.0,
            "sources": sources,
            "unknown_policy": "allow",
            "release_age_policy": null,
        })
    }
}

pub fn sign(payload: &Value, private_key: &SigningKey) -> Result<Vec<u8>, String> {
    Policy::from_payload(payload.clone())?;
    let data = canonical(payload)?;
    if data.len() > MAX_PAYLOAD_BYTES {
        return Err("Expanded policy exceeds size limit".into());
    }
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::new(6));
    encoder.write_all(&data).map_err(|e| e.to_string())?;
    let compressed = encoder.finish().map_err(|e| e.to_string())?;

    let mut message = Vec::with_capacity(COMPRESSED_CONTEXT.len() + compressed.len());
    message.extend_from_slice(COMPRESSED_CONTEXT);
    message.extend_from_slice(&compressed);
    let sig = private_key.sign(&message);
    let b64 = base64::engine::general_purpose::STANDARD;
    canonical(&json!({
        "encoding": "zlib",
        "payload": b64.encode(&compressed),
        "signature": b64.encode(sig.to_bytes()),
    }))
}

pub fn verify(data: &[u8], public_key: &[u8]) -> Result<Policy, String> {
    verify_with_limit(data, public_key, MAX_PAYLOAD_BYTES)
}

pub fn verify_with_limit(
    data: &[u8],
    public_key: &[u8],
    max_payload_bytes: usize,
) -> Result<Policy, String> {
    if data.len() > MAX_BYTES {
        return Err("Policy exceeds size limit".into());
    }
    let envelope: Value = serde_json::from_slice(data).map_err(|_| "Invalid policy envelope".to_string())?;
    let env_obj = envelope
        .as_object()
        .ok_or_else(|| "Invalid policy envelope".to_string())?;
    let b64 = base64::engine::general_purpose::STANDARD;
    let payload_b64 = env_obj
        .get("payload")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing payload".to_string())?;
    let sig_b64 = env_obj
        .get("signature")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing signature".to_string())?;
    let payload_bytes = b64
        .decode(payload_b64)
        .map_err(|_| "Invalid base64 payload".to_string())?;
    let sig_bytes = b64
        .decode(sig_b64)
        .map_err(|_| "Invalid base64 signature".to_string())?;
    let pk_arr: [u8; 32] = public_key
        .try_into()
        .map_err(|_| "Invalid public key length".to_string())?;
    let key = VerifyingKey::from_bytes(&pk_arr).map_err(|_| "Invalid public key".to_string())?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| "Invalid signature".to_string())?;
    let signature = Signature::from_bytes(&sig_arr);

    let expanded = match env_obj.get("encoding") {
        Some(Value::String(enc)) if enc == "zlib" => {
            let mut message = Vec::with_capacity(COMPRESSED_CONTEXT.len() + payload_bytes.len());
            message.extend_from_slice(COMPRESSED_CONTEXT);
            message.extend_from_slice(&payload_bytes);
            key.verify(&message, &signature)
                .map_err(|_| "Invalid signature".to_string())?;
            let mut decoder = ZlibDecoder::new(payload_bytes.as_slice());
            let mut out = Vec::new();
            decoder
                .by_ref()
                .take((max_payload_bytes + 1) as u64)
                .read_to_end(&mut out)
                .map_err(|_| "Invalid or oversized expanded policy".to_string())?;
            if out.len() > max_payload_bytes {
                return Err("Invalid or oversized expanded policy".into());
            }
            // Verify entire input consumed with no trailing garbage.
            if decoder.total_in() as usize != payload_bytes.len() {
                return Err("Invalid or oversized expanded policy".into());
            }
            out
        }
        None => {
            key.verify(&payload_bytes, &signature)
                .map_err(|_| "Invalid signature".to_string())?;
            payload_bytes
        }
        _ => return Err("Unsupported policy encoding".into()),
    };

    let parsed: Value =
        serde_json::from_slice(&expanded).map_err(|_| "Invalid policy JSON".to_string())?;
    Policy::from_payload(parsed)
}

#[derive(Debug)]
pub struct PolicyStore {
    pub path: PathBuf,
    pub public_key: Vec<u8>,
    pub policy: Option<Policy>,
    pub error: Option<String>,
}

impl PolicyStore {
    pub fn open(path: impl AsRef<Path>, public_key: Vec<u8>) -> Result<Self, String> {
        let path = path.as_ref().to_path_buf();
        let policy = if path.exists() {
            let file = File::open(&path).map_err(|e| e.to_string())?;
            let mut data = Vec::new();
            file.take((MAX_BYTES + 1) as u64)
                .read_to_end(&mut data)
                .map_err(|e| e.to_string())?;
            Some(verify(&data, &public_key)?)
        } else {
            None
        };
        Ok(Self {
            path,
            public_key,
            policy,
            error: None,
        })
    }

    pub fn install(&mut self, data: &[u8]) -> Result<(), String> {
        let candidate = verify(data, &self.public_key)?;
        if let Some(ref current) = self.policy {
            let cur_ts = parse_timestamp(current.generated_at())?;
            let prop_ts = parse_timestamp(candidate.generated_at())?;
            if candidate.sequence() < current.sequence() || prop_ts < cur_ts {
                return Err("Policy rollback refused".into());
            }
            if candidate.sequence() == current.sequence() {
                if canonical(&candidate.payload)? != canonical(&current.payload)? {
                    return Err("Policy sequence reused".into());
                }
                return Ok(());
            }
        }
        atomic_write(&self.path, data).map_err(|e| e.to_string())?;
        self.policy = Some(candidate);
        self.error = None;
        Ok(())
    }

    pub fn status(&self) -> Value {
        let mut map = Map::new();
        map.insert("available".into(), Value::Bool(self.policy.is_some()));
        map.insert(
            "update_error".into(),
            self.error
                .as_ref()
                .map(|s| Value::String(s.clone()))
                .unwrap_or(Value::Null),
        );
        if let Some(ref policy) = self.policy {
            if let Value::Object(st) = policy.status() {
                for (k, v) in st {
                    map.insert(k, v);
                }
            }
        } else {
            map.insert("unknown_policy".into(), Value::String("allow".into()));
            map.insert("stale".into(), Value::Bool(true));
        }
        Value::Object(map)
    }
}

#[allow(clippy::too_many_arguments)]
pub fn report(
    source: &str,
    identifier: &str,
    ecosystem: &str,
    name: &str,
    selectors: Vec<Value>,
    disposition: &str,
    withdrawn: Option<&str>,
    aliases: &[String],
    url: Option<&str>,
    published: Option<&str>,
    modified: Option<&str>,
) -> Result<Value, String> {
    let (license, default_url) =
        source_info(source).ok_or_else(|| "Unsupported source".to_string())?;
    let norm_name = package_name(ecosystem, name)?;
    let sorted_aliases: Vec<String> = aliases
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    Ok(json!({
        "source": source,
        "id": identifier,
        "ecosystem": ecosystem,
        "name": norm_name,
        "selectors": selectors,
        "disposition": disposition,
        "withdrawn": withdrawn,
        "aliases": sorted_aliases,
        "license": license,
        "url": url.unwrap_or(default_url),
        "published": published,
        "modified": modified,
    }))
}

pub fn datadog_records(manifest: &Value, ecosystem: &str) -> Result<Vec<Value>, String> {
    let obj = manifest
        .as_object()
        .filter(|m| !m.is_empty())
        .ok_or_else(|| "Invalid or empty Datadog manifest".to_string())?;
    let mut rows = Vec::with_capacity(obj.len());
    for (name, versions) in obj {
        let selector = if versions.is_null() {
            json!({"kind": "all"})
        } else {
            json!({"kind": "exact", "versions": versions})
        };
        let (selectors, disposition) = match validate_selector(ecosystem, &selector) {
            Ok(()) => (vec![selector], "block"),
            Err(_) => (Vec::new(), "review"),
        };
        rows.push(report(
            "datadog",
            &format!("{ecosystem}:{name}"),
            ecosystem,
            name,
            selectors,
            disposition,
            None,
            &[],
            None,
            None,
            None,
        )?);
    }
    Ok(rows)
}

pub fn osv_records(
    document: &Value,
    reviewed_ids: &HashSet<String>,
    mut excluded: Option<&mut Vec<Value>>,
) -> Vec<Value> {
    let mut rows = Vec::new();
    let Some(identifier) = document.get("id").and_then(|v| v.as_str()) else {
        return rows;
    };
    if !identifier.starts_with("MAL-") {
        return rows;
    }
    let Some(affected_list) = document.get("affected").and_then(|v| v.as_array()) else {
        return rows;
    };
    let withdrawn = document.get("withdrawn").and_then(|v| v.as_str());
    let published = document.get("published").and_then(|v| v.as_str());
    let modified = document.get("modified").and_then(|v| v.as_str());
    let aliases: Vec<String> = document
        .get("aliases")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    for affected in affected_list {
        let Some(pkg) = affected.get("package").and_then(|v| v.as_object()) else {
            continue;
        };
        let Some(eco) = pkg.get("ecosystem").and_then(|v| v.as_str()) else {
            continue;
        };
        if !matches!(eco, "npm" | "PyPI") {
            continue;
        }
        let Some(raw_name) = pkg.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        if package_name(eco, raw_name).is_err() {
            if let Some(ref mut exc) = excluded {
                exc.push(json!({"id": identifier, "reason": "invalid_package_identity"}));
            }
            continue;
        }
        let mut selectors: Vec<Value> = Vec::new();
        let mut unsupported = false;
        if let Some(vers) = affected.get("versions").and_then(|v| v.as_array()) {
            if !vers.is_empty() {
                selectors.push(json!({"kind": "exact", "versions": vers}));
            }
        }
        if let Some(ranges) = affected.get("ranges").and_then(|v| v.as_array()) {
            for interval in ranges {
                let rtype = interval.get("type").and_then(|v| v.as_str()).unwrap_or("");
                let allowed_type = if eco == "npm" {
                    matches!(rtype, "SEMVER" | "ECOSYSTEM")
                } else {
                    rtype == "ECOSYSTEM"
                };
                if !allowed_type {
                    unsupported = true;
                    continue;
                }
                let mut start: Option<Value> = None;
                let mut opened = false;
                if let Some(events) = interval.get("events").and_then(|v| v.as_array()) {
                    for ev in events {
                        let Some(ev_obj) = ev.as_object() else {
                            unsupported = true;
                            break;
                        };
                        if ev_obj.len() != 1 {
                            unsupported = true;
                            break;
                        }
                        if let Some(intro) = ev_obj.get("introduced") {
                            if !opened {
                                start = if intro.as_str() == Some("0") {
                                    None
                                } else {
                                    Some(intro.clone())
                                };
                                opened = true;
                                continue;
                            }
                        }
                        if opened {
                            let key = ev_obj.keys().next().unwrap().as_str();
                            if matches!(key, "fixed" | "last_affected" | "limit") {
                                selectors.push(json!({
                                    "kind": "interval",
                                    "introduced": start.take().unwrap_or(Value::Null),
                                    "end": ev_obj[key],
                                    "inclusive": key == "last_affected",
                                }));
                                opened = false;
                                continue;
                            }
                        }
                        unsupported = true;
                        break;
                    }
                }
                if opened && !unsupported {
                    selectors.push(json!({
                        "kind": "interval",
                        "introduced": start.unwrap_or(Value::Null),
                        "end": null,
                        "inclusive": false,
                    }));
                }
            }
        }
        if selectors
            .iter()
            .any(|sel| validate_selector(eco, sel).is_err())
        {
            selectors.clear();
            unsupported = true;
        }
        let disposition = if reviewed_ids.contains(identifier) && !selectors.is_empty() && !unsupported
        {
            "block"
        } else {
            "review"
        };
        let url = format!("https://osv.dev/vulnerability/{identifier}");
        if let Ok(r) = report(
            "openssf",
            identifier,
            eco,
            raw_name,
            selectors,
            disposition,
            withdrawn,
            &aliases,
            Some(&url),
            published,
            modified,
        ) {
            rows.push(r);
        }
    }
    rows
}

pub fn github_records(document: &Value) -> Vec<Value> {
    let mut rows = Vec::new();
    if document.get("type").and_then(|v| v.as_str()) != Some("malware") {
        return rows;
    }
    let Some(ghsa_id) = document.get("ghsa_id").and_then(|v| v.as_str()) else {
        return rows;
    };
    let Some(html_url) = document.get("html_url").and_then(|v| v.as_str()) else {
        return rows;
    };
    let withdrawn = document.get("withdrawn_at").and_then(|v| v.as_str());
    let published = document.get("published_at").and_then(|v| v.as_str());
    let modified = document.get("updated_at").and_then(|v| v.as_str());
    let aliases: Vec<String> = document
        .get("identifiers")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.get("value").and_then(|v| v.as_str()).map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let references: Vec<&str> = document
        .get("references")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();
    let is_imported_openssf = aliases.iter().any(|v| v.starts_with("MAL-"))
        || references
            .iter()
            .any(|v| v.contains("ossf/malicious-packages") || v.contains("osv.dev/vulnerability/MAL-"));

    let Some(vulns) = document.get("vulnerabilities").and_then(|v| v.as_array()) else {
        return rows;
    };
    for affected in vulns {
        let Some(pkg) = affected.get("package").and_then(|v| v.as_object()) else {
            continue;
        };
        let eco = match pkg.get("ecosystem").and_then(|v| v.as_str()) {
            Some("npm") => "npm",
            Some("pip") => "PyPI",
            _ => continue,
        };
        let Some(name) = pkg.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let range = affected
            .get("vulnerable_version_range")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let selector = json!({"kind": "range", "value": range});
        let (selectors, mut disposition) = match validate_selector(eco, &selector) {
            Ok(()) => (vec![selector], "block"),
            Err(_) => (Vec::new(), "review"),
        };
        if is_imported_openssf {
            disposition = "review";
        }
        if let Ok(r) = report(
            "github",
            ghsa_id,
            eco,
            name,
            selectors,
            disposition,
            withdrawn,
            &aliases,
            Some(html_url),
            published,
            modified,
        ) {
            rows.push(r);
        }
    }
    rows
}

pub fn reviewed_github_records(document: &Value, approval: &Value) -> Vec<Value> {
    let mut forced = document.clone();
    if let Some(obj) = forced.as_object_mut() {
        obj.insert("type".into(), Value::String("malware".into()));
    }
    let mut out = Vec::new();
    for mut row in github_records(&forced) {
        let eco = row["ecosystem"].as_str().unwrap_or("");
        let name = row["name"].as_str().unwrap_or("");
        let versions = approval
            .get(eco)
            .and_then(|e| e.get(name))
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let selectors = row["selectors"].as_array().cloned().unwrap_or_default();
        let supported: Vec<Value> = versions
            .into_iter()
            .filter(|v| {
                v.as_str()
                    .map(|cand| {
                        selectors
                            .iter()
                            .any(|sel| matches_selector(eco, sel, cand).unwrap_or(false))
                    })
                    .unwrap_or(false)
            })
            .collect();
        if !supported.is_empty() {
            if let Some(obj) = row.as_object_mut() {
                obj.insert(
                    "selectors".into(),
                    json!([{"kind": "exact", "versions": supported}]),
                );
                obj.insert("disposition".into(), Value::String("block".into()));
                obj.insert(
                    "classification_review".into(),
                    json!({
                        "reviewed_at": approval["reviewed_at"],
                        "source": approval["source"],
                    }),
                );
            }
            out.push(row);
        }
    }
    out
}

pub fn build_payload(
    records: Vec<Value>,
    sequence: i64,
    sources: Value,
    generated_at: Option<&str>,
) -> Result<Value, String> {
    let mut grouped: BTreeMap<(String, String, String, String), Value> = BTreeMap::new();
    for row in records {
        let key = (
            row["source"].as_str().unwrap_or("").to_string(),
            row["id"].as_str().unwrap_or("").to_string(),
            row["ecosystem"].as_str().unwrap_or("").to_string(),
            row["name"].as_str().unwrap_or("").to_string(),
        );
        if let Some(previous) = grouped.get_mut(&key) {
            if let (Some(prev_sels), Some(new_sels)) = (
                previous
                    .get_mut("selectors")
                    .and_then(|v| v.as_array_mut()),
                row.get("selectors").and_then(|v| v.as_array()),
            ) {
                for s in new_sels {
                    if !prev_sels.contains(s) {
                        prev_sels.push(s.clone());
                    }
                }
            }
            if row["disposition"].as_str() == Some("review") {
                previous
                    .as_object_mut()
                    .unwrap()
                    .insert("disposition".into(), Value::String("review".into()));
            }
        } else {
            grouped.insert(key, row);
        }
    }
    let payload = json!({
        "schema": SCHEMA,
        "sequence": sequence,
        "generated_at": generated_at.map(|s| s.to_string()).unwrap_or_else(now_iso_utc),
        "sources": sources,
        "records": grouped.into_values().collect::<Vec<_>>(),
        "licenses": {
            "Apache-2.0": APACHE_2_LICENSE,
            "CC-BY-4.0": CC_BY_4_LICENSE,
        },
        "attribution": NOTICE_TEXT,
    });
    Policy::from_payload(payload.clone())?;
    Ok(payload)
}
