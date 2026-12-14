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
use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt;
use std::fs::File;
use std::io::{BufReader, Read, Write};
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
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s.len() == 1 || !s.starts_with('0'))
}

fn valid_semver_ident(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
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

    fn is_zero(&self) -> bool {
        self.prerelease.is_empty()
            && [&self.major, &self.minor, &self.patch]
                .iter()
                .all(|part| part.bytes().all(|b| b == b'0'))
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
            .then_with(
                || match (self.prerelease.is_empty(), other.prerelease.is_empty()) {
                    (true, true) => std::cmp::Ordering::Equal,
                    (true, false) => std::cmp::Ordering::Greater,
                    (false, true) => std::cmp::Ordering::Less,
                    (false, false) => self.prerelease.cmp(&other.prerelease),
                },
            )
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

fn pad_partial(value: &str) -> Option<String> {
    let parts: Vec<&str> = value.split('.').collect();
    if parts.len() > 2 || !parts.iter().all(|part| valid_semver_num(part)) {
        return None;
    }
    Some(match parts.as_slice() {
        [major] => format!("{major}.0.0"),
        _ => format!("{value}.0"),
    })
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
            let ver = NpmSemVer::parse(rest)
                .or_else(|err| match op {
                    // `>=1` and `>=1.2` mean `>=1.0.0` and `>=1.2.0`. The other operators
                    // change meaning when a partial version is padded, so they stay unparsed.
                    CmpOp::Ge => pad_partial(rest)
                        .ok_or(err)
                        .and_then(|padded| NpmSemVer::parse(&padded)),
                    _ => Err(err),
                })
                .map_err(|_| "Invalid version range".to_string())?;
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
            // `>= 0` is how an advisory says "every version", including `0.0.0-alpha`.
            CmpOp::Ge => candidate >= target || target.is_zero(),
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SourceKind {
    Openssf,
    Github,
    Datadog,
}

impl SourceKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "openssf" => Some(Self::Openssf),
            "github" => Some(Self::Github),
            "datadog" => Some(Self::Datadog),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Openssf => "openssf",
            Self::Github => "github",
            Self::Datadog => "datadog",
        }
    }

    pub fn expected_license(self) -> &'static str {
        match self {
            Self::Openssf | Self::Datadog => "Apache-2.0",
            Self::Github => "CC-BY-4.0",
        }
    }

    pub fn default_url(self) -> &'static str {
        match self {
            Self::Openssf => "https://github.com/ossf/malicious-packages",
            Self::Github => "https://github.com/github/advisory-database",
            Self::Datadog => "https://github.com/DataDog/malicious-software-packages-dataset",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EcosystemKind {
    Npm,
    PyPI,
}

impl EcosystemKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "npm" => Some(Self::Npm),
            "PyPI" => Some(Self::PyPI),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::PyPI => "PyPI",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispositionKind {
    Block,
    Review,
}

impl DispositionKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "block" => Some(Self::Block),
            "review" => Some(Self::Review),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Block => "block",
            Self::Review => "review",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selector {
    All,
    Exact(Box<[Box<str>]>),
    Range(Box<str>),
    Interval {
        introduced: Option<Box<str>>,
        end: Option<Box<str>>,
        inclusive: bool,
    },
}

impl Selector {
    fn from_value(ecosystem: &str, selector: &Value) -> Result<Self, String> {
        let obj = selector
            .as_object()
            .ok_or_else(|| "Unsupported selector".to_string())?;
        let kind = obj
            .get("kind")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Unsupported selector".to_string())?;
        match kind {
            "all" if obj.len() == 1 => Ok(Self::All),
            "exact" if obj.len() == 2 && obj.contains_key("versions") => {
                let versions = obj["versions"]
                    .as_array()
                    .ok_or_else(|| "Empty exact selector".to_string())?;
                if versions.is_empty() {
                    return Err("Empty exact selector".into());
                }
                let mut out = Vec::with_capacity(versions.len());
                for item in versions {
                    let s = item.as_str().ok_or_else(|| "Invalid version".to_string())?;
                    parse_version(ecosystem, s)?;
                    out.push(s.to_string().into_boxed_str());
                }
                Ok(Self::Exact(out.into_boxed_slice()))
            }
            "range" if obj.len() == 2 && obj.contains_key("value") => {
                let val = obj["value"]
                    .as_str()
                    .ok_or_else(|| "Invalid version range".to_string())?;
                parse_specifier(ecosystem, val)?;
                Ok(Self::Range(val.to_string().into_boxed_str()))
            }
            "interval"
                if obj.len() == 4
                    && obj.contains_key("introduced")
                    && obj.contains_key("end")
                    && obj.contains_key("inclusive") =>
            {
                let (introduced, start) = match &obj["introduced"] {
                    Value::Null => (None, None),
                    Value::String(s) => (
                        Some(s.clone().into_boxed_str()),
                        Some(parse_version(ecosystem, s)?),
                    ),
                    _ => return Err("Invalid interval".into()),
                };
                let (end_str, end) = match &obj["end"] {
                    Value::Null => (None, None),
                    Value::String(s) => (
                        Some(s.clone().into_boxed_str()),
                        Some(parse_version(ecosystem, s)?),
                    ),
                    _ => return Err("Invalid interval".into()),
                };
                let inclusive = obj["inclusive"]
                    .as_bool()
                    .ok_or_else(|| "Invalid interval".to_string())?;
                if let (Some(s), Some(e)) = (start, end) {
                    if s > e {
                        return Err("Reversed interval".into());
                    }
                }
                Ok(Self::Interval {
                    introduced,
                    end: end_str,
                    inclusive,
                })
            }
            _ => Err("Unsupported selector".into()),
        }
    }

    pub fn matches_parsed(&self, ecosystem: &str, parsed: &ParsedVersion) -> Result<bool, String> {
        match self {
            Self::All => Ok(true),
            Self::Exact(versions) => {
                for item in versions.iter() {
                    if parsed == &parse_version(ecosystem, item)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Self::Range(val) => {
                let spec = parse_specifier(ecosystem, val)?;
                match (spec, parsed) {
                    (ParsedSpecifier::PyPI(s), ParsedVersion::PyPI(v)) => {
                        // Match Python packaging SpecifierSet.contains(parsed, prereleases=True).
                        Ok(s.iter().all(|item| item.contains(v)))
                    }
                    (ParsedSpecifier::Npm(r, normalized), ParsedVersion::Npm(v)) => {
                        if let Ok(nv) = NpmVersion::parse(&v.raw) {
                            if r.satisfies(&nv) {
                                return Ok(true);
                            }
                        }
                        // npm range matching leaves prereleases out unless the range names
                        // one, so `>= 0` would never cover `1.0.0-rc.1`. An advisory range is
                        // a plain ordering over every published release, so ranges made only
                        // of comparators are also checked by SemVer precedence.
                        Ok(parse_big_npm_clauses(&normalized)
                            .map(|clauses| matches_big_npm_clauses(&clauses, v))
                            .unwrap_or(false))
                    }
                    (ParsedSpecifier::NpmBig(BigNpmSpec(clauses)), ParsedVersion::Npm(v)) => {
                        Ok(matches_big_npm_clauses(&clauses, v))
                    }
                    _ => Ok(false),
                }
            }
            Self::Interval {
                introduced,
                end,
                inclusive,
            } => {
                let start = match introduced {
                    None => None,
                    Some(s) => Some(parse_version(ecosystem, s)?),
                };
                let end_v = match end {
                    None => None,
                    Some(s) => Some(parse_version(ecosystem, s)?),
                };
                let after_start = start.as_ref().map(|s| parsed >= s).unwrap_or(true);
                let before_end = end_v
                    .as_ref()
                    .map(|e| if *inclusive { parsed <= e } else { parsed < e })
                    .unwrap_or(true);
                Ok(after_start && before_end)
            }
        }
    }

    fn covers_every_version(&self) -> bool {
        matches!(
            self,
            Self::All
                | Self::Interval {
                    introduced: None,
                    end: None,
                    ..
                }
        )
    }

    pub fn to_json(&self) -> Value {
        match self {
            Self::All => json!({"kind": "all"}),
            Self::Exact(versions) => json!({
                "kind": "exact",
                "versions": versions.iter().map(|s| s.as_ref()).collect::<Vec<_>>(),
            }),
            Self::Range(val) => json!({"kind": "range", "value": val.as_ref()}),
            Self::Interval {
                introduced,
                end,
                inclusive,
            } => json!({
                "kind": "interval",
                "introduced": introduced.as_deref(),
                "end": end.as_deref(),
                "inclusive": *inclusive,
            }),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selectors {
    Empty,
    One(Selector),
    Many(Box<[Selector]>),
}

impl Selectors {
    fn from_vec(v: Vec<Selector>) -> Self {
        match v.len() {
            0 => Self::Empty,
            1 => v.into_iter().next().map_or(Self::Empty, Self::One),
            _ => Self::Many(v.into_boxed_slice()),
        }
    }

    pub fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    pub fn as_slice(&self) -> &[Selector] {
        match self {
            Self::Empty => &[],
            Self::One(s) => std::slice::from_ref(s),
            Self::Many(b) => b,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RecordUrl {
    DefaultSource,
    OsvById,
    GithubAdvisoryById,
    Custom(Box<str>),
}

impl RecordUrl {
    fn encode(source: SourceKind, id: &str, url: &str) -> Self {
        if url == source.default_url() {
            Self::DefaultSource
        } else if let Some(rest) = url.strip_prefix("https://osv.dev/vulnerability/") {
            if rest == id {
                Self::OsvById
            } else {
                Self::Custom(url.to_string().into_boxed_str())
            }
        } else if let Some(rest) = url.strip_prefix("https://github.com/advisories/") {
            if rest == id {
                Self::GithubAdvisoryById
            } else {
                Self::Custom(url.to_string().into_boxed_str())
            }
        } else {
            Self::Custom(url.to_string().into_boxed_str())
        }
    }

    fn resolve(&self, source: SourceKind, id: &str) -> String {
        match self {
            Self::DefaultSource => source.default_url().to_string(),
            Self::OsvById => format!("https://osv.dev/vulnerability/{id}"),
            Self::GithubAdvisoryById => format!("https://github.com/advisories/{id}"),
            Self::Custom(s) => s.to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RecordAliases {
    Empty,
    SameAsId,
    List(Box<[Box<str>]>),
}

impl RecordAliases {
    fn encode(id: &str, aliases: Vec<Box<str>>) -> Self {
        if aliases.is_empty() {
            Self::Empty
        } else if aliases.len() == 1 && aliases[0].as_ref() == id {
            Self::SameAsId
        } else {
            Self::List(aliases.into_boxed_slice())
        }
    }

    fn to_json(&self, id: &str) -> Value {
        match self {
            Self::Empty => json!([]),
            Self::SameAsId => json!([id]),
            Self::List(items) => {
                Value::Array(items.iter().map(|s| Value::String(s.to_string())).collect())
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct PolicyRecord {
    pub source: SourceKind,
    pub id: Box<str>,
    pub ecosystem: EcosystemKind,
    pub name: Box<str>,
    pub selectors: Selectors,
    pub disposition: DispositionKind,
    pub withdrawn: Option<Box<str>>,
    aliases: RecordAliases,
    url: RecordUrl,
    published: Option<Box<str>>,
    modified: Option<Box<str>>,
    classification_review: Option<Box<Value>>,
}

impl PolicyRecord {
    pub fn to_json(&self) -> Value {
        let mut map = Map::new();
        map.insert("source".into(), Value::String(self.source.as_str().into()));
        map.insert("id".into(), Value::String(self.id.to_string()));
        map.insert(
            "ecosystem".into(),
            Value::String(self.ecosystem.as_str().into()),
        );
        map.insert("name".into(), Value::String(self.name.to_string()));
        map.insert(
            "selectors".into(),
            Value::Array(
                self.selectors
                    .as_slice()
                    .iter()
                    .map(Selector::to_json)
                    .collect(),
            ),
        );
        map.insert(
            "disposition".into(),
            Value::String(self.disposition.as_str().into()),
        );
        map.insert(
            "withdrawn".into(),
            self.withdrawn
                .as_deref()
                .map(|s| Value::String(s.to_string()))
                .unwrap_or(Value::Null),
        );
        map.insert("aliases".into(), self.aliases.to_json(&self.id));
        map.insert(
            "license".into(),
            Value::String(self.source.expected_license().into()),
        );
        map.insert(
            "url".into(),
            Value::String(self.url.resolve(self.source, &self.id)),
        );
        map.insert(
            "published".into(),
            self.published
                .as_deref()
                .map(|s| Value::String(s.to_string()))
                .unwrap_or(Value::Null),
        );
        map.insert(
            "modified".into(),
            self.modified
                .as_deref()
                .map(|s| Value::String(s.to_string()))
                .unwrap_or(Value::Null),
        );
        if let Some(ref cr) = self.classification_review {
            map.insert("classification_review".into(), (**cr).clone());
        }
        Value::Object(map)
    }
}

pub fn validate_selector(ecosystem: &str, selector: &Value) -> Result<(), String> {
    Selector::from_value(ecosystem, selector).map(|_| ())
}

pub fn matches_selector(
    ecosystem: &str,
    selector: &Value,
    candidate: &str,
) -> Result<bool, String> {
    let parsed = parse_version(ecosystem, candidate)?;
    let sel = Selector::from_value(ecosystem, selector)?;
    sel.matches_parsed(ecosystem, &parsed)
}

#[derive(Debug, Clone)]
pub struct Policy {
    sequence: i64,
    generated_at: Box<str>,
    sources: Value,
    records: Vec<PolicyRecord>,
    sorted_index: Vec<u32>,
    canonical_sha256: [u8; 32],
}

impl Policy {
    fn finalize(
        sequence: i64,
        generated_at: Box<str>,
        sources: Value,
        mut records: Vec<PolicyRecord>,
        canonical_sha256: [u8; 32],
    ) -> Result<Self, String> {
        records.shrink_to_fit();
        let mut order: Vec<u32> = (0..records.len() as u32).collect();
        order.sort_unstable_by(|&a, &b| {
            let ra = &records[a as usize];
            let rb = &records[b as usize];
            ra.ecosystem
                .cmp(&rb.ecosystem)
                .then_with(|| ra.name.cmp(&rb.name))
                .then_with(|| ra.source.cmp(&rb.source))
                .then_with(|| ra.id.cmp(&rb.id))
        });
        for pair in order.windows(2) {
            let ra = &records[pair[0] as usize];
            let rb = &records[pair[1] as usize];
            if ra.ecosystem == rb.ecosystem
                && ra.name == rb.name
                && ra.source == rb.source
                && ra.id == rb.id
            {
                return Err("Duplicate report".into());
            }
        }
        order.retain(|&idx| records[idx as usize].withdrawn.is_none());
        order.shrink_to_fit();
        Ok(Self {
            sequence,
            generated_at,
            sources,
            records,
            sorted_index: order,
            canonical_sha256,
        })
    }

    pub fn from_payload(payload: Value) -> Result<Self, String> {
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
        let raw_records = obj
            .get("records")
            .and_then(|v| v.as_array())
            .ok_or_else(|| "Invalid record count".to_string())?;
        if raw_records.len() > MAX_RECORDS {
            return Err("Invalid record count".into());
        }

        let mut records = Vec::with_capacity(raw_records.len());
        for row in raw_records {
            let r = row
                .as_object()
                .ok_or_else(|| "Invalid record".to_string())?;
            let eco_str = r
                .get("ecosystem")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Invalid package or source".to_string())?;
            let ecosystem =
                EcosystemKind::parse(eco_str).ok_or_else(|| "Unsupported ecosystem".to_string())?;
            let name = r
                .get("name")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Invalid package or source".to_string())?;
            let source_str = r
                .get("source")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Invalid package or source".to_string())?;
            let Some(source) = SourceKind::parse(source_str) else {
                return Err("Invalid package or source".into());
            };
            if package_name(eco_str, name)? != name {
                return Err("Invalid package or source".into());
            }
            let disp_str = r
                .get("disposition")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Invalid disposition or identity".to_string())?;
            let Some(disposition) = DispositionKind::parse(disp_str) else {
                return Err("Invalid disposition or identity".into());
            };
            let id = r
                .get("id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "Invalid disposition or identity".to_string())?;
            if id.is_empty() {
                return Err("Invalid disposition or identity".into());
            }
            let license = r.get("license").and_then(|v| v.as_str()).unwrap_or("");
            let url = r.get("url").and_then(|v| v.as_str()).unwrap_or("");
            if license != source.expected_license() || !url.starts_with("https://") {
                return Err("Missing provenance".into());
            }
            let withdrawn_val = r
                .get("withdrawn")
                .ok_or_else(|| "Invalid withdrawn".to_string())?;
            let withdrawn = if withdrawn_val.is_null() {
                None
            } else {
                let w = withdrawn_val
                    .as_str()
                    .ok_or_else(|| "Invalid withdrawn".to_string())?;
                parse_timestamp(w)?;
                Some(w.to_string().into_boxed_str())
            };
            let raw_selectors = r
                .get("selectors")
                .and_then(|v| v.as_array())
                .ok_or_else(|| "Invalid selectors".to_string())?;
            let mut parsed_selectors = Vec::with_capacity(raw_selectors.len());
            for sel in raw_selectors {
                parsed_selectors.push(Selector::from_value(eco_str, sel)?);
            }
            if disposition == DispositionKind::Block
                && parsed_selectors.is_empty()
                && withdrawn.is_none()
            {
                return Err("A blocking report needs a selector".into());
            }
            let aliases_vec: Vec<Box<str>> = r
                .get("aliases")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(|s| s.to_string().into_boxed_str()))
                        .collect()
                })
                .unwrap_or_default();
            let published = r
                .get("published")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string().into_boxed_str());
            let modified = r
                .get("modified")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string().into_boxed_str());
            let classification_review = r
                .get("classification_review")
                .filter(|v| !v.is_null())
                .cloned()
                .map(Box::new);

            records.push(PolicyRecord {
                source,
                id: id.to_string().into_boxed_str(),
                ecosystem,
                name: name.to_string().into_boxed_str(),
                selectors: Selectors::from_vec(parsed_selectors),
                disposition,
                withdrawn,
                aliases: RecordAliases::encode(id, aliases_vec),
                url: RecordUrl::encode(source, id, url),
                published,
                modified,
                classification_review,
            });
        }
        let sources = obj.get("sources").cloned().unwrap_or_else(|| json!({}));
        let canon = canonical(&payload)?;
        let digest: [u8; 32] = Sha256::digest(&canon).into();
        Self::finalize(
            seq,
            generated_at.to_string().into_boxed_str(),
            sources,
            records,
            digest,
        )
    }

    pub fn sequence(&self) -> i64 {
        self.sequence
    }

    pub fn generated_at(&self) -> &str {
        &self.generated_at
    }

    pub fn records(&self) -> &[PolicyRecord] {
        &self.records
    }

    pub fn assess(&self, ecosystem: &str, name: &str, candidate: &str) -> Value {
        let Some(eco_kind) = EcosystemKind::parse(ecosystem) else {
            return json!({"decision": "unknown", "reports": []});
        };
        let Ok(norm_name) = package_name(ecosystem, name) else {
            return json!({"decision": "unknown", "reports": []});
        };
        // A version this build cannot parse cannot be compared, but a report that covers
        // every version of the package still applies to it.
        let parsed_candidate = parse_version(ecosystem, candidate).ok();
        let mut reports = Vec::new();
        let mut has_block = false;
        let start = self.sorted_index.partition_point(|&idx| {
            let rec = &self.records[idx as usize];
            (rec.ecosystem, rec.name.as_ref()) < (eco_kind, norm_name.as_str())
        });
        for &idx in &self.sorted_index[start..] {
            let rec = &self.records[idx as usize];
            if rec.ecosystem != eco_kind || rec.name.as_ref() != norm_name.as_str() {
                break;
            }
            let matched = rec
                .selectors
                .as_slice()
                .iter()
                .any(|sel| match parsed_candidate {
                    Some(ref parsed) => sel.matches_parsed(ecosystem, parsed).unwrap_or(false),
                    None => sel.covers_every_version(),
                });
            if matched {
                if rec.disposition == DispositionKind::Block {
                    has_block = true;
                }
                reports.push(rec.to_json());
            }
        }
        let decision = if has_block {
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
        json!({
            "sequence": self.sequence,
            "generated_at": self.generated_at.as_ref(),
            "records": self.records.len(),
            "stale": age > 86400.0,
            "sources": self.sources.clone(),
            "unknown_policy": "allow",
            "release_age_policy": null,
        })
    }
}

const VALIDATION_PREFIX: &str = "VALIDATION:";

fn val_err<E: de::Error>(msg: impl fmt::Display) -> E {
    E::custom(format!("{VALIDATION_PREFIX}{msg}"))
}

struct StrictI64(i64);

impl<'de> Deserialize<'de> for StrictI64 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = StrictI64;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("an exact integer")
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                Ok(StrictI64(v))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                i64::try_from(v)
                    .map(StrictI64)
                    .map_err(|_| val_err("Invalid policy schema or sequence"))
            }
        }
        deserializer.deserialize_any(V)
    }
}

enum RawSelector {
    All,
    Exact(Vec<Box<str>>),
    Range(Box<str>),
    Interval {
        introduced: Option<Box<str>>,
        end: Option<Box<str>>,
        inclusive: bool,
    },
}

impl RawSelector {
    fn validate(self, ecosystem: &str) -> Result<Selector, String> {
        match self {
            Self::All => Ok(Selector::All),
            Self::Exact(versions) => {
                if versions.is_empty() {
                    return Err("Empty exact selector".into());
                }
                for item in &versions {
                    parse_version(ecosystem, item)?;
                }
                Ok(Selector::Exact(versions.into_boxed_slice()))
            }
            Self::Range(val) => {
                parse_specifier(ecosystem, &val)?;
                Ok(Selector::Range(val))
            }
            Self::Interval {
                introduced,
                end,
                inclusive,
            } => {
                let start = match introduced.as_deref() {
                    None => None,
                    Some(s) => Some(parse_version(ecosystem, s)?),
                };
                let end_v = match end.as_deref() {
                    None => None,
                    Some(s) => Some(parse_version(ecosystem, s)?),
                };
                if let (Some(s), Some(e)) = (start, end_v) {
                    if s > e {
                        return Err("Reversed interval".into());
                    }
                }
                Ok(Selector::Interval {
                    introduced,
                    end,
                    inclusive,
                })
            }
        }
    }
}

impl<'de> Deserialize<'de> for RawSelector {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = RawSelector;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a selector object")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut kind: Option<String> = None;
                let mut versions: Option<Value> = None;
                let mut value: Option<Value> = None;
                let mut introduced: Option<Value> = None;
                let mut end: Option<Value> = None;
                let mut inclusive: Option<Value> = None;
                let mut key_count = 0usize;
                let mut has_unknown = false;
                while let Some(k) = map.next_key::<String>()? {
                    key_count += 1;
                    match k.as_str() {
                        "kind" => {
                            let v: Value = map.next_value()?;
                            kind = v.as_str().map(|s| s.to_string());
                        }
                        "versions" => versions = Some(map.next_value()?),
                        "value" => value = Some(map.next_value()?),
                        "introduced" => introduced = Some(map.next_value()?),
                        "end" => end = Some(map.next_value()?),
                        "inclusive" => inclusive = Some(map.next_value()?),
                        _ => {
                            let _: de::IgnoredAny = map.next_value()?;
                            has_unknown = true;
                        }
                    }
                }
                if has_unknown {
                    return Err(val_err("Unsupported selector"));
                }
                match (
                    kind.as_deref(),
                    key_count,
                    versions,
                    value,
                    introduced,
                    end,
                    inclusive,
                ) {
                    (Some("all"), 1, _, _, _, _, _) => Ok(RawSelector::All),
                    (Some("exact"), 2, Some(versions_val), _, _, _, _) => {
                        let arr = versions_val
                            .as_array()
                            .ok_or_else(|| val_err("Empty exact selector"))?;
                        if arr.is_empty() {
                            return Err(val_err("Empty exact selector"));
                        }
                        let mut out = Vec::with_capacity(arr.len());
                        for item in arr {
                            let s = item.as_str().ok_or_else(|| val_err("Invalid version"))?;
                            out.push(s.to_string().into_boxed_str());
                        }
                        Ok(RawSelector::Exact(out))
                    }
                    (Some("range"), 2, _, Some(range_val), _, _, _) => {
                        let s = range_val
                            .as_str()
                            .ok_or_else(|| val_err("Invalid version range"))?
                            .to_string()
                            .into_boxed_str();
                        Ok(RawSelector::Range(s))
                    }
                    (Some("interval"), 4, _, _, Some(intro_val), Some(end_val), Some(inc_val)) => {
                        let intro_s = match intro_val {
                            Value::Null => None,
                            Value::String(s) => Some(s.into_boxed_str()),
                            _ => return Err(val_err("Invalid interval")),
                        };
                        let end_s = match end_val {
                            Value::Null => None,
                            Value::String(s) => Some(s.into_boxed_str()),
                            _ => return Err(val_err("Invalid interval")),
                        };
                        let inc = inc_val
                            .as_bool()
                            .ok_or_else(|| val_err("Invalid interval"))?;
                        Ok(RawSelector::Interval {
                            introduced: intro_s,
                            end: end_s,
                            inclusive: inc,
                        })
                    }
                    _ => Err(val_err("Unsupported selector")),
                }
            }
        }
        deserializer.deserialize_any(V)
    }
}

struct StreamingPolicyRecord(PolicyRecord);

impl<'de> Deserialize<'de> for StreamingPolicyRecord {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = StreamingPolicyRecord;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a policy record object")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut ecosystem: Option<String> = None;
                let mut name: Option<String> = None;
                let mut source: Option<String> = None;
                let mut disposition: Option<String> = None;
                let mut id: Option<String> = None;
                let mut license: Option<String> = None;
                let mut url: Option<String> = None;
                let mut withdrawn_present = false;
                let mut withdrawn: Option<Box<str>> = None;
                let mut selectors: Option<Vec<RawSelector>> = None;
                let mut aliases: Vec<Box<str>> = Vec::new();
                let mut published: Option<Box<str>> = None;
                let mut modified: Option<Box<str>> = None;
                let mut classification_review: Option<Box<Value>> = None;

                while let Some(k) = map.next_key::<String>()? {
                    match k.as_str() {
                        "ecosystem" => {
                            let v: Option<Value> = map.next_value()?;
                            ecosystem = v.and_then(|x| x.as_str().map(|s| s.to_string()));
                        }
                        "name" => {
                            let v: Option<Value> = map.next_value()?;
                            name = v.and_then(|x| x.as_str().map(|s| s.to_string()));
                        }
                        "source" => {
                            let v: Option<Value> = map.next_value()?;
                            source = v.and_then(|x| x.as_str().map(|s| s.to_string()));
                        }
                        "disposition" => {
                            let v: Option<Value> = map.next_value()?;
                            disposition = v.and_then(|x| x.as_str().map(|s| s.to_string()));
                        }
                        "id" => {
                            let v: Option<Value> = map.next_value()?;
                            id = v.and_then(|x| x.as_str().map(|s| s.to_string()));
                        }
                        "license" => {
                            let v: Option<Value> = map.next_value()?;
                            license = v.and_then(|x| x.as_str().map(|s| s.to_string()));
                        }
                        "url" => {
                            let v: Option<Value> = map.next_value()?;
                            url = v.and_then(|x| x.as_str().map(|s| s.to_string()));
                        }
                        "withdrawn" => {
                            withdrawn_present = true;
                            let v: Value = map.next_value()?;
                            match v {
                                Value::Null => withdrawn = None,
                                Value::String(s) => {
                                    parse_timestamp(&s).map_err(val_err)?;
                                    withdrawn = Some(s.into_boxed_str());
                                }
                                _ => return Err(val_err("Invalid withdrawn")),
                            }
                        }
                        "selectors" => {
                            selectors =
                                Some(map.next_value::<Vec<RawSelector>>().map_err(|e| {
                                    let s = e.to_string();
                                    if s.contains(VALIDATION_PREFIX) {
                                        e
                                    } else {
                                        val_err("Invalid selectors")
                                    }
                                })?);
                        }
                        "aliases" => {
                            let v: Value = map.next_value()?;
                            if let Some(arr) = v.as_array() {
                                aliases = arr
                                    .iter()
                                    .filter_map(|x| {
                                        x.as_str().map(|s| s.to_string().into_boxed_str())
                                    })
                                    .collect();
                            }
                        }
                        "published" => {
                            let v: Value = map.next_value()?;
                            published = v.as_str().map(|s| s.to_string().into_boxed_str());
                        }
                        "modified" => {
                            let v: Value = map.next_value()?;
                            modified = v.as_str().map(|s| s.to_string().into_boxed_str());
                        }
                        "classification_review" => {
                            let v: Value = map.next_value()?;
                            if !v.is_null() {
                                classification_review = Some(Box::new(v));
                            }
                        }
                        _ => {
                            let _: de::IgnoredAny = map.next_value()?;
                        }
                    }
                }

                let eco_str = ecosystem
                    .as_deref()
                    .ok_or_else(|| val_err("Invalid package or source"))?;
                let eco_kind = EcosystemKind::parse(eco_str)
                    .ok_or_else(|| val_err("Unsupported ecosystem"))?;
                let name_owned = name.ok_or_else(|| val_err("Invalid package or source"))?;
                let src_str = source
                    .as_deref()
                    .ok_or_else(|| val_err("Invalid package or source"))?;
                let src_kind = SourceKind::parse(src_str)
                    .ok_or_else(|| val_err("Invalid package or source"))?;
                if package_name(eco_str, &name_owned).map_err(val_err)? != name_owned {
                    return Err(val_err("Invalid package or source"));
                }
                let disp_str = disposition
                    .as_deref()
                    .ok_or_else(|| val_err("Invalid disposition or identity"))?;
                let disp_kind = DispositionKind::parse(disp_str)
                    .ok_or_else(|| val_err("Invalid disposition or identity"))?;
                let id_owned = id
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| val_err("Invalid disposition or identity"))?;
                let lic_str = license.as_deref().unwrap_or("");
                let url_str = url.as_deref().unwrap_or("");
                if lic_str != src_kind.expected_license() || !url_str.starts_with("https://") {
                    return Err(val_err("Missing provenance"));
                }
                if !withdrawn_present {
                    return Err(val_err("Invalid withdrawn"));
                }
                let raw_sels = selectors.ok_or_else(|| val_err("Invalid selectors"))?;
                let mut valid_sels = Vec::with_capacity(raw_sels.len());
                for rs in raw_sels {
                    valid_sels.push(rs.validate(eco_str).map_err(val_err)?);
                }
                if disp_kind == DispositionKind::Block
                    && valid_sels.is_empty()
                    && withdrawn.is_none()
                {
                    return Err(val_err("A blocking report needs a selector"));
                }

                let url_enc = RecordUrl::encode(src_kind, &id_owned, url_str);
                let alias_enc = RecordAliases::encode(&id_owned, aliases);
                Ok(StreamingPolicyRecord(PolicyRecord {
                    source: src_kind,
                    id: id_owned.into_boxed_str(),
                    ecosystem: eco_kind,
                    name: name_owned.into_boxed_str(),
                    selectors: Selectors::from_vec(valid_sels),
                    disposition: disp_kind,
                    withdrawn,
                    aliases: alias_enc,
                    url: url_enc,
                    published,
                    modified,
                    classification_review,
                }))
            }
        }
        deserializer.deserialize_any(V)
    }
}

struct StreamingRecords(Vec<PolicyRecord>);

impl<'de> Deserialize<'de> for StreamingRecords {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = StreamingRecords;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a sequence of policy records")
            }
            fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Self::Value, S::Error> {
                let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(MAX_RECORDS));
                while let Some(rec) = seq.next_element::<StreamingPolicyRecord>()? {
                    if out.len() >= MAX_RECORDS {
                        return Err(val_err("Invalid record count"));
                    }
                    out.push(rec.0);
                }
                Ok(StreamingRecords(out))
            }
        }
        deserializer.deserialize_seq(V)
    }
}

struct StreamingPolicy {
    sequence: i64,
    generated_at: Box<str>,
    sources: Value,
    records: Vec<PolicyRecord>,
}

impl<'de> Deserialize<'de> for StreamingPolicy {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = StreamingPolicy;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a policy object")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut schema: Option<String> = None;
                let mut sequence: Option<i64> = None;
                let mut generated_at: Option<String> = None;
                let mut sources: Option<Value> = None;
                let mut records: Option<Vec<PolicyRecord>> = None;

                while let Some(k) = map.next_key::<String>()? {
                    match k.as_str() {
                        "schema" => {
                            let v: Value = map.next_value()?;
                            schema = v.as_str().map(|s| s.to_string());
                        }
                        "sequence" => {
                            sequence = Some(
                                map.next_value::<StrictI64>()
                                    .map_err(|_| val_err("Invalid policy schema or sequence"))?
                                    .0,
                            );
                        }
                        "generated_at" => {
                            let v: Value = map.next_value()?;
                            generated_at = v.as_str().map(|s| s.to_string());
                        }
                        "sources" => {
                            sources = Some(map.next_value()?);
                        }
                        "records" => {
                            records = Some(
                                map.next_value::<StreamingRecords>()
                                    .map_err(|e| {
                                        let s = e.to_string();
                                        if s.contains(VALIDATION_PREFIX) {
                                            e
                                        } else {
                                            val_err("Invalid record count")
                                        }
                                    })?
                                    .0,
                            );
                        }
                        _ => {
                            let _: de::IgnoredAny = map.next_value()?;
                        }
                    }
                }

                if schema.as_deref() != Some(SCHEMA) {
                    return Err(val_err("Invalid policy schema or sequence"));
                }
                let seq = sequence.ok_or_else(|| val_err("Invalid policy schema or sequence"))?;
                if seq < 1 {
                    return Err(val_err("Invalid policy schema or sequence"));
                }
                let gen_str = generated_at.ok_or_else(|| val_err("Invalid generated_at"))?;
                let gen_dt = parse_timestamp(&gen_str).map_err(val_err)?;
                if gen_dt.timestamp() > Utc::now().timestamp() + 300 {
                    return Err(val_err("Policy is from the future"));
                }
                let recs = records.ok_or_else(|| val_err("Invalid record count"))?;
                if recs.len() > MAX_RECORDS {
                    return Err(val_err("Invalid record count"));
                }
                Ok(StreamingPolicy {
                    sequence: seq,
                    generated_at: gen_str.into_boxed_str(),
                    sources: sources.unwrap_or_else(|| json!({})),
                    records: recs,
                })
            }
        }
        deserializer.deserialize_any(V)
    }
}

struct HashingLimitedReader<R> {
    inner: R,
    hasher: Sha256,
    limit: usize,
    read_bytes: usize,
    exceeded: bool,
}

impl<R: Read> HashingLimitedReader<R> {
    fn new(inner: R, limit: usize) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
            limit,
            read_bytes: 0,
            exceeded: false,
        }
    }
}

impl<R: Read> Read for HashingLimitedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n == 0 {
            return Ok(0);
        }
        if self.read_bytes.saturating_add(n) > self.limit {
            self.exceeded = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Invalid or oversized expanded policy",
            ));
        }
        self.read_bytes += n;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }
}

fn map_streaming_error(err: serde_json::Error, exceeded: bool, compressed: bool) -> String {
    if exceeded || (compressed && err.is_io()) {
        return "Invalid or oversized expanded policy".into();
    }
    let msg = err.to_string();
    if let Some(pos) = msg.find(VALIDATION_PREFIX) {
        let rest = &msg[pos + VALIDATION_PREFIX.len()..];
        let cleaned = match rest.rfind(" at line ") {
            Some(i) => &rest[..i],
            None => rest,
        };
        return cleaned.to_string();
    }
    "Invalid policy JSON".into()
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
    let envelope: Value =
        serde_json::from_slice(data).map_err(|_| "Invalid policy envelope".to_string())?;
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

    match env_obj.get("encoding") {
        Some(Value::String(enc)) if enc == "zlib" => {
            let mut message = Vec::with_capacity(COMPRESSED_CONTEXT.len() + payload_bytes.len());
            message.extend_from_slice(COMPRESSED_CONTEXT);
            message.extend_from_slice(&payload_bytes);
            key.verify(&message, &signature)
                .map_err(|_| "Invalid signature".to_string())?;
            drop(message);
            drop(envelope);
            let decoder = ZlibDecoder::new(payload_bytes.as_slice());
            let limited = HashingLimitedReader::new(decoder, max_payload_bytes);
            let mut reader = BufReader::with_capacity(64 * 1024, limited);
            let parsed_res: Result<StreamingPolicy, serde_json::Error> = {
                let mut de = serde_json::Deserializer::from_reader(&mut reader);
                match StreamingPolicy::deserialize(&mut de) {
                    Ok(p) => de.end().map(|()| p),
                    Err(e) => Err(e),
                }
            };
            let parsed = parsed_res
                .map_err(|err| map_streaming_error(err, reader.get_ref().exceeded, true))?;
            let mut limited = reader.into_inner();
            // Drain any remaining EOF frame bytes (zlib Adler32 trailer) & verify full input consumed.
            let mut eof_buf = [0u8; 64];
            let extra = limited
                .read(&mut eof_buf)
                .map_err(|_| "Invalid or oversized expanded policy".to_string())?;
            if extra != 0 || limited.inner.total_in() as usize != payload_bytes.len() {
                return Err("Invalid or oversized expanded policy".into());
            }
            let digest: [u8; 32] = limited.hasher.finalize().into();
            Policy::finalize(
                parsed.sequence,
                parsed.generated_at,
                parsed.sources,
                parsed.records,
                digest,
            )
        }
        None => {
            key.verify(&payload_bytes, &signature)
                .map_err(|_| "Invalid signature".to_string())?;
            drop(envelope);
            if payload_bytes.len() > max_payload_bytes {
                return Err("Invalid or oversized expanded policy".into());
            }
            let mut de = serde_json::Deserializer::from_slice(&payload_bytes);
            let parsed = StreamingPolicy::deserialize(&mut de)
                .map_err(|err| map_streaming_error(err, false, false))?;
            de.end()
                .map_err(|err| map_streaming_error(err, false, false))?;
            let digest: [u8; 32] = Sha256::digest(&payload_bytes).into();
            Policy::finalize(
                parsed.sequence,
                parsed.generated_at,
                parsed.sources,
                parsed.records,
                digest,
            )
        }
        _ => Err("Unsupported policy encoding".into()),
    }
}

const MAX_ETAG_BYTES: usize = 512;
const MAX_ETAG_FILE_BYTES: u64 = 4096;

pub fn sanitize_etag(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_ETAG_BYTES {
        return None;
    }
    if !trimmed.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return None;
    }
    Some(trimmed.to_string())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SavedEtag {
    url: String,
    etag: String,
    policy_sha256: String,
}

fn etag_path_for(policy_path: &Path) -> PathBuf {
    let mut name = policy_path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_else(|| std::ffi::OsString::from("policy.json"));
    name.push(".etag");
    policy_path.with_file_name(name)
}

fn load_saved_etag(policy_path: &Path, expected_sha256: &[u8; 32]) -> Option<SavedEtag> {
    let path = etag_path_for(policy_path);
    let file = File::open(&path).ok()?;
    let mut raw = Vec::new();
    file.take(MAX_ETAG_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .ok()?;
    if raw.len() as u64 > MAX_ETAG_FILE_BYTES {
        return None;
    }
    let val: Value = serde_json::from_slice(&raw).ok()?;
    let obj = val.as_object()?;
    let url = obj.get("url")?.as_str()?.trim();
    if url.is_empty() || url.len() > 2048 {
        return None;
    }
    let etag = sanitize_etag(obj.get("etag")?.as_str()?)?;
    let policy_sha256 = obj.get("policy_sha256")?.as_str()?;
    let expected_hex = hex::encode(expected_sha256);
    if policy_sha256 != expected_hex {
        return None;
    }
    Some(SavedEtag {
        url: url.to_string(),
        etag,
        policy_sha256: expected_hex,
    })
}

#[derive(Debug)]
pub struct PolicyStore {
    pub path: PathBuf,
    pub public_key: Vec<u8>,
    pub policy: Option<Policy>,
    pub error: Option<String>,
    signed_sha256: Option<[u8; 32]>,
    etag: Option<SavedEtag>,
}

impl PolicyStore {
    pub fn open(path: impl AsRef<Path>, public_key: Vec<u8>) -> Result<Self, String> {
        let path = path.as_ref().to_path_buf();
        let (policy, signed_sha256, etag) = if path.exists() {
            let file = File::open(&path).map_err(|e| e.to_string())?;
            let mut data = Vec::new();
            file.take((MAX_BYTES + 1) as u64)
                .read_to_end(&mut data)
                .map_err(|e| e.to_string())?;
            let digest: [u8; 32] = Sha256::digest(&data).into();
            let verified = verify(&data, &public_key)?;
            let saved_etag = load_saved_etag(&path, &digest);
            (Some(verified), Some(digest), saved_etag)
        } else {
            (None, None, None)
        };
        Ok(Self {
            path,
            public_key,
            policy,
            error: None,
            signed_sha256,
            etag,
        })
    }

    pub fn from_verified(
        path: impl AsRef<Path>,
        public_key: Vec<u8>,
        policy: Policy,
        signed_data: &[u8],
    ) -> Self {
        let digest: [u8; 32] = Sha256::digest(signed_data).into();
        Self {
            path: path.as_ref().to_path_buf(),
            public_key,
            policy: Some(policy),
            error: None,
            signed_sha256: Some(digest),
            etag: None,
        }
    }

    /// SHA-256 of the cached policy file as it is on disk now, if it is readable and in bounds.
    fn disk_sha256(&self) -> Option<[u8; 32]> {
        let file = File::open(&self.path).ok()?;
        let mut data = Vec::new();
        file.take((MAX_BYTES + 1) as u64)
            .read_to_end(&mut data)
            .ok()?;
        if data.len() > MAX_BYTES {
            return None;
        }
        Some(Sha256::digest(&data).into())
    }

    /// Whether the on-disk cache holds exactly the verified policy this store is serving.
    pub fn disk_matches_verified(&self) -> bool {
        self.policy.is_some()
            && self.signed_sha256.is_some()
            && self.disk_sha256() == self.signed_sha256
    }

    pub fn etag_for_url(&self, url: &str) -> Option<&str> {
        if !self.disk_matches_verified() {
            return None;
        }
        let sha = self.signed_sha256?;
        let saved = self.etag.as_ref()?;
        if saved.url == url && saved.policy_sha256 == hex::encode(sha) {
            Some(saved.etag.as_str())
        } else {
            None
        }
    }

    pub fn record_etag(&mut self, url: &str, etag: Option<&str>) {
        if let (Some(clean), Some(sha)) = (etag.and_then(sanitize_etag), self.signed_sha256) {
            if self.policy.is_some() && !url.is_empty() && url.len() <= 2048 {
                let policy_sha256 = hex::encode(sha);
                let body = json!({
                    "url": url,
                    "etag": clean,
                    "policy_sha256": policy_sha256,
                });
                if let Ok(bytes) = serde_json::to_vec(&body) {
                    let _ = atomic_write(&etag_path_for(&self.path), &bytes);
                }
                self.etag = Some(SavedEtag {
                    url: url.to_string(),
                    etag: clean,
                    policy_sha256,
                });
                return;
            }
        }
        self.clear_etag();
    }

    pub fn clear_etag(&mut self) {
        self.etag = None;
        let _ = std::fs::remove_file(etag_path_for(&self.path));
    }

    pub fn install(&mut self, data: &[u8]) -> Result<(), String> {
        let incoming_sha: [u8; 32] = Sha256::digest(data).into();
        if self.policy.is_some() && self.signed_sha256 == Some(incoming_sha) {
            if !self.path.is_file() {
                atomic_write(&self.path, data).map_err(|e| e.to_string())?;
            }
            self.error = None;
            return Ok(());
        }
        let candidate = verify(data, &self.public_key)?;
        self.install_verified(data, candidate, incoming_sha)
    }

    pub fn install_verified_bytes(&mut self, data: &[u8], candidate: Policy) -> Result<(), String> {
        let incoming_sha: [u8; 32] = Sha256::digest(data).into();
        self.install_verified(data, candidate, incoming_sha)
    }

    fn install_verified(
        &mut self,
        data: &[u8],
        candidate: Policy,
        incoming_sha: [u8; 32],
    ) -> Result<(), String> {
        if let Some(ref current) = self.policy {
            let cur_ts = parse_timestamp(current.generated_at())?;
            let prop_ts = parse_timestamp(candidate.generated_at())?;
            if candidate.sequence() < current.sequence() || prop_ts < cur_ts {
                return Err("Policy rollback refused".into());
            }
            if candidate.sequence() == current.sequence() {
                if candidate.canonical_sha256 != current.canonical_sha256 {
                    return Err("Policy sequence reused".into());
                }
                if !self.path.is_file() {
                    atomic_write(&self.path, data).map_err(|e| e.to_string())?;
                }
                if self.signed_sha256 != Some(incoming_sha) {
                    self.clear_etag();
                }
                self.signed_sha256 = Some(incoming_sha);
                self.error = None;
                return Ok(());
            }
        }
        atomic_write(&self.path, data).map_err(|e| e.to_string())?;
        if self.signed_sha256 != Some(incoming_sha) {
            self.clear_etag();
        }
        self.policy = Some(candidate);
        self.signed_sha256 = Some(incoming_sha);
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
    datadog_records_excluding(manifest, ecosystem, None)
}

/// Like [`datadog_records`], and also lists the entries that were left out.
///
/// The manifest is third-party data. One entry whose name is not a valid package identity
/// is skipped, the way `osv_records` skips one, rather than failing the whole collection
/// and halting publication for everyone. A manifest with no usable entry at all is still an
/// error, so a broken upstream cannot silently clear this source's records.
pub fn datadog_records_excluding(
    manifest: &Value,
    ecosystem: &str,
    mut excluded: Option<&mut Vec<Value>>,
) -> Result<Vec<Value>, String> {
    let obj = manifest
        .as_object()
        .filter(|m| !m.is_empty())
        .ok_or_else(|| "Invalid or empty Datadog manifest".to_string())?;
    let mut rows = Vec::with_capacity(obj.len());
    for (name, versions) in obj {
        if package_name(ecosystem, name).is_err() {
            if let Some(ref mut exc) = excluded {
                let clipped: String = name.chars().take(214).collect();
                exc.push(json!({
                    "id": format!("{ecosystem}:{clipped}"),
                    "reason": "invalid_package_identity",
                }));
            }
            continue;
        }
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
    if rows.is_empty() {
        return Err("Datadog manifest has no valid package names".to_string());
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
                            if let Some(key) = ev_obj.keys().next().map(String::as_str) {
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
        let disposition =
            if reviewed_ids.contains(identifier) && !selectors.is_empty() && !unsupported {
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
                .filter_map(|item| {
                    item.get("value")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string())
                })
                .collect()
        })
        .unwrap_or_default();
    let references: Vec<&str> = document
        .get("references")
        .and_then(|v| v.as_array())
        .map(|arr| arr.iter().filter_map(|v| v.as_str()).collect())
        .unwrap_or_default();
    let is_imported_openssf = aliases.iter().any(|v| v.starts_with("MAL-"))
        || references.iter().any(|v| {
            v.contains("ossf/malicious-packages") || v.contains("osv.dev/vulnerability/MAL-")
        });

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
                previous.get_mut("selectors").and_then(|v| v.as_array_mut()),
                row.get("selectors").and_then(|v| v.as_array()),
            ) {
                for s in new_sels {
                    if !prev_sels.contains(s) {
                        prev_sels.push(s.clone());
                    }
                }
            }
            if row["disposition"].as_str() == Some("review") {
                if let Some(obj) = previous.as_object_mut() {
                    obj.insert("disposition".into(), Value::String("review".into()));
                }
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
