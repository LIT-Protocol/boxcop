//! Bounded readers for additional local inventory metadata (JAR/Maven, WordPress, Avada, Nextcloud, GitLab, ClickHouse cask).

use crate::software_inventory::Scan;
use regex::Regex;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::io::{Cursor, Read};
use std::os::fd::BorrowedFd;
use std::path::Path;
use std::sync::LazyLock;
use zip::ZipArchive;

pub const MAX_JAR: usize = 8 * 1024 * 1024;
pub const MAX_PROPERTIES: usize = 16 * 1024;
pub const MAX_JAR_ENTRIES: usize = 4096;

pub fn maven_target(entry_name: &str) -> Option<&'static str> {
    match entry_name {
        "META-INF/maven/com.fasterxml.jackson.core/jackson-databind/pom.properties" => {
            Some("com.fasterxml.jackson.core:jackson-databind")
        }
        "META-INF/maven/tools.jackson.core/jackson-databind/pom.properties" => {
            Some("tools.jackson.core:jackson-databind")
        }
        "META-INF/maven/org.keycloak/keycloak-services/pom.properties" => {
            Some("org.keycloak:keycloak-services")
        }
        _ => None,
    }
}

pub fn check_zip_directory(data: &[u8]) -> Result<(), String> {
    let start = data.len().saturating_sub(65557);
    let end = data[start..]
        .windows(4)
        .rposition(|w| w == b"PK\x05\x06")
        .map(|rel| start + rel)
        .ok_or_else(|| "missing ZIP directory".to_string())?;
    if end + 22 > data.len() {
        return Err("missing ZIP directory".into());
    }
    let disk = u16::from_le_bytes([data[end + 4], data[end + 5]]);
    let dir_disk = u16::from_le_bytes([data[end + 6], data[end + 7]]);
    let count_disk = u16::from_le_bytes([data[end + 8], data[end + 9]]) as usize;
    let count = u16::from_le_bytes([data[end + 10], data[end + 11]]) as usize;
    let size = u32::from_le_bytes([
        data[end + 12],
        data[end + 13],
        data[end + 14],
        data[end + 15],
    ]) as usize;
    let offset = u32::from_le_bytes([
        data[end + 16],
        data[end + 17],
        data[end + 18],
        data[end + 19],
    ]) as usize;
    let comment = u16::from_le_bytes([data[end + 20], data[end + 21]]) as usize;

    if disk != 0
        || dir_disk != 0
        || count != count_disk
        || count > MAX_JAR_ENTRIES
        || end + 22 + comment != data.len()
        || offset.saturating_add(size) != end
    {
        return Err("unsupported ZIP directory".into());
    }
    let mut pos = offset;
    let mut actual = 0usize;
    while pos < end {
        if actual >= MAX_JAR_ENTRIES || pos + 46 > end || &data[pos..pos + 4] != b"PK\x01\x02" {
            return Err("invalid or oversized ZIP directory".into());
        }
        let name_len = u16::from_le_bytes([data[pos + 28], data[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([data[pos + 30], data[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([data[pos + 32], data[pos + 33]]) as usize;
        pos = pos
            .saturating_add(46)
            .saturating_add(name_len)
            .saturating_add(extra_len)
            .saturating_add(comment_len);
        actual += 1;
    }
    if pos != end || actual != count {
        return Err("inconsistent ZIP directory".into());
    }
    Ok(())
}

static PROP_LINE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(groupId|artifactId|version)\s*[=:]\s*(.*)$").unwrap());

fn parse_properties(data: &[u8]) -> Result<HashMap<String, String>, String> {
    if !data.is_ascii() {
        return Err("non-ascii Maven properties".into());
    }
    let text = std::str::from_utf8(data).map_err(|_| "invalid ascii".to_string())?;
    let mut result = HashMap::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
            continue;
        }
        if line.contains('\\') {
            return Err("escaped Maven properties".into());
        }
        if let Some(caps) = PROP_LINE_RE.captures(line) {
            let key = caps[1].to_string();
            if result.contains_key(&key) {
                return Err("duplicate Maven property".into());
            }
            result.insert(key, caps[2].to_string());
        }
    }
    if !result.contains_key("groupId")
        || !result.contains_key("artifactId")
        || !result.contains_key("version")
    {
        return Err("missing Maven identity".into());
    }
    Ok(result)
}

fn inspect_jar(scan: &mut Scan, fd: BorrowedFd<'_>, path: &Path, name: &str) -> Result<(), String> {
    let (data, info) = scan.read(fd, name, MAX_JAR)?;
    check_zip_directory(&data)?;
    let mut archive =
        ZipArchive::new(Cursor::new(data.as_slice())).map_err(|e| format!("invalid zip: {e}"))?;
    if archive.len() > MAX_JAR_ENTRIES {
        return Err("too many JAR entries".into());
    }
    let mut target_indices = Vec::new();
    let mut seen_names = HashSet::new();
    for i in 0..archive.len() {
        let entry = archive.by_index_raw(i).map_err(|e| e.to_string())?;
        let fname = entry.name().map_err(|e| e.to_string())?.into_owned();
        if maven_target(&fname).is_some() {
            if !seen_names.insert(fname.clone()) {
                return Err("duplicate JAR metadata".into());
            }
            target_indices.push((i, fname));
        }
    }
    if target_indices.is_empty() {
        return Err("missing Maven metadata".into());
    }
    let mut pending = Vec::new();
    for (idx, fname) in target_indices {
        if !scan.available() {
            return Ok(());
        }
        scan.entries += 1;
        let mut entry = archive.by_index(idx).map_err(|e| e.to_string())?;
        if entry.size() > MAX_PROPERTIES as u64 || entry.encrypted() {
            return Err("oversized/encrypted Maven metadata".into());
        }
        let mut raw = Vec::new();
        entry
            .by_ref()
            .take((MAX_PROPERTIES + 1) as u64)
            .read_to_end(&mut raw)
            .map_err(|e| e.to_string())?;
        if raw.len() > MAX_PROPERTIES {
            return Err("oversized Maven properties".into());
        }
        let row = parse_properties(&raw)?;
        let identity = format!("{}:{}", row["groupId"], row["artifactId"]);
        if Some(identity.as_str()) != maven_target(&fname) {
            return Err("mismatched Maven identity".into());
        }
        pending.push((identity, row["version"].clone()));
    }
    let item = path.join(name);
    for (identity, version) in pending {
        scan.record(
            &identity,
            &version,
            &item,
            "maven_archive_metadata",
            &data,
            Some(&info),
            "unknown",
        );
    }
    Ok(())
}

static JAR_NAME_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(jackson-databind|keycloak-services)(?:-[^/]+)?\.jar$").unwrap()
});
static PHP_COMMENT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)/\*.*?\*/|//[^\n]*|#[^\n]*").unwrap());
static WP_ASSIGN_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\$wp_version\s*=").unwrap());
static WP_SINGLE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^\s*\$wp_version\s*=\s*'([^'\n]*)'\s*;\s*$").unwrap());
static WP_DOUBLE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?m)^\s*\$wp_version\s*=\s*"([^"\n]*)"\s*;\s*$"#).unwrap());
static CSS_COMMENT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)^\s*/\*(.*?)\*/").unwrap());
static CSS_HEADER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*\*?\s*([A-Za-z ]+):\s*(.*?)\s*$").unwrap());
static AVADA_URI_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^https?://(?:avada\.com|avada\.theme-fusion\.com|theme-fusion\.com)/?$").unwrap()
});

pub fn inspect(
    scan: &mut Scan,
    fd: BorrowedFd<'_>,
    path: &Path,
    name: &str,
) -> Result<bool, String> {
    let item = path.join(name);
    if JAR_NAME_RE.is_match(name) {
        inspect_jar(scan, fd, path, name)?;
        return Ok(true);
    }
    let dir_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let parent_name = path
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let grandparent_name = path
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("");

    if name == "version.php" && dir_name == "wp-includes" {
        let (data, info) = scan.read(fd, name, 262_144)?;
        let text = std::str::from_utf8(&data).map_err(|_| "invalid utf-8".to_string())?;
        if !text.trim_start().starts_with("<?php") {
            return Err("invalid WordPress version file".into());
        }
        let cleaned = PHP_COMMENT_RE.replace_all(text, "");
        let assignments = WP_ASSIGN_RE.find_iter(&cleaned).count();
        let mut literals = Vec::new();
        for caps in WP_SINGLE_RE.captures_iter(&cleaned) {
            if !caps[1].contains('"') {
                literals.push(caps[1].to_string());
            }
        }
        for caps in WP_DOUBLE_RE.captures_iter(&cleaned) {
            if !caps[1].contains('\'') {
                literals.push(caps[1].to_string());
            }
        }
        let version = if assignments == 1 && literals.len() == 1 {
            literals.remove(0)
        } else {
            String::new()
        };
        if version.is_empty() {
            scan.issue("ambiguous_wordpress_version", None);
        }
        scan.record(
            "wordpress",
            &version,
            &item,
            "cms_metadata",
            &data,
            Some(&info),
            "unknown",
        );
        return Ok(true);
    }

    if name == "style.css" && parent_name == "themes" && grandparent_name == "wp-content" {
        let (data, info) = scan.read(fd, name, 262_144)?;
        let prefix = &data[..data.len().min(8192)];
        // The 8 KiB cut may split a multi-byte character; that is not invalid UTF-8.
        let text = match std::str::from_utf8(prefix) {
            Ok(text) => text,
            Err(e) if e.error_len().is_none() => {
                std::str::from_utf8(&prefix[..e.valid_up_to()]).unwrap_or("")
            }
            Err(_) => return Err("invalid utf-8".into()),
        };
        let Some(comment) = CSS_COMMENT_RE.captures(text) else {
            return Ok(true);
        };
        let mut headers: HashMap<String, String> = HashMap::new();
        for line in comment[1].lines() {
            if let Some(caps) = CSS_HEADER_RE.captures(line) {
                let key = caps[1].trim().to_ascii_lowercase();
                if !matches!(
                    key.as_str(),
                    "theme name" | "theme uri" | "version" | "template"
                ) {
                    continue;
                }
                if headers.contains_key(&key) {
                    return Err("duplicate theme header".into());
                }
                headers.insert(key, caps[2].to_string());
            }
        }
        let is_avada = headers.get("theme name").map(|s| s.as_str()) == Some("Avada")
            && headers
                .get("template")
                .map(|s| s.is_empty())
                .unwrap_or(true)
            && AVADA_URI_RE.is_match(headers.get("theme uri").map(|s| s.as_str()).unwrap_or(""));
        if is_avada {
            let ver = headers.get("version").map(|s| s.as_str()).unwrap_or("");
            scan.record(
                "avada",
                ver,
                &item,
                "theme_metadata_candidate",
                &data,
                Some(&info),
                "unknown",
            );
        }
        return Ok(true);
    }

    if name == "info.xml" && dir_name == "appinfo" {
        let (data, info) = scan.read(fd, name, 262_144)?;
        let text = std::str::from_utf8(&data).map_err(|_| "invalid utf-8".to_string())?;
        let upper = text.to_ascii_uppercase();
        if upper.contains("<!DOCTYPE") || upper.contains("<!ENTITY") {
            return Err("XML declarations are not accepted".into());
        }
        let doc = roxmltree::Document::parse(text).map_err(|e| e.to_string())?;
        let root = doc.root_element();
        if root.tag_name().name() != "info" {
            return Err("invalid Nextcloud info".into());
        }
        let ids: Vec<_> = root
            .children()
            .filter(|n| n.is_element() && n.tag_name().name() == "id")
            .collect();
        if ids.len() != 1 {
            return Err("ambiguous Nextcloud identity".into());
        }
        if ids[0].text() == Some("richdocumentscode") {
            let versions: Vec<_> = root
                .children()
                .filter(|n| n.is_element() && n.tag_name().name() == "version")
                .collect();
            if versions.len() != 1 {
                return Err("ambiguous Nextcloud version".into());
            }
            let ver = versions[0].text().unwrap_or("");
            scan.record(
                "richdocumentscode",
                ver,
                &item,
                "nextcloud_app_metadata",
                &data,
                Some(&info),
                "unknown",
            );
        }
        return Ok(true);
    }

    if name == "VERSION" && dir_name == "gitlab-rails" {
        let (data, info) = scan.read(fd, name, 262_144)?;
        if !data.is_ascii() {
            return Err("non-ascii VERSION".into());
        }
        let ver = std::str::from_utf8(&data)
            .map_err(|_| "invalid ascii".to_string())?
            .trim();
        scan.record(
            "gitlab",
            ver,
            &item,
            "gitlab_version_metadata",
            &data,
            Some(&info),
            "unknown",
        );
        return Ok(true);
    }

    if name == "INSTALL_RECEIPT.json" && dir_name == ".metadata" && parent_name == "clickhouse" {
        let (data, info) = scan.read(fd, name, 262_144)?;
        let row: Value = serde_json::from_slice(&data).map_err(|e| e.to_string())?;
        let source = row
            .get("source")
            .and_then(|v| v.as_object())
            .ok_or_else(|| "invalid cask receipt".to_string())?;
        let mut version = source
            .get("version")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if source.get("tap").and_then(|v| v.as_str()) != Some("homebrew/cask") {
            version = "unverified-cask-metadata".to_string();
        }
        scan.record(
            "clickhouse",
            &version,
            &item,
            "cask_version_metadata",
            &data,
            Some(&info),
            "unknown",
        );
        return Ok(true);
    }

    Ok(false)
}
