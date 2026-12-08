//! Read bounded local deployment declarations (Docker Compose, Kubernetes, go.mod).

use crate::remaining_advisories;
use crate::software_inventory::Scan;
use regex::Regex;
use saphyr_parser::{Event, Parser, ScalarStyle, Tag};
use serde_json::{Map, Value};
use std::collections::{BTreeSet, HashMap};
use std::os::fd::BorrowedFd;
use std::path::Path;
use std::sync::LazyLock;

pub const IMAGES: &[(&str, &str)] = &[
    ("ghcr.io/kubeflow/kfp-frontend", "kubeflow-frontend"),
    ("ghcr.io/gitroomhq/postiz-app", "postiz"),
    ("rancher/rancher", "rancher"),
    ("docker.io/rancher/rancher", "rancher"),
    ("rancher/fleet", "fleet"),
    ("docker.io/rancher/fleet", "fleet"),
    ("ghcr.io/zitadel/zitadel", "zitadel"),
];

pub const COMPOSE_FILES: &[&str] = &[
    "compose.yaml",
    "compose.yml",
    "docker-compose.yaml",
    "docker-compose.yml",
    "compose.json",
    "docker-compose.json",
];

fn kube_api_version(kind: &str) -> Option<&'static str> {
    match kind {
        "Pod" | "List" => Some("v1"),
        "Deployment" | "StatefulSet" | "DaemonSet" => Some("apps/v1"),
        "Job" | "CronJob" => Some("batch/v1"),
        _ => None,
    }
}

fn image_product(repo: &str) -> Option<&'static str> {
    IMAGES
        .iter()
        .find(|(r, _)| *r == repo)
        .map(|(_, prod)| *prod)
}

static TAG_VER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^v?[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}$").unwrap());
static GO_DIRECTIVE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(require|replace|exclude)\s+(.+)$").unwrap());
static GO_VER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^v[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}$").unwrap());

pub fn image_identity(value: &Value) -> Result<Option<(String, String)>, String> {
    let s = value
        .as_str()
        .ok_or_else(|| "invalid image reference".to_string())?;
    if s.len() > 512 {
        return Err("invalid image reference".into());
    }
    let has_digest = s.contains('@');
    let reference = s.split('@').next().unwrap_or(s);
    let (repository, tag) = match reference.rsplit_once(':') {
        Some((repo, t)) if !t.contains('/') => (repo, t),
        _ => (reference, ""),
    };
    let Some(product) = image_product(repository) else {
        return Ok(None);
    };
    let version = if has_digest || !TAG_VER_RE.is_match(tag) {
        String::new()
    } else {
        tag.strip_prefix('v').unwrap_or(tag).to_string()
    };
    Ok(Some((product.to_string(), version)))
}

enum Frame {
    Seq(Vec<Value>),
    Map {
        entries: Map<String, Value>,
        pending_key: Option<String>,
    },
}

fn check_yaml_tag(tag: Option<&Tag>) -> Result<(), String> {
    if let Some(t) = tag {
        if t.handle != "tag:yaml.org,2002:"
            || !matches!(
                t.suffix.as_str(),
                "str" | "int" | "float" | "bool" | "null" | "seq" | "map"
            )
        {
            return Err("unsupported YAML tag".into());
        }
    }
    Ok(())
}

fn parse_yaml_scalar(val: &str, style: ScalarStyle, tag: Option<&Tag>) -> Result<Value, String> {
    check_yaml_tag(tag)?;
    if matches!(
        style,
        ScalarStyle::SingleQuoted
            | ScalarStyle::DoubleQuoted
            | ScalarStyle::Literal
            | ScalarStyle::Folded
    ) || tag.map(|t| t.suffix.as_str()) == Some("str")
    {
        return Ok(Value::String(val.to_string()));
    }
    if val.is_empty() || matches!(val, "null" | "Null" | "NULL" | "~") {
        return Ok(Value::Null);
    }
    if matches!(val, "true" | "True" | "TRUE") {
        return Ok(Value::Bool(true));
    }
    if matches!(val, "false" | "False" | "FALSE") {
        return Ok(Value::Bool(false));
    }
    if let Ok(i) = val.parse::<i64>() {
        return Ok(Value::Number(i.into()));
    }
    if let Ok(f) = val.parse::<f64>() {
        if f.is_finite() {
            if let Some(n) = serde_json::Number::from_f64(f) {
                return Ok(Value::Number(n));
            }
        }
    }
    Ok(Value::String(val.to_string()))
}

/// Bounded YAML 1.2 multi-document loader: rejects aliases, custom tags, duplicate/non-string
/// keys, depth > 32, nodes > 10000, and documents > 16.
pub fn parse_bounded_yaml(text: &str) -> Result<Vec<Value>, String> {
    let mut parser = Parser::new_from_str(text);
    let mut documents: Vec<Value> = Vec::new();
    let mut stack: Vec<Frame> = Vec::new();
    let mut nodes: usize = 0;
    let mut in_doc = false;
    let mut current_root: Option<Value> = None;

    let push_value = |stack: &mut Vec<Frame>,
                      current_root: &mut Option<Value>,
                      val: Value|
     -> Result<(), String> {
        match stack.last_mut() {
            None => {
                *current_root = Some(val);
            }
            Some(Frame::Seq(items)) => {
                items.push(val);
            }
            Some(Frame::Map {
                entries,
                pending_key,
            }) => {
                if let Some(key) = pending_key.take() {
                    if entries.contains_key(&key) {
                        return Err("non-string or duplicate YAML key".into());
                    }
                    entries.insert(key, val);
                } else {
                    let key = match val {
                        Value::String(s) => s,
                        _ => return Err("non-string or duplicate YAML key".into()),
                    };
                    if entries.contains_key(&key) {
                        return Err("non-string or duplicate YAML key".into());
                    }
                    *pending_key = Some(key);
                }
            }
        }
        Ok(())
    };

    for item in parser.by_ref() {
        let (event, _span) = item.map_err(|e| format!("YAML error: {e}"))?;
        match event {
            Event::StreamStart | Event::StreamEnd | Event::Nothing => {}
            Event::DocumentStart(_) => {
                in_doc = true;
                current_root = None;
                if documents.len() >= 16 {
                    return Err("document limit".into());
                }
            }
            Event::DocumentEnd => {
                if in_doc {
                    in_doc = false;
                    if let Some(root) = current_root.take() {
                        if !root.is_null() {
                            documents.push(root);
                        }
                    }
                }
            }
            Event::Alias(_) => {
                return Err("YAML aliases/depth/node limit".into());
            }
            Event::Scalar(val, style, _aid, tag) => {
                nodes += 1;
                if stack.len() + 1 > 32 || nodes > 10_000 {
                    return Err("YAML aliases/depth/node limit".into());
                }
                let parsed = parse_yaml_scalar(&val, style, tag.as_deref())?;
                push_value(&mut stack, &mut current_root, parsed)?;
            }
            Event::SequenceStart(_aid, tag) => {
                check_yaml_tag(tag.as_deref())?;
                nodes += 1;
                if stack.len() + 1 > 32 || nodes > 10_000 {
                    return Err("YAML aliases/depth/node limit".into());
                }
                stack.push(Frame::Seq(Vec::new()));
            }
            Event::SequenceEnd => {
                let frame = stack
                    .pop()
                    .ok_or_else(|| "malformed YAML sequence".to_string())?;
                let Frame::Seq(items) = frame else {
                    return Err("malformed YAML sequence".into());
                };
                push_value(&mut stack, &mut current_root, Value::Array(items))?;
            }
            Event::MappingStart(_aid, tag) => {
                check_yaml_tag(tag.as_deref())?;
                nodes += 1;
                if stack.len() + 1 > 32 || nodes > 10_000 {
                    return Err("YAML aliases/depth/node limit".into());
                }
                stack.push(Frame::Map {
                    entries: Map::new(),
                    pending_key: None,
                });
            }
            Event::MappingEnd => {
                let frame = stack
                    .pop()
                    .ok_or_else(|| "malformed YAML mapping".to_string())?;
                let Frame::Map {
                    entries,
                    pending_key,
                } = frame
                else {
                    return Err("malformed YAML mapping".into());
                };
                if pending_key.is_some() {
                    return Err("incomplete YAML mapping".into());
                }
                push_value(&mut stack, &mut current_root, Value::Object(entries))?;
            }
        }
    }
    Ok(documents)
}

fn collect_containers(
    document: &Value,
    compose: bool,
    depth: usize,
    out: &mut Vec<Value>,
) -> Result<(), String> {
    let obj = document
        .as_object()
        .ok_or_else(|| "invalid deployment document".to_string())?;
    if compose {
        let services = match obj.get("services") {
            None => return Ok(()),
            Some(v) => v
                .as_object()
                .ok_or_else(|| "invalid services".to_string())?,
        };
        for service_val in services.values() {
            let service = service_val
                .as_object()
                .ok_or_else(|| "invalid service".to_string())?;
            if let Some(img_val) = service.get("image") {
                if service.contains_key("build") {
                    if let Some(s) = img_val.as_str() {
                        let base = s.split('@').next().unwrap_or(s);
                        out.push(Value::String(format!("{base}@local-build")));
                        continue;
                    }
                }
                out.push(img_val.clone());
            }
        }
        return Ok(());
    }
    let Some(kind) = obj.get("kind").and_then(|v| v.as_str()) else {
        return Ok(());
    };
    let Some(expected_api) = kube_api_version(kind) else {
        return Ok(());
    };
    if obj.get("apiVersion").and_then(|v| v.as_str()) != Some(expected_api) {
        return Ok(());
    }
    if kind == "List" {
        if depth >= 4 {
            return Err("nested deployment list".into());
        }
        let items = match obj.get("items") {
            None => return Ok(()),
            Some(v) => v
                .as_array()
                .ok_or_else(|| "deployment item limit".to_string())?,
        };
        if items.len() > 128 {
            return Err("deployment item limit".into());
        }
        for item in items {
            collect_containers(item, false, depth + 1, out)?;
        }
        return Ok(());
    }
    let mut spec = obj.get("spec");
    if kind == "CronJob" {
        spec = spec
            .and_then(|s| s.get("jobTemplate"))
            .and_then(|jt| jt.get("spec"));
    }
    if kind != "Pod" {
        spec = spec
            .and_then(|s| s.get("template"))
            .and_then(|t| t.get("spec"));
    }
    let Some(spec_obj) = spec.and_then(|s| s.as_object()) else {
        return Ok(());
    };
    for field in ["containers", "initContainers", "ephemeralContainers"] {
        let Some(rows_val) = spec_obj.get(field) else {
            continue;
        };
        let rows = rows_val
            .as_array()
            .ok_or_else(|| "container limit".to_string())?;
        if rows.len() > 128 {
            return Err("container limit".into());
        }
        for row_val in rows {
            let row = row_val
                .as_object()
                .ok_or_else(|| "invalid container".to_string())?;
            if let Some(img) = row.get("image") {
                out.push(img.clone());
            }
        }
    }
    Ok(())
}

fn inspect_manifests(
    scan: &mut Scan,
    fd: BorrowedFd<'_>,
    path: &Path,
    name: &str,
) -> Result<(), String> {
    let (data, info) = scan.read(fd, name, 262_144)?;
    let text = std::str::from_utf8(&data).map_err(|_| "invalid utf-8".to_string())?;
    let docs = parse_bounded_yaml(text)?;
    let compose = COMPOSE_FILES.contains(&name);
    let mut pending: BTreeSet<(String, String)> = BTreeSet::new();
    for doc in &docs {
        let mut images = Vec::new();
        collect_containers(doc, compose, 0, &mut images)?;
        for img_val in &images {
            if let Some(matched) = image_identity(img_val)? {
                pending.insert(matched);
                if pending.len() > 128 {
                    return Err("image limit".into());
                }
            }
        }
    }
    let item = path.join(name);
    for (product, version) in pending {
        if !scan.available() {
            return Ok(());
        }
        scan.record(
            &product,
            &version,
            &item,
            "deployment_image_declaration",
            &data,
            Some(&info),
            "unknown",
        );
    }
    Ok(())
}

fn inspect_go_mod(
    scan: &mut Scan,
    fd: BorrowedFd<'_>,
    path: &Path,
    name: &str,
) -> Result<(), String> {
    let (data, info) = scan.read(fd, name, 262_144)?;
    let text = std::str::from_utf8(&data).map_err(|_| "invalid utf-8".to_string())?;
    let mut pending: HashMap<String, String> = HashMap::new();
    let mut section: Option<String> = None;
    let mut replacement = false;

    for raw in text.lines() {
        let line = raw.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line == ")" {
            section = None;
            continue;
        }
        if let Some(head) = line.strip_suffix('(') {
            if section.is_some() {
                return Err("nested go directive".into());
            }
            let sec = head.trim().to_string();
            if matches!(sec.as_str(), "replace" | "exclude") {
                replacement = true;
            }
            section = Some(sec);
            continue;
        }
        let directive = GO_DIRECTIVE_RE.captures(line);
        if let Some(ref caps) = directive {
            if matches!(&caps[1], "replace" | "exclude") {
                replacement = true;
            }
        }
        let value = if let Some(ref caps) = directive {
            if &caps[1] == "require" {
                Some(caps[2].to_string())
            } else {
                None
            }
        } else if section.as_deref() == Some("require") {
            Some(line.to_string())
        } else {
            None
        };
        let Some(val) = value else {
            continue;
        };
        let tokens: Vec<&str> = val.split_whitespace().collect();
        if tokens.len() != 2 {
            return Err("unsupported go require".into());
        }
        let (module, version) = (tokens[0], tokens[1]);
        if module.contains('"')
            || module.contains('`')
            || version.contains('"')
            || version.contains('`')
        {
            return Err("quoted Go requirements unsupported".into());
        }
        if !remaining_advisories::GO_PACKAGES.contains(&module) {
            continue;
        }
        if pending.contains_key(module) {
            return Err("duplicate Go requirement".into());
        }
        let clean_ver = if GO_VER_RE.is_match(version) {
            version[1..].to_string()
        } else {
            String::new()
        };
        pending.insert(module.to_string(), clean_ver);
    }
    if section.is_some() {
        return Err("unterminated Go directive".into());
    }
    let item = path.join(name);
    for (module, version) in pending {
        let recorded_ver = if replacement { "" } else { version.as_str() };
        scan.record(
            &module,
            recorded_ver,
            &item,
            "go_module_declaration",
            &data,
            Some(&info),
            "unknown",
        );
    }
    Ok(())
}

pub fn inspect(
    scan: &mut Scan,
    fd: BorrowedFd<'_>,
    path: &Path,
    name: &str,
) -> Result<bool, String> {
    if name == "go.mod" {
        inspect_go_mod(scan, fd, path, name)?;
        return Ok(true);
    }
    if COMPOSE_FILES.contains(&name)
        || name.ends_with(".k8s.json")
        || name.ends_with(".k8s.yaml")
        || name.ends_with(".k8s.yml")
    {
        inspect_manifests(scan, fd, path, name)?;
        return Ok(true);
    }
    Ok(false)
}
