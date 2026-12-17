//! Release-provisioned feed URL and verification key, plus one-shot `--package-setup`.

use crate::fs_util::{atomic_write, home_dir};
use crate::json_util::as_exact_i64;
use crate::local_package_policy::state_directory;
use crate::package_intelligence::{verify, Policy, PolicyStore, MAX_BYTES};
use crate::package_proxy::fetch_verified_status_with_port;
use crate::package_routing;
use crate::package_scripts::try_lock_existing_control;
use crate::package_transport::{download, DownloadResponse};
use base64::Engine as _;
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use url::Url;

pub const MAX_RETIRED_KEYS: usize = 8;
pub const KEY_MISMATCH: &str = "Package signing key changed; explicit key rotation is required";

struct ValidatedChannel {
    url: String,
    public_key: Vec<u8>,
    minimum_sequence: i64,
    retired_public_keys: Vec<Vec<u8>>,
}

fn parse_channel(value: &Value) -> Result<ValidatedChannel, String> {
    let obj = value
        .as_object()
        .ok_or_else(|| "Invalid package channel schema".to_string())?;
    if obj.get("schema").and_then(|v| v.as_str()) != Some("boxcop.package-channel.v1") {
        return Err("Invalid package channel schema".into());
    }
    let url_str = obj
        .get("url")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Package feed URL must be credential-free HTTPS".to_string())?;
    let parsed = Url::parse(url_str)
        .map_err(|_| "Package feed URL must be credential-free HTTPS".to_string())?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err("Package feed URL must be credential-free HTTPS".into());
    }
    let pk_b64 = obj
        .get("public_key")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Invalid feed trust pin".to_string())?;
    let public = base64::engine::general_purpose::STANDARD
        .decode(pk_b64)
        .map_err(|_| "Invalid feed trust pin".to_string())?;
    let min_seq = obj
        .get("minimum_sequence")
        .and_then(as_exact_i64)
        .ok_or_else(|| "Invalid feed trust pin".to_string())?;
    if public.len() != 32 || min_seq < 1 {
        return Err("Invalid feed trust pin".into());
    }
    let mut retired_keys = Vec::new();
    if let Some(retired) = obj.get("retired_public_keys") {
        let list = retired
            .as_array()
            .filter(|list| list.len() <= MAX_RETIRED_KEYS)
            .ok_or_else(|| "Invalid retired feed keys".to_string())?;
        for entry in list {
            let key = entry
                .as_str()
                .and_then(|text| base64::engine::general_purpose::STANDARD.decode(text).ok())
                .ok_or_else(|| "Invalid retired feed keys".to_string())?;
            if key.len() != 32 || key == public {
                return Err("Invalid retired feed keys".into());
            }
            retired_keys.push(key);
        }
    }
    Ok(ValidatedChannel {
        url: url_str.to_string(),
        public_key: public,
        minimum_sequence: min_seq,
        retired_public_keys: retired_keys,
    })
}

pub fn validate_channel(value: &Value) -> Result<Value, String> {
    parse_channel(value)?;
    Ok(value.clone())
}

/// Keys this build's feed key replaces. A machine pinned to one of them moves to
/// the build's key; a machine pinned to any other key is refused.
pub fn retired_public_keys(channel: &Value) -> Vec<Vec<u8>> {
    channel
        .get("retired_public_keys")
        .and_then(|v| v.as_array())
        .map(|list| {
            list.iter()
                .filter_map(|entry| entry.as_str())
                .filter_map(|text| base64::engine::general_purpose::STANDARD.decode(text).ok())
                .collect()
        })
        .unwrap_or_default()
}

pub fn bundled_channel_from(base_dir: &Path) -> Result<Option<Value>, String> {
    let candidates = [
        base_dir.join("assets/package-intelligence/channel.json"),
        base_dir.join("server/assets/package-intelligence/channel.json"),
        base_dir.join("channel.json"),
    ];
    for path in candidates {
        if path.is_file() {
            let data = fs::read(&path).map_err(|e| e.to_string())?;
            let val: Value = serde_json::from_slice(&data).map_err(|e| e.to_string())?;
            return validate_channel(&val).map(Some);
        }
    }
    Ok(None)
}

pub fn bundled_channel() -> Result<Option<Value>, String> {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(PathBuf::from));
    if let Some(dir) = exe_dir {
        if let Some(ch) = bundled_channel_from(&dir)? {
            return Ok(Some(ch));
        }
    }
    Ok(None)
}

pub fn provision(directory: &Path, signed_policy: &[u8], public_key: &[u8]) -> Result<(), String> {
    let pinned = directory.join("public.key");
    if pinned.exists() {
        let existing = fs::read(&pinned).map_err(|e| e.to_string())?;
        if existing != public_key {
            return Err("Pinned key differs; explicit key rotation is required".into());
        }
    }
    let mut store = PolicyStore::open(directory.join("policy.json"), public_key.to_vec())?;
    store.install(signed_policy)?;
    if !pinned.exists() {
        atomic_write(&pinned, public_key).map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub fn bootstrap_store_with_fetcher<F>(
    channel: &Value,
    directory: &Path,
    fetch: F,
) -> Result<PolicyStore, String>
where
    F: FnOnce(&str) -> Result<Vec<u8>, String>,
{
    bootstrap_store_with_response(channel, directory, |url| {
        fetch(url).map(|body| DownloadResponse {
            body,
            headers: std::collections::HashMap::new(),
        })
    })
}

fn bootstrap_store_with_response<F>(
    channel: &Value,
    directory: &Path,
    fetch: F,
) -> Result<PolicyStore, String>
where
    F: FnOnce(&str) -> Result<DownloadResponse, String>,
{
    let validated = parse_channel(channel)?;
    let resp = fetch(&validated.url)?;
    let policy = verify(&resp.body, &validated.public_key)?;
    if policy.sequence() < validated.minimum_sequence
        || policy.status()["stale"].as_bool().unwrap_or(true)
    {
        return Err("Bootstrap snapshot is stale or below release sequence floor".into());
    }
    let pinned = directory.join("public.key");
    if pinned.exists() {
        let existing = fs::read(&pinned).map_err(|e| e.to_string())?;
        if existing != validated.public_key {
            return Err("Pinned key differs; explicit key rotation is required".into());
        }
    }
    let mut store = PolicyStore::open(directory.join("policy.json"), validated.public_key.clone())?;
    store.install_verified_bytes(&resp.body, policy)?;
    store.record_etag(&validated.url, resp.headers.get("etag").map(String::as_str));
    if !pinned.exists() {
        atomic_write(&pinned, &validated.public_key).map_err(|e| e.to_string())?;
    }
    Ok(store)
}

/// Move a machine pinned to a retired key onto the build's key.
///
/// The build names the keys it replaces, so only a newer build can start this, and
/// an older build meeting a newer pin still refuses. The new feed is downloaded and
/// verified with the new key before anything on disk changes. The old list is then
/// dropped, because the new feed restarts its sequence, and the pin is written last:
/// an interruption leaves the old pin in place and the next start repeats the move.
pub fn rotate_store_with_fetcher<F>(
    channel: &Value,
    directory: &Path,
    fetch: F,
) -> Result<PolicyStore, String>
where
    F: FnOnce(&str) -> Result<Vec<u8>, String>,
{
    rotate_store_with_response(channel, directory, |url| {
        fetch(url).map(|body| DownloadResponse {
            body,
            headers: std::collections::HashMap::new(),
        })
    })
}

fn rotate_store_with_response<F>(
    channel: &Value,
    directory: &Path,
    fetch: F,
) -> Result<PolicyStore, String>
where
    F: FnOnce(&str) -> Result<DownloadResponse, String>,
{
    let validated = parse_channel(channel)?;
    let pinned = directory.join("public.key");
    let existing = fs::read(&pinned).map_err(|e| e.to_string())?;
    if !validated.retired_public_keys.contains(&existing) {
        return Err(KEY_MISMATCH.into());
    }
    let resp = fetch(&validated.url)
        .map_err(|e| format!("Could not download the malware list for the new signing key: {e}"))?;
    let policy = verify(&resp.body, &validated.public_key)?;
    if policy.sequence() < validated.minimum_sequence
        || policy.status()["stale"].as_bool().unwrap_or(true)
    {
        return Err("Bootstrap snapshot is stale or below release sequence floor".into());
    }
    let path = directory.join("policy.json");
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.to_string()),
    }
    let _ = fs::remove_file(directory.join("policy.json.etag"));
    let mut store = PolicyStore::open(&path, validated.public_key.clone())?;
    store.install_verified_bytes(&resp.body, policy)?;
    store.record_etag(&validated.url, resp.headers.get("etag").map(String::as_str));
    atomic_write(&pinned, &validated.public_key).map_err(|e| e.to_string())?;
    Ok(store)
}

pub fn rotate_store(channel: &Value, directory: &Path) -> Result<PolicyStore, String> {
    rotate_store_with_response(channel, directory, |url| {
        download(url, None, MAX_BYTES, &[])
    })
}

pub fn bootstrap_with_fetcher<F>(
    channel: &Value,
    directory: &Path,
    fetch: F,
) -> Result<Policy, String>
where
    F: FnOnce(&str) -> Result<Vec<u8>, String>,
{
    let store = bootstrap_store_with_fetcher(channel, directory, fetch)?;
    store
        .policy
        .ok_or_else(|| "Bootstrap produced no policy".to_string())
}

pub fn bootstrap_store(channel: &Value, directory: &Path) -> Result<PolicyStore, String> {
    bootstrap_store_with_response(channel, directory, |url| {
        download(url, None, MAX_BYTES, &[])
    })
}

pub fn bootstrap(channel: &Value, directory: &Path) -> Result<Policy, String> {
    let store = bootstrap_store(channel, directory)?;
    store
        .policy
        .ok_or_else(|| "Bootstrap produced no policy".to_string())
}

pub fn management_status(home: &Path, channel_override: Option<Option<Value>>) -> Value {
    management_status_in(home, &state_directory(), channel_override)
}

pub fn management_status_in(
    home: &Path,
    state_dir: &Path,
    channel_override: Option<Option<Value>>,
) -> Value {
    let channel = channel_override.unwrap_or_else(|| bundled_channel().ok().flatten());
    let verified = fetch_verified_status_with_port(state_dir);
    let routing_res = match verified.as_ref() {
        Some((port, _)) => package_routing::status_for_port(home, *port),
        None => package_routing::status(home),
    };
    let routing = routing_res.unwrap_or(package_routing::RoutingStatus {
        configured: false,
        managed: true,
        scope: package_routing::SCOPE.to_string(),
    });
    let helper = verified.map(|(_, val)| val);
    let available = helper
        .as_ref()
        .and_then(|h| h.get("available").and_then(|v| v.as_bool()))
        .unwrap_or(false);
    let summary = if routing.configured && available {
        "npm/pnpm routing enabled"
    } else if routing.configured {
        "Routing enabled; helper unavailable"
    } else if routing.managed {
        "BoxCop routing was overridden or edited; review or disable it"
    } else if channel.is_some() {
        "Ready to enable"
    } else {
        "Feed not configured in this build"
    };
    json!({
        "configured": channel.is_some(),
        "routed": routing.managed,
        "helper_available": available,
        "stale": helper.as_ref().and_then(|h| h.get("stale").and_then(|v| v.as_bool())).unwrap_or(true),
        "generated_at": helper.as_ref().and_then(|h| h.get("generated_at")).cloned().unwrap_or(Value::Null),
        "update_error": helper.as_ref().and_then(|h| h.get("update_error")).cloned().unwrap_or(Value::Null),
        "summary": summary,
        "coverage": routing.scope,
    })
}

pub fn management_main(args: &[String]) -> i32 {
    if args.len() != 1 || !matches!(args[0].as_str(), "status" | "enable" | "disable") {
        eprintln!("Usage: --package-setup status|enable|disable");
        return 2;
    }
    let home = home_dir();
    let op = args[0].as_str();
    let res: Result<(), String> = match op {
        "enable" => Err("Turn on package protection in the BoxCop app".into()),
        "disable" => {
            let state_dir = state_directory();
            try_lock_existing_control(&state_dir, "package-protection", "package protection")
                .and_then(|_lock| package_routing::disable(&home, &state_dir))
        }
        _ => Ok(()),
    };
    match res {
        Ok(()) => {
            println!("{}", management_status(&home, None));
            0
        }
        Err(err) => {
            let mut val = management_status(&home, None);
            if let Some(obj) = val.as_object_mut() {
                obj.insert("summary".into(), Value::String(err));
            }
            println!("{val}");
            1
        }
    }
}
