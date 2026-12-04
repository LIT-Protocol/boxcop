//! Policy provisioning and one-shot `--package-setup` status/disable interface for the app.
//!
//! Package protection itself runs inside the BoxCop engine.

use crate::fs_util::{atomic_write, home_dir};
use crate::local_package_policy::state_directory;
use crate::package_channel::bundled_channel;
use crate::package_intelligence::PolicyStore;
use crate::package_routing;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::time::Duration;

pub fn provision(
    directory: &Path,
    signed_policy: &[u8],
    public_key: [u8; 32],
) -> Result<(), String> {
    let pinned = directory.join("public.key");
    if pinned.exists() {
        let existing = fs::read(&pinned).map_err(|e| e.to_string())?;
        if existing.as_slice() != public_key {
            return Err("Pinned key differs; explicit key rotation is required".into());
        }
    }
    let mut store = PolicyStore::open(directory.join("policy.json"), public_key.to_vec())?;
    store.install(signed_policy)?;
    if !pinned.exists() {
        atomic_write(&pinned, &public_key).map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub fn management_status(home: Option<&Path>) -> Result<Value, String> {
    let home_path = home.map(|p| p.to_path_buf()).unwrap_or_else(home_dir);
    let channel = bundled_channel()?;
    let routing = package_routing::status(&home_path)?;
    let helper: Option<Value> = (|| {
        let agent = ureq::AgentBuilder::new()
            .timeout(Duration::from_secs(2))
            .try_proxy_from_env(false)
            .build();
        let resp = agent.get("http://127.0.0.1:8794/status").call().ok()?;
        let text = resp.into_string().ok()?;
        serde_json::from_str(&text).ok()
    })();
    let available = helper
        .as_ref()
        .and_then(|h| h.get("available"))
        .and_then(|v| v.as_bool())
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
    Ok(json!({
        "configured": channel.is_some(),
        "routed": routing.managed,
        "helper_available": available,
        "stale": helper
            .as_ref()
            .and_then(|h| h.get("stale"))
            .and_then(|v| v.as_bool())
            .unwrap_or(true),
        "generated_at": helper
            .as_ref()
            .and_then(|h| h.get("generated_at"))
            .cloned()
            .unwrap_or(Value::Null),
        "update_error": helper
            .as_ref()
            .and_then(|h| h.get("update_error"))
            .cloned()
            .unwrap_or(Value::Null),
        "summary": summary,
        "coverage": routing.scope,
    }))
}

pub fn management_main(argv: &[String]) -> i32 {
    if argv.len() != 1 || !matches!(argv[0].as_str(), "status" | "enable" | "disable") {
        eprintln!("usage: --package-setup {{status,enable,disable}}");
        return 2;
    }
    let op = argv[0].as_str();
    let res: Result<Value, String> = (|| {
        if op == "enable" {
            return Err("Turn on package protection in the BoxCop app".into());
        } else if op == "disable" {
            package_routing::disable(&home_dir(), &state_directory())?;
        }
        management_status(None)
    })();
    match res {
        Ok(val) => {
            println!("{}", serde_json::to_string(&val).unwrap());
            0
        }
        Err(err) => {
            let mut val = management_status(None).unwrap_or_else(|_| {
                json!({
                    "configured": false,
                    "routed": true,
                    "helper_available": false,
                    "stale": true,
                })
            });
            if let Some(obj) = val.as_object_mut() {
                obj.insert("summary".to_string(), Value::String(err));
            }
            println!("{}", serde_json::to_string(&val).unwrap());
            1
        }
    }
}
