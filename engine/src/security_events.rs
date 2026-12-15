//! One newest-first list of what BoxCop blocked across the engine's layers.

use crate::event_log::EventLog;
use crate::fs_util::parse_timestamp;
use crate::json_util::compact_ascii;
use crate::models::policies;
use crate::package_exceptions::Exceptions;
use crate::package_proxy::format_release_age;
use crate::package_scripts::CONTAINMENT_LOG;
use crate::store::Store;
use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::path::Path;

pub const FIREWALL_LOG: &str = "blocks.json";
pub const MAX_BYTES: usize = 200 * 1024;

pub fn agent_display(id: &str) -> Option<&'static str> {
    match id {
        "claude" => Some("Claude Code"),
        "codex" => Some("Codex"),
        "cursor" => Some("Cursor"),
        _ => None,
    }
}

pub fn agent_id(display: &str) -> Option<&'static str> {
    match display {
        "Claude Code" => Some("claude"),
        "Codex" => Some("codex"),
        "Cursor" => Some("cursor"),
        _ => None,
    }
}

fn is_install_policy(id: &str) -> bool {
    matches!(
        id,
        "known-malicious-package"
            | "minimum-release-age"
            | "vulnerable-runtime"
            | "unsupported-runtime"
            | "unresolved-runtime-version"
    )
}

fn command_title(policy: &str) -> Option<&'static str> {
    match policy {
        "known-malicious-package" => Some("installing a known-malicious package"),
        "credential-file-egress" => Some("sending a credential file"),
        "command-sensitive-egress" => Some("sending sensitive data"),
        "remote-shell" => Some("running a downloaded script"),
        "credential-file-access" => Some("reading a credential file"),
        "download-then-exec" => Some("downloading and running a file"),
        "vulnerable-runtime" => Some("installing a vulnerable runtime"),
        _ => None,
    }
}

fn normalize_time(value: Option<&Value>) -> Option<String> {
    let val = value?;
    if let Some(secs) = val.as_f64() {
        if !secs.is_finite() {
            return None;
        }
        let whole = secs.trunc() as i64;
        let nanos = ((secs - secs.trunc()) * 1e9).round() as u32;
        let dt = DateTime::<Utc>::from_timestamp(whole, nanos)?;
        return Some(dt.format("%Y-%m-%dT%H:%M:%SZ").to_string());
    }
    let s = val.as_str()?;
    let dt = parse_timestamp(s).ok()?;
    Some(dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
}

struct SecurityEvent<'a> {
    id: &'a str,
    time: &'a str,
    layer: &'a str,
    outcome: &'a str,
    title: &'a str,
    reason: &'a str,
    subject: Option<&'a str>,
    agent: Option<&'a str>,
    command: Option<&'a str>,
    package: Option<&'a str>,
    host: Option<&'a str>,
    policy_ids: &'a [String],
    ecosystem: Option<&'a str>,
    version: Option<&'a str>,
    allowable: bool,
}

impl SecurityEvent<'_> {
    fn into_map(self) -> Map<String, Value> {
        let valid_agent = self.agent.filter(|a| agent_display(a).is_some());
        let mut map = Map::new();
        map.insert("id".into(), json!(self.id));
        map.insert("time".into(), json!(self.time));
        map.insert("layer".into(), json!(self.layer));
        map.insert("outcome".into(), json!(self.outcome));
        map.insert("title".into(), json!(self.title));
        map.insert("reason".into(), json!(self.reason));
        map.insert("subject".into(), json!(self.subject));
        map.insert("agent".into(), json!(valid_agent));
        map.insert("command".into(), json!(self.command));
        map.insert("package".into(), json!(self.package));
        map.insert("host".into(), json!(self.host));
        map.insert("policy_ids".into(), json!(self.policy_ids));
        map.insert("ecosystem".into(), json!(self.ecosystem));
        map.insert("version".into(), json!(self.version));
        map.insert("allowable".into(), json!(self.allowable));
        map
    }

    fn into_value(self) -> Value {
        Value::Object(self.into_map())
    }
}

pub fn hook_events(store: &Store, limit: i64) -> Result<Vec<Value>, String> {
    let policy_names: HashMap<String, String> =
        policies().into_iter().map(|p| (p.id, p.name)).collect();
    let page = store.list_events(limit, 0, "denied")?;
    let mut events = Vec::new();
    for record in page.items {
        let Some(when) = normalize_time(record.get("created_at")) else {
            continue;
        };
        let event = &record["event"];
        let decision = &record["decision"];
        let policy_ids: Vec<String> = decision["policy_ids"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        let skill = policy_ids.iter().any(|p| p.starts_with("skill-"));
        let install = skill || policy_ids.iter().any(|p| is_install_policy(p));
        let app = event["app"].as_str().unwrap_or("");
        let who = agent_display(app).unwrap_or("an agent");
        let action = event["action"].as_str().unwrap_or("");
        let path = if action != "command" {
            event["destination"].as_str().filter(|s| !s.is_empty())
        } else {
            None
        };
        let title = if action == "command" {
            if let Some(what) = policy_ids.iter().find_map(|p| command_title(p)) {
                format!("Blocked {who} from {what}")
            } else {
                format!("Blocked a command from {who}")
            }
        } else if skill {
            format!("Blocked {who} from loading unsafe agent instructions")
        } else {
            format!("Blocked a file {action} by {who}")
        };
        let reasons_joined: String = decision["reasons"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default()
            .chars()
            .take(600)
            .collect();
        let fallback_subject: String = policy_ids
            .iter()
            .take(2)
            .map(|p| {
                policy_names
                    .get(p)
                    .map(|s| s.as_str())
                    .unwrap_or(p.as_str())
            })
            .collect::<Vec<_>>()
            .join(", ");
        let subject = path.or({
            if fallback_subject.is_empty() {
                None
            } else {
                Some(fallback_subject.as_str())
            }
        });
        let mut obj = SecurityEvent {
            id: record["id"].as_str().unwrap_or(""),
            time: &when,
            layer: if install {
                "install_gate"
            } else {
                "agent_actions"
            },
            outcome: "blocked",
            title: &title,
            reason: &reasons_joined,
            subject,
            agent: Some(app),
            command: None,
            package: None,
            host: None,
            policy_ids: &policy_ids,
            ecosystem: None,
            version: None,
            allowable: false,
        }
        .into_map();
        if action == "command" {
            let source = event["source"].as_str().unwrap_or("");
            if let Some(review) = record.get("command_review").and_then(|v| v.as_object()) {
                for (k, v) in review {
                    obj.insert(k.clone(), v.clone());
                }
                let wd = source
                    .split_once(':')
                    .map(|(_, rest)| rest)
                    .filter(|s| !s.is_empty());
                obj.insert(
                    "working_directory".into(),
                    wd.map(|s| Value::String(s.to_string()))
                        .unwrap_or(Value::Null),
                );
            } else if source.starts_with("reported-") {
                obj.insert(
                    "retry_note".into(),
                    Value::String(
                        "This hook did not retain the command. Retry in the agent to record a new event."
                            .into(),
                    ),
                );
            }
        }
        events.push(Value::Object(obj));
    }
    Ok(events)
}

pub fn firewall_events(directory: &Path, limit: usize) -> Vec<Value> {
    let allowed: HashSet<(String, String, String)> = Exceptions::new(directory)
        .read()
        .into_iter()
        .map(|row| (row.ecosystem, row.package, row.version))
        .collect();
    let rows = EventLog::new(directory.join(FIREWALL_LOG)).read();
    let start = rows.len().saturating_sub(limit);
    let mut events = Vec::new();
    for row in &rows[start..] {
        let Some(when) = normalize_time(row.get("time")) else {
            continue;
        };
        let Some(name) = row.get("package").and_then(|v| v.as_str()) else {
            continue;
        };
        let id = row.get("id").and_then(|v| v.as_str()).unwrap_or("");
        let version = row.get("version").and_then(|v| v.as_str());
        let ecosystem = row
            .get("ecosystem")
            .and_then(|v| v.as_str())
            .filter(|e| matches!(*e, "npm" | "PyPI"));
        if row.get("kind").and_then(|v| v.as_str()) == Some("registry_failure") {
            let msg: String = row
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("Registry request failed.")
                .chars()
                .take(600)
                .collect();
            let title = format!("Registry request failed for {name}");
            events.push(
                SecurityEvent {
                    id,
                    time: &when,
                    layer: "install_gate",
                    outcome: "warned",
                    title: &title,
                    reason: &msg,
                    subject: Some(name),
                    agent: None,
                    command: None,
                    package: Some(name),
                    host: None,
                    policy_ids: &[],
                    ecosystem,
                    version: None,
                    allowable: false,
                }
                .into_value(),
            );
            continue;
        }
        let sources: Vec<&str> = row
            .get("sources")
            .and_then(|v| v.as_array())
            .map(|arr| arr.iter().filter_map(|v| v.as_str()).take(3).collect())
            .unwrap_or_default();
        let named = if sources.is_empty() {
            String::new()
        } else {
            format!(" by {}", sources.join(", "))
        };
        let is_self_test = row
            .get("self_test")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let tier = row.get("tier").and_then(|v| v.as_str()).unwrap_or("");
        let reported = tier == "reported" && !is_self_test;
        let too_new = tier == "too_new" && !is_self_test;
        let mut title = match version {
            Some(v) => format!("Blocked install of {name} {v}"),
            None => format!("Blocked install of {name}"),
        };
        let reason = if is_self_test {
            "This is the BoxCop test package. It is always blocked so you can check that the install gate works.".to_string()
        } else if too_new {
            title.push_str(" (too new)");
            let age_desc = row
                .get("min_age_seconds")
                .and_then(|v| v.as_u64())
                .map(format_release_age)
                .unwrap_or_else(|| "configured".to_string());
            if row
                .get("missing_publish_time")
                .and_then(|v| v.as_bool())
                .unwrap_or(false)
            {
                format!(
                    "npm registry metadata did not include a valid publish time, so BoxCop refused this release while the {age_desc} minimum release age is enabled."
                )
            } else if let (Some(published), Some(eligible)) = (
                row.get("published_at").and_then(|v| v.as_str()),
                row.get("eligible_at").and_then(|v| v.as_str()),
            ) {
                format!(
                    "Published at {published}, which is newer than your {age_desc} minimum release age. It becomes eligible at {eligible}."
                )
            } else {
                format!(
                    "This release is newer than your {age_desc} minimum release age. Use an older release or retry after the cooldown."
                )
            }
        } else if reported {
            title.push_str(" (reported as malware)");
            if version.is_some() {
                format!(
                    "This release is reported as malware{named}, but the report is not yet confirmed. If you are sure it is safe, you can allow this exact version."
                )
            } else {
                format!(
                    "Every available version of this package is reported as malware{named}, but the reports are not yet confirmed. To allow one, install an exact version and allow it from that event."
                )
            }
        } else {
            format!("This release is confirmed malware{named}. It cannot be allowed.")
        };
        let subject = match version {
            Some(v) => format!("{name}@{v}"),
            None => name.to_string(),
        };
        let allowable = match (reported, ecosystem, version) {
            (true, Some(e), Some(v)) => {
                !allowed.contains(&(e.to_string(), name.to_string(), v.to_string()))
            }
            _ => false,
        };
        let policy_id = if too_new {
            "minimum-release-age"
        } else {
            "known-malicious-package"
        };
        events.push(
            SecurityEvent {
                id,
                time: &when,
                layer: "install_gate",
                outcome: "blocked",
                title: &title,
                reason: &reason,
                subject: Some(&subject),
                agent: None,
                command: None,
                package: Some(name),
                host: None,
                policy_ids: &[policy_id.to_string()],
                ecosystem,
                version,
                allowable,
            }
            .into_value(),
        );
    }
    events
}

pub fn containment_events(rows: &[Map<String, Value>], limit: usize) -> Vec<Value> {
    let start = rows.len().saturating_sub(limit);
    let mut events = Vec::new();
    for row in &rows[start..] {
        let Some(when) = normalize_time(row.get("time")) else {
            continue;
        };
        let Some(id) = row.get("id").and_then(|v| v.as_str()) else {
            continue;
        };
        let host = row
            .get("host")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty());
        let title = format!(
            "Blocked a connection to {}",
            host.unwrap_or("an unnamed destination")
        );
        let reason: String = row
            .get("message")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .unwrap_or("A contained program tried to reach a destination that is not approved.")
            .chars()
            .take(600)
            .collect();
        let agent = row.get("agent").and_then(|v| v.as_str()).and_then(agent_id);
        let package = row.get("package").and_then(|v| v.as_str());
        let policy = if row.get("kind").and_then(|v| v.as_str()) == Some("run") {
            "contained-run-network"
        } else {
            "install-script-network"
        };
        events.push(
            SecurityEvent {
                id,
                time: &when,
                layer: "containment",
                outcome: "blocked",
                title: &title,
                reason: &reason,
                subject: host,
                agent,
                command: None,
                package,
                host,
                policy_ids: &[policy.to_string()],
                ecosystem: None,
                version: None,
                allowable: false,
            }
            .into_value(),
        );
    }
    events
}

pub fn security_events(
    limit: usize,
    store: &Store,
    package_directory: &Path,
    script_directory: &Path,
) -> Result<Vec<Value>, String> {
    let mut events = hook_events(store, limit as i64)?;
    events.extend(firewall_events(package_directory, limit));
    let script_rows = EventLog::new(script_directory.join(CONTAINMENT_LOG)).read();
    events.extend(containment_events(&script_rows, limit));
    events.sort_by(|a, b| {
        let ta = a["time"].as_str().unwrap_or("");
        let tb = b["time"].as_str().unwrap_or("");
        tb.cmp(ta)
    });
    let mut kept = Vec::new();
    let mut size: usize = 0;
    for ev in events.into_iter().take(limit) {
        let encoded_len = compact_ascii(&ev).map(|b| b.len()).unwrap_or(0) + 1;
        size += encoded_len;
        if size > MAX_BYTES {
            break;
        }
        kept.push(ev);
    }
    Ok(kept)
}
