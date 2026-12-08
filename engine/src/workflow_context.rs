//! Ephemeral, bounded evidence about linked activity, for the local triage model.

use crate::classification::ContentClassifier;
use crate::fs_util::parse_timestamp;
use crate::json_util::as_exact_i64;
use crate::workflow_judgment::WorkflowJudge;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Instant;
use uuid::Uuid;

pub const SCHEMA: &str = "boxcop.workflow-context.v1";
pub const MAX_BYTES: usize = 96 * 1024;
pub const TEXT_FIELDS: &[&str] = &["instruction", "arguments", "result_summary"];
const SENSITIVE: &[&str] = &[
    "secret",
    "private-key",
    "ssn",
    "medical",
    "hr-sensitive",
    "restricted-business",
];

pub const ENGINE_KIND: &str = "security_event";
pub const ENGINE_COLLECTOR: &str = "BoxCopEngine";
pub const ENGINE_PREFIX: &str = "engine:";

static ENGINE_ID_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^engine:[A-Za-z0-9-]{1,64}$").unwrap());
static LAYER_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z_]{1,32}$").unwrap());

fn engine_field_limit(name: &str) -> Option<usize> {
    match name {
        "layer" => Some(32),
        "outcome" => Some(16),
        "title" => Some(300),
        "reason" => Some(600),
        "subject" => Some(512),
        "agent" => Some(64),
        _ => None,
    }
}

fn check_uuid(value: &Value) -> Result<&str, String> {
    let s = value.as_str().ok_or_else(|| "Invalid ID".to_string())?;
    let parsed = Uuid::parse_str(s).map_err(|_| "Invalid ID".to_string())?;
    if !parsed.hyphenated().to_string().eq_ignore_ascii_case(s) {
        return Err("Invalid ID".into());
    }
    Ok(s)
}

fn check_event_id(value: &Value) -> Result<&str, String> {
    let s = value.as_str().ok_or_else(|| "Invalid ID".to_string())?;
    if s.starts_with(ENGINE_PREFIX) {
        if !ENGINE_ID_RE.is_match(s) {
            return Err("Invalid ID".into());
        }
        Ok(s)
    } else {
        check_uuid(value)
    }
}

fn check_text(value: &Value, limit: usize) -> Result<&str, String> {
    let s = value.as_str().ok_or_else(|| "Invalid text".to_string())?;
    if s.chars().count() > limit {
        return Err("Invalid text".into());
    }
    Ok(s)
}

fn check_date(value: &Value) -> Result<(), String> {
    let s = check_text(value, 64)?;
    parse_timestamp(s).map(|_| ())
}

fn check_engine_event(event: &Map<String, Value>) -> Result<(), String> {
    if event.get("collector").and_then(|v| v.as_str()) != Some(ENGINE_COLLECTOR) {
        return Err("Invalid security event".into());
    }
    let fields = event
        .get("fields")
        .and_then(|v| v.as_object())
        .ok_or_else(|| "Invalid security event".to_string())?;
    for key in ["layer", "outcome", "title"] {
        if !fields.contains_key(key) {
            return Err("Invalid security event".into());
        }
    }
    for (name, field_val) in fields {
        let limit = engine_field_limit(name).ok_or_else(|| "Invalid security event".to_string())?;
        let field = field_val
            .as_object()
            .ok_or_else(|| "Invalid security event field".to_string())?;
        let text = field
            .get("value")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "Invalid security event field".to_string())?;
        if text.trim().is_empty() || text.chars().count() > limit {
            return Err("Invalid security event field".into());
        }
    }
    let outcome = fields["outcome"]["value"].as_str().unwrap_or("");
    let layer = fields["layer"]["value"].as_str().unwrap_or("");
    if !matches!(outcome, "blocked" | "warned") || !LAYER_RE.is_match(layer) {
        return Err("Invalid security event outcome or layer".into());
    }
    Ok(())
}

pub fn validate_context(context: &Value) -> Result<(), String> {
    let obj = context
        .as_object()
        .ok_or_else(|| "Invalid context schema".to_string())?;
    let required: HashSet<&str> = [
        "schemaVersion",
        "contextID",
        "sessionID",
        "revision",
        "generatedAt",
        "events",
        "links",
        "artifacts",
        "sources",
        "omittedEvents",
        "timelineDropped",
        "issues",
        "enforcement",
    ]
    .into_iter()
    .collect();
    if obj.len() != required.len() || !required.iter().all(|k| obj.contains_key(*k)) {
        return Err("Invalid context schema".into());
    }
    if obj.get("schemaVersion").and_then(|v| v.as_str()) != Some(SCHEMA) {
        return Err("Invalid context schema".into());
    }
    let encoded_len = serde_json::to_vec(context)
        .map_err(|_| "Invalid context".to_string())?
        .len();
    if encoded_len > MAX_BYTES {
        return Err("Context too large".into());
    }
    check_uuid(&obj["contextID"])?;
    let session_id = check_uuid(&obj["sessionID"])?;
    check_date(&obj["generatedAt"])?;

    let max_safe_int: i64 = 1i64 << 53;
    let mut revision: i64 = 0;
    for name in ["revision", "omittedEvents", "timelineDropped"] {
        let v = as_exact_i64(&obj[name]).ok_or_else(|| "Invalid count".to_string())?;
        if !(0..=max_safe_int).contains(&v) {
            return Err("Invalid count".into());
        }
        if name == "revision" {
            revision = v;
        }
    }
    if obj.get("enforcement").and_then(|v| v.as_str()) != Some("context_only_not_authorization") {
        return Err("Invalid enforcement mode".into());
    }

    let checked_array = |name: &str, limit: usize| -> Result<&[Value], String> {
        let arr = obj[name]
            .as_array()
            .ok_or_else(|| "Invalid collection".to_string())?;
        if arr.len() > limit {
            return Err("Invalid collection".into());
        }
        Ok(arr.as_slice())
    };
    let events = checked_array("events", 64)?;
    let links = checked_array("links", 256)?;
    let artifacts = checked_array("artifacts", 64)?;
    let sources = checked_array("sources", 16)?;
    let issues = checked_array("issues", 32)?;
    for issue in issues {
        check_text(issue, 128)?;
    }

    let required_event: HashSet<&str> = [
        "id",
        "sessionID",
        "sequence",
        "observedAt",
        "receivedAt",
        "kind",
        "phase",
        "collector",
        "provenance",
        "availability",
        "fields",
        "relatedEventIDs",
    ]
    .into_iter()
    .collect();
    let optional_event: HashSet<&str> = ["bundleID", "pid", "windowTitle"].into_iter().collect();

    let mut ids: HashSet<String> = HashSet::new();
    for ev_val in events {
        let ev = ev_val
            .as_object()
            .ok_or_else(|| "Invalid event".to_string())?;
        if !required_event.iter().all(|k| ev.contains_key(*k))
            || ev.keys().any(|k| {
                !required_event.contains(k.as_str()) && !optional_event.contains(k.as_str())
            })
        {
            return Err("Invalid event".into());
        }
        let ev_id = check_event_id(&ev["id"])?;
        let ev_session = check_uuid(&ev["sessionID"])?;
        if ids.contains(ev_id) || ev_session != session_id {
            return Err("Duplicate or foreign-session event".into());
        }
        ids.insert(ev_id.to_string());

        let seq = as_exact_i64(&ev["sequence"]).ok_or_else(|| "Invalid sequence".to_string())?;
        if seq < 1 || seq > revision {
            return Err("Invalid sequence".into());
        }
        check_date(&ev["observedAt"])?;
        check_date(&ev["receivedAt"])?;
        for name in ["kind", "phase", "collector", "provenance", "availability"] {
            check_text(&ev[name], 128)?;
        }
        for name in ["bundleID", "windowTitle"] {
            if let Some(val) = ev.get(name) {
                if !val.is_null() {
                    check_text(val, 512)?;
                }
            }
        }
        if let Some(pid_val) = ev.get("pid") {
            if !pid_val.is_null() {
                let pid = as_exact_i64(pid_val).ok_or_else(|| "Invalid PID".to_string())?;
                if pid <= 0 || pid > i32::MAX as i64 {
                    return Err("Invalid PID".into());
                }
            }
        }
        let fields = ev["fields"]
            .as_object()
            .ok_or_else(|| "Invalid fields".to_string())?;
        if fields.len() > 64 {
            return Err("Invalid fields".into());
        }
        for (fname, fval) in fields {
            if fname.chars().count() > 128 {
                return Err("Invalid text".into());
            }
            let fobj = fval
                .as_object()
                .ok_or_else(|| "Invalid field".to_string())?;
            for req in ["provenance", "availability", "truncated"] {
                if !fobj.contains_key(req) {
                    return Err("Invalid field".into());
                }
            }
            if fobj.keys().any(|k| {
                !matches!(
                    k.as_str(),
                    "value" | "provenance" | "availability" | "truncated"
                )
            }) {
                return Err("Invalid field".into());
            }
            if let Some(v) = fobj.get("value") {
                if !v.is_null() {
                    check_text(v, 4096)?;
                }
            }
            check_text(&fobj["provenance"], 128)?;
            check_text(&fobj["availability"], 128)?;
            if !fobj["truncated"].is_boolean() {
                return Err("Invalid truncation flag".into());
            }
        }
        let related = ev["relatedEventIDs"]
            .as_array()
            .ok_or_else(|| "Invalid references".to_string())?;
        if related.len() > 16 {
            return Err("Invalid references".into());
        }
        for reference in related {
            check_event_id(reference)?;
        }
        let kind = check_text(&ev["kind"], 128)?;
        if (kind == ENGINE_KIND) != ev_id.starts_with(ENGINE_PREFIX) {
            return Err("Security event identity mismatch".into());
        }
        if kind == ENGINE_KIND {
            check_engine_event(ev)?;
        }
    }

    for link_val in links {
        let link = link_val
            .as_object()
            .ok_or_else(|| "Invalid link".to_string())?;
        if link.len() != 4
            || !["sourceEventID", "targetEventID", "relation", "strength"]
                .iter()
                .all(|k| link.contains_key(*k))
        {
            return Err("Invalid link".into());
        }
        let src = check_event_id(&link["sourceEventID"])?;
        let dst = check_event_id(&link["targetEventID"])?;
        let strength = check_text(&link["strength"], 128)?;
        if !ids.contains(src) || !ids.contains(dst) {
            return Err("Dangling link".into());
        }
        if !matches!(
            strength,
            "recorded_reference" | "shared_identifier" | "candidate"
        ) {
            return Err("Invalid strength".into());
        }
        check_text(&link["relation"], 128)?;
    }

    for art_val in artifacts {
        let art = art_val
            .as_object()
            .ok_or_else(|| "Invalid artifact".to_string())?;
        for req in ["eventID", "artifactID", "mediaType", "availability"] {
            if !art.contains_key(req) {
                return Err("Invalid artifact".into());
            }
        }
        if art.keys().any(|k| {
            !matches!(
                k.as_str(),
                "eventID" | "artifactID" | "mediaType" | "availability" | "localPath"
            )
        }) {
            return Err("Invalid artifact".into());
        }
        let eid = check_event_id(&art["eventID"])?;
        if !ids.contains(eid) {
            return Err("Dangling artifact".into());
        }
        for name in ["artifactID", "mediaType", "availability"] {
            check_text(&art[name], 128)?;
        }
        if let Some(lp) = art.get("localPath") {
            if !lp.is_null() {
                check_text(lp, 4096)?;
            }
        }
    }

    for src_val in sources {
        let src = src_val
            .as_object()
            .ok_or_else(|| "Invalid source state".to_string())?;
        if src.len() != 3
            || !["source", "state", "detail"]
                .iter()
                .all(|k| src.contains_key(*k))
        {
            return Err("Invalid source state".into());
        }
        for val in src.values() {
            check_text(val, 512)?;
        }
    }

    Ok(())
}

struct StoredContext {
    context: Option<Value>,
    accepted_at: Option<f64>,
}

pub struct WorkflowContextStore {
    judge: Option<Arc<WorkflowJudge>>,
    clock: Arc<dyn Fn() -> f64 + Send + Sync>,
    state: Mutex<StoredContext>,
}

impl Default for WorkflowContextStore {
    fn default() -> Self {
        Self::new(None, None)
    }
}

impl WorkflowContextStore {
    pub fn new(
        judge: Option<Arc<WorkflowJudge>>,
        clock: Option<Arc<dyn Fn() -> f64 + Send + Sync>>,
    ) -> Self {
        let origin = Instant::now();
        Self {
            judge,
            clock: clock.unwrap_or_else(|| Arc::new(move || origin.elapsed().as_secs_f64())),
            state: Mutex::new(StoredContext {
                context: None,
                accepted_at: None,
            }),
        }
    }

    pub fn clear(&self) {
        if let Some(ref judge) = self.judge {
            judge.clear();
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.context = None;
        st.accepted_at = None;
    }

    pub fn for_judgment(&self) -> Option<Value> {
        let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let accepted = st.accepted_at?;
        if (self.clock)() - accepted > 15.0 {
            return None;
        }
        st.context.clone()
    }

    pub fn accept(&self, context: &Value, classifier: &ContentClassifier) -> Result<Value, String> {
        validate_context(context)?;
        {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.context = Some(context.clone());
            st.accepted_at = Some((self.clock)());
        }
        let mut signals: Vec<Value> = Vec::new();
        let mut classified: usize = 0;
        let mut omitted: usize = 0;
        let events = context["events"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        for event in events.iter().rev() {
            let Some(fields) = event["fields"].as_object() else {
                continue;
            };
            let decision = fields
                .get("decision")
                .and_then(|d| d.get("value"))
                .and_then(|v| v.as_str());
            if event["collector"].as_str() == Some("NetworkExtension")
                && decision == Some("blocked_threat_domain")
            {
                signals.push(json!({
                    "eventID": event["id"],
                    "kind": "observed_domain_block"
                }));
            }
            for &name in TEXT_FIELDS {
                let Some(field) = fields.get(name).and_then(|f| f.as_object()) else {
                    continue;
                };
                let text = field.get("value").and_then(|v| v.as_str()).unwrap_or("");
                if text.is_empty() {
                    continue;
                }
                let truncated = field
                    .get("truncated")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let avail = field
                    .get("availability")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if classified >= 8 || truncated || avail != "available" {
                    omitted += 1;
                    continue;
                }
                let labels = classifier.labels(text);
                classified += 1;
                if labels.iter().any(|l| SENSITIVE.contains(&l.as_str())) {
                    signals.push(json!({
                        "eventID": event["id"],
                        "kind": "sensitive_content_label"
                    }));
                }
            }
        }
        let issues_nonempty = context["issues"]
            .as_array()
            .is_some_and(|arr| !arr.is_empty());
        let omitted_events = context["omittedEvents"].as_i64().unwrap_or(0) > 0;
        let timeline_dropped = context["timelineDropped"].as_i64().unwrap_or(0) > 0;
        let inactive_source = context["sources"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|s| s["state"].as_str() != Some("active")));
        let incomplete =
            omitted > 0 || issues_nonempty || omitted_events || timeline_dropped || inactive_source;
        if let Some(ref judge) = self.judge {
            judge.submit(context);
        }
        let judgment = self.judge.as_ref().map(|j| j.status());
        signals.truncate(16);
        let link_count = context["links"].as_array().map_or(0, Vec::len);
        Ok(json!({
            "judgment": judgment,
            "contextID": context["contextID"],
            "eventCount": events.len(),
            "linkCount": link_count,
            "incomplete": incomplete,
            "classifiedFields": classified,
            "omittedTextFields": omitted,
            "signals": signals,
            "shadowOnly": true,
        }))
    }
}
