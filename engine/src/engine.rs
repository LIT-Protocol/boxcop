//! Deterministic, explainable decisions about reported agent actions.

use crate::classification::ContentClassifier;
use crate::classify::sanitize_metadata;
use crate::commands::{
    credential_file_egress, credential_file_reference, download_then_execute, has_network_tool,
    is_credential_path, remote_execution,
};
use crate::fs_util::format_iso_utc;
use crate::json_util::canonical;
use crate::models::{Decision, EventInput, Record};
use crate::package_runtime::PackageRuntime;
use crate::package_scripts::ScriptRuntime;
use crate::skill_security::findings as skill_findings;
use crate::store::{Store, NOT_RETAINED};
use crate::supply_chain::command_findings;
use crate::workflow_context::WorkflowContextStore;
use chrono::{DateTime, Utc};
use regex::Regex;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use uuid::Uuid;

const SENSITIVE: &[&str] = &[
    "secret",
    "private-key",
    "ssn",
    "medical",
    "hr-sensitive",
    "restricted-business",
];

const AMBIGUOUS_CONTROLS: &[char] = &[
    '\u{200b}', '\u{2060}', '\u{feff}', '\u{202a}', '\u{202b}', '\u{202c}', '\u{202d}', '\u{202e}',
    '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}', '\x08', '\x1b', '\r',
];

pub type WallClock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

struct RuleMatch {
    policy_id: String,
    action: &'static str,
    score: i64,
    reason: String,
}

pub struct Engine {
    pub store: Store,
    clock: WallClock,
    pub classifier: ContentClassifier,
    pub workflow_context: WorkflowContextStore,
    pub model_directory: Option<PathBuf>,
    eval_lock: Mutex<()>,
    pub package_runtime: Mutex<Option<Arc<PackageRuntime>>>,
    pub script_runtime: Mutex<Option<Arc<ScriptRuntime>>>,
}

impl Engine {
    pub fn new(store: Store) -> Self {
        Self::with_options(store, None, None)
    }

    pub fn with_options(
        store: Store,
        clock: Option<WallClock>,
        classifier: Option<ContentClassifier>,
    ) -> Self {
        Self {
            store,
            clock: clock.unwrap_or_else(|| Arc::new(Utc::now)),
            classifier: classifier.unwrap_or_default(),
            workflow_context: WorkflowContextStore::default(),
            model_directory: None,
            eval_lock: Mutex::new(()),
            package_runtime: Mutex::new(None),
            script_runtime: Mutex::new(None),
        }
    }

    pub fn evaluate(
        &self,
        event: &EventInput,
        raw_command: Option<&str>,
        scoped: bool,
    ) -> Result<Record, String> {
        let _guard = self.eval_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.evaluate_locked(event, raw_command, scoped)
    }

    fn evaluate_locked(
        &self,
        event: &EventInput,
        raw_command: Option<&str>,
        scoped: bool,
    ) -> Result<Record, String> {
        event.validate()?;
        let start = Instant::now();
        let created_at = format_iso_utc((self.clock)());
        let labels = self.classifier.labels(&event.content);
        let sensitive = labels.iter().any(|l| SENSITIVE.contains(&l.as_str()));
        let enabled: HashSet<String> = self
            .store
            .policies()?
            .into_iter()
            .filter(|p| p.enabled)
            .map(|p| p.id)
            .collect();

        let mut matches: Vec<RuleMatch> = Vec::new();
        let mut record_match =
            |policy_id: &str, condition: bool, action: &'static str, score: i64, reason: &str| {
                if condition && enabled.contains(policy_id) {
                    matches.push(RuleMatch {
                        policy_id: policy_id.to_string(),
                        action,
                        score,
                        reason: reason.to_string(),
                    });
                }
            };

        let is_command = event.action == "command";
        if !is_command {
            for finding in skill_findings(&event.content) {
                record_match(&finding.id, true, "block", 96, &finding.description);
            }
            record_match(
                "native-sensitive-file",
                is_credential_path(&event.destination, true) || sensitive,
                "block",
                98,
                "A native file action targets a conventional credential store or contains recognizable sensitive data. Use a redacted fixture or a non-sensitive file.",
            );
        } else {
            record_match(
                "ambiguous-command-text",
                event.content.chars().any(|c| AMBIGUOUS_CONTROLS.contains(&c)),
                "warn",
                75,
                "The command contains invisible formatting or terminal control characters. Remove them and check the visible command before retrying; no command was executed.",
            );
            for finding in command_findings(&event.content) {
                let act = if matches!(
                    finding.policy.as_str(),
                    "unsupported-runtime" | "unresolved-runtime-version"
                ) {
                    "warn"
                } else {
                    "block"
                };
                record_match(&finding.policy, true, act, 94, &finding.reason);
            }
            record_match(
                "sensitive-local",
                sensitive,
                "warn",
                50,
                "Recognizable sensitive content is included in a command.",
            );
            record_match(
                "command-sensitive-egress",
                sensitive && has_network_tool(&event.content),
                "block",
                98,
                "A command combines recognizable sensitive content with a network tool. The command text cannot establish that the content stays local.",
            );
            record_match(
                "remote-shell",
                remote_execution(&event.content),
                "block",
                99,
                "A recognizable fetch/decode-to-execution heuristic matched; no command was executed.",
            );
            record_match(
                "download-then-exec",
                download_then_execute(&event.content),
                "warn",
                70,
                "A download-then-execute heuristic matched; check the sequence. No command was executed.",
            );
            let cred_egress = enabled.contains("credential-file-egress")
                && credential_file_egress(&event.content);
            record_match(
                "credential-file-egress",
                cred_egress,
                "block",
                98,
                "A command names a conventional credential store (for example ~/.aws/credentials, an SSH private key, or .env) together with a network tool. Nothing was read, sent, or executed.",
            );
            record_match(
                "credential-file-access",
                !cred_egress && credential_file_reference(&event.content, false),
                "warn",
                65,
                "A command reads a conventional credential store; confirm this is expected. Nothing was read or executed.",
            );
        }

        let strength = |act: &str| match act {
            "warn" => 1,
            "block" => 2,
            _ => 0,
        };
        let strongest = matches
            .iter()
            .max_by_key(|item| (strength(item.action), item.score));
        let action = strongest.map_or("allow", |s| s.action);

        let sanitized_full = sanitize_metadata(&event.content, false);
        let content_parts: Vec<&str> = sanitized_full.split_whitespace().collect();
        let content_copy: Option<Regex> = if content_parts.is_empty() {
            None
        } else {
            let pattern = content_parts
                .iter()
                .map(|p| regex::escape(p))
                .collect::<Vec<_>>()
                .join(r"\s+");
            Regex::new(&pattern).ok()
        };

        let clean_field = |raw: &str| -> String {
            let mut value = if !event.content.is_empty() {
                raw.replace(&event.content, NOT_RETAINED)
            } else {
                raw.to_string()
            };
            value = sanitize_metadata(&value, true);
            if let Some(ref re) = content_copy {
                let replaced = re.replace_all(&value, NOT_RETAINED);
                value = replaced.chars().take(1024).collect();
            }
            value
        };

        let mut session_id = clean_field(&event.session_id);
        let mut app = clean_field(&event.app);
        let source = clean_field(&event.source);
        let destination = clean_field(&event.destination);
        let declared_intent = clean_field(&event.declared_intent);
        if session_id.trim().is_empty() {
            session_id = "[empty after sanitizing]".to_string();
        }
        if app.trim().is_empty() {
            app = "[empty after sanitizing]".to_string();
        }

        let sanitized_event = EventInput {
            session_id,
            action: event.action.clone(),
            app,
            source,
            destination,
            content: NOT_RETAINED.to_string(),
            declared_intent,
        };

        let summary = match action {
            "allow" => "No enabled rule matched; this is not a safety guarantee.",
            "warn" => "An enabled rule flags this action.",
            _ => "An enabled rule blocks this action.",
        };
        let reasons: Vec<String> = if matches.is_empty() {
            vec!["Only reported actions and recognizable patterns are evaluated.".to_string()]
        } else {
            matches.iter().map(|m| m.reason.clone()).collect()
        };
        let policy_ids: Vec<String> = matches.iter().map(|m| m.policy_id.clone()).collect();
        let latency_ms = ((start.elapsed().as_secs_f64() * 1000.0) * 1000.0).round() / 1000.0;

        let mut record = Record {
            id: Uuid::new_v4().to_string(),
            created_at,
            event: sanitized_event,
            decision: Decision {
                action: action.to_string(),
                risk_score: strongest.map_or(0.0, |s| s.score as f64),
                summary: summary.to_string(),
                reasons,
                policy_ids: policy_ids.clone(),
                labels,
                latency_ms,
                engine: "rules".to_string(),
            },
        };

        if let Some(raw_cmd) = raw_command {
            if is_command && action != "allow" {
                let mut display = raw_cmd
                    .split('\n')
                    .map(|line| sanitize_metadata(line, false))
                    .collect::<Vec<_>>()
                    .join("\n");
                if sensitive {
                    display = "[Command withheld because it contains sensitive data]".to_string();
                }
                let mut sorted_policies = policy_ids.clone();
                sorted_policies.sort();
                let only_exec_rules = policy_ids
                    .iter()
                    .all(|p| matches!(p.as_str(), "remote-shell" | "download-then-exec"));
                let all_printable = display.chars().all(|c| c == '\n' || is_printable_char(c));
                let fingerprint =
                    if scoped && display == raw_cmd && all_printable && only_exec_rules {
                        let identity = json!([event, raw_cmd, sorted_policies]);
                        let encoded = canonical(&identity)?;
                        Some(hex::encode(Sha256::digest(&encoded)))
                    } else {
                        None
                    };
                self.store
                    .save(&mut record, Some(&display), fingerprint.as_deref())?;
                return Ok(record);
            }
        }
        self.store.save(&mut record, None, None)?;
        Ok(record)
    }

    pub fn close_runtimes(&self) {
        if let Some(pkg) = self
            .package_runtime
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            pkg.close();
        }
        if let Some(scr) = self
            .script_runtime
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            scr.close();
        }
    }
}

/// ASCII printable (`0x20..=0x7E`) plus non-control, non-bidi Unicode characters.
fn is_printable_char(c: char) -> bool {
    if c.is_ascii() {
        c.is_ascii_graphic() || c == ' '
    } else {
        !c.is_control() && !AMBIGUOUS_CONTROLS.contains(&c)
    }
}
