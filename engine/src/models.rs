//! Strict models for reported agent actions and the decisions made about them.

use crate::skill_security::skill_policies;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EventInput {
    pub session_id: String,
    pub action: String,
    pub app: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub destination: String,
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub declared_intent: String,
}

impl EventInput {
    pub fn validate(&self) -> Result<(), String> {
        if self.session_id.is_empty() || self.session_id.chars().count() > 1024 {
            return Err("Invalid session_id".into());
        }
        if !matches!(self.action.as_str(), "command" | "read" | "write") {
            return Err("Invalid action".into());
        }
        if self.app.is_empty()
            || self.app.chars().count() > 1024
            || !self.app.chars().any(|c| !c.is_whitespace())
        {
            return Err("Invalid app".into());
        }
        if self.source.chars().count() > 1024
            || self.destination.chars().count() > 1024
            || self.declared_intent.chars().count() > 1024
        {
            return Err("Invalid metadata length".into());
        }
        if self.content.chars().count() > 32_768 {
            return Err("Invalid content length".into());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub action: String,
    pub risk_score: f64,
    pub summary: String,
    pub reasons: Vec<String>,
    pub policy_ids: Vec<String>,
    pub labels: Vec<String>,
    pub latency_ms: f64,
    #[serde(default = "default_engine")]
    pub engine: String,
}

fn default_engine() -> String {
    "rules".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub id: String,
    pub created_at: String,
    pub event: EventInput,
    pub decision: Decision,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyDef {
    pub id: String,
    pub name: String,
    pub description: String,
    pub action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyStatus {
    pub id: String,
    pub name: String,
    pub description: String,
    pub action: String,
    pub enabled: bool,
}

pub fn policies() -> Vec<PolicyDef> {
    let mut out: Vec<PolicyDef> = skill_policies()
        .into_iter()
        .map(|p| PolicyDef {
            id: p.id,
            name: p.name,
            description: p.description,
            action: p.action,
        })
        .collect();
    let extra = [
        (
            "known-malicious-package",
            "Known malicious package",
            "Block literal installation of confirmed malicious releases in the reviewed offline advisory snapshot.",
            "block",
        ),
        (
            "vulnerable-runtime",
            "Known vulnerable runtime",
            "Block literal installation of upstream PHP releases predating reviewed security fixes.",
            "block",
        ),
        (
            "unsupported-runtime",
            "Unsupported runtime",
            "Review obsolete PHP branches; maintained vendor backports require separate assessment.",
            "warn",
        ),
        (
            "unresolved-runtime-version",
            "Unresolved runtime patch status",
            "Review PHP branch aliases and vendor versions without claiming a known vulnerability.",
            "warn",
        ),
        (
            "native-sensitive-file",
            "Sensitive file access",
            "Block reported file reads and writes that target conventional credential paths, and writes whose content contains recognizable sensitive data. A path check before the action is not OS containment.",
            "block",
        ),
        (
            "sensitive-local",
            "Sensitive content in a command",
            "Warn when a command includes recognizable sensitive content.",
            "warn",
        ),
        (
            "ambiguous-command-text",
            "Invisible command text",
            "Review commands containing zero-width spaces, bidi controls or terminal control characters.",
            "warn",
        ),
        (
            "remote-shell",
            "Remote execution pattern",
            "Block recognizable fetch/decode-to-execution patterns. This is a heuristic, not a shell parser.",
            "block",
        ),
        (
            "download-then-exec",
            "Download followed by execution",
            "Warn on recognizable download-then-execute sequences. This is a heuristic, not a shell parser.",
            "warn",
        ),
        (
            "command-sensitive-egress",
            "Sensitive content sent by a command",
            "Block recognizable sensitive content combined with a network tool in a command. This is a heuristic, not a shell parser.",
            "block",
        ),
        (
            "credential-file-egress",
            "Credential store egress",
            "Block commands naming a conventional credential store (cloud credentials, SSH private keys, .netrc, .env) together with a network tool. Identity use such as ssh -i is excluded. Heuristic, not a shell parser.",
            "block",
        ),
        (
            "credential-file-access",
            "Credential store access",
            "Warn when a command reads a conventional credential store locally; .env alone is excluded as routine development. Heuristic, not a shell parser.",
            "warn",
        ),
    ];
    for (id, name, desc, action) in extra {
        out.push(PolicyDef {
            id: id.to_string(),
            name: name.to_string(),
            description: desc.to_string(),
            action: action.to_string(),
        });
    }
    out
}
