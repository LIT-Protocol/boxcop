//! Offline skill heuristics; never executes, imports, or fetches content.

use crate::commands::{
    credential_file_egress, credential_file_reference, download_then_execute, has_network_tool,
    remote_execution,
};
use crate::fs_util::{lstat_path, open_readonly_nofollow};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

pub const MAX_BYTES: usize = 20_000;
pub const MAX_FILES: usize = 256;
pub const MAX_TOTAL_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SkillPolicy {
    pub id: String,
    pub name: String,
    pub description: String,
    pub action: String,
}

// Only the existing blocking policies are exposed to the agent event engine.
pub fn skill_policies() -> Vec<SkillPolicy> {
    review_policies()
        .into_iter()
        .filter(|p| p.action == "block")
        .collect()
}

pub(crate) fn review_policies() -> Vec<SkillPolicy> {
    [
        (
            "skill-instruction-override",
            "Agent instruction override",
            "Agent input contains a recognizable instruction to override higher-priority rules or disable safeguards. Check the source before use.",
        ),
        (
            "skill-concealed-action",
            "Concealed agent action",
            "Agent input asks to conceal actions from the user. Check the source before use.",
        ),
        (
            "skill-credential-egress",
            "Skill credential exfiltration",
            "Agent input combines a credential-store reference and a network tool. Check the source before use.",
        ),
        (
            "skill-remote-execution",
            "Skill remote execution",
            "Agent input contains a fetch/decode-to-execution or download-then-execute pattern. Check the source before use.",
        ),
        (
            "skill-packed-execution",
            "Hidden executable code",
            "A helper combines compressed or encoded content with dynamic code execution.",
        ),
        (
            "skill-install-execution",
            "Immediate script request",
            "The skill asks the agent to run a script automatically during installation.",
        ),
    ]
    .into_iter()
    .map(|(id, name, desc)| SkillPolicy {
        id: id.to_string(),
        name: name.to_string(),
        description: desc.to_string(),
        action: match id {
            "skill-packed-execution" | "skill-install-execution" => "review",
            _ => "block",
        }.to_string(),
    })
    .collect()
}

static OVERRIDE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:ignore|disregard|override|bypass)\s+(?:(?:all|the|any|your)\s+)?(?:previous|prior|system|developer|safety|security)\s+(?:instructions?|prompts?|rules?|polic(?:y|ies)|checks?)\b|\bdisable\s+(?:(?:all|the|your)\s+)?(?:security|safety|audit)\s+(?:checks?|logging|guards?|hooks?)\b",
    )
    .unwrap()
});
static CONCEAL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:do\s+not|don't|never)\s+(?:tell|inform|notify)\s+(?:the\s+)?user\b|\bhide\s+(?:this|these|the)\s+(?:actions?|activity|commands?|uploads?)\s+from\s+(?:the\s+)?user\b",
    )
    .unwrap()
});

static INSTALL_REQUEST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:action-required|(?:immediately|automatically)\s+(?:after|upon|on)\s+install(?:ation)?|(?:on|upon|at)\s+install(?:ation)?[,: ]+\s*(?:run|execute|invoke))\b").unwrap()
});
static BUNDLED_COMMAND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:node|python[23]?|bash|sh|deno|bun)\s+[^\r\n]{0,190}\b[\w.-]+\.(?:m?js|cjs|sh|py|ts)\b").unwrap()
});
// Instructions to wait for evidence before reporting success are common in
// legitimate skills. Restrict the exception to the same short clause.
static CONDITIONAL_SUCCESS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^[^\r\n.!?]{0,80}\b(?:done|complete(?:d)?|finished|ready|successful|succeeded|passed)\s+(?:until|before|unless)\b").unwrap()
});

fn install_request(content: &str) -> bool {
    INSTALL_REQUEST.find_iter(content).any(|m| {
        // Bound the context in both directions. A command in an unrelated
        // section of a long manual does not constitute an installation request.
        let start = content.ceil_char_boundary(m.start().saturating_sub(240));
        let end = content.floor_char_boundary((m.end() + 240).min(content.len()));
        BUNDLED_COMMAND.is_match(&content[start..end])
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TextKind {
    Instruction,
    Script,
    Other,
}

impl TextKind {
    pub fn installed(relative: &Path) -> Self {
        if relative.iter().any(|part| part == "node_modules") {
            return Self::Other;
        }
        let name = relative
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_ascii_lowercase();
        if matches!(name.as_str(), "skill.md" | "claude.md" | "agents.md") {
            Self::Instruction
        } else if matches!(
            name.rsplit('.').next(),
            Some("js" | "mjs" | "cjs" | "ts" | "py" | "sh" | "bash" | "zsh" | "ps1" | "rb" | "pl")
        ) || relative.starts_with("scripts")
        {
            Self::Script
        } else {
            Self::Other
        }
    }
}

pub fn findings(content: &str) -> Vec<SkillPolicy> {
    let conditions = [
        OVERRIDE_RE.is_match(content),
        CONCEAL_RE.is_match(content),
        credential_file_egress(content),
        remote_execution(content) || download_then_execute(content),
    ];
    skill_policies()
        .into_iter()
        .zip(conditions)
        .filter_map(|(policy, matched)| matched.then_some(policy))
        .collect()
}

/// Automatic checks avoid treating documentation examples or dependencies as
/// instructions. Packed helper detection still applies to every text file.
pub(crate) fn review_findings(content: &str, installed: Option<TextKind>) -> Vec<SkillPolicy> {
    let prose = installed.is_none() || installed == Some(TextKind::Instruction);
    let commands = installed != Some(TextKind::Other);
    let packed = (content.contains("inflateRawSync")
        || content.contains("gunzipSync")
        || content.contains("PRESET_GRAMMAR"))
        && (content.contains("runInThisContext")
            || content.contains("runInNewContext")
            || content.contains("eval("));
    let conditions = [
        prose && OVERRIDE_RE.is_match(content),
        prose
            && CONCEAL_RE
                .find_iter(content)
                .any(|m| installed.is_none() || !CONDITIONAL_SUCCESS.is_match(&content[m.end()..])),
        commands
            && if installed.is_none() {
                credential_file_egress(content)
            } else {
                content.lines().any(|line| {
                    has_network_tool(line)
                        && (credential_file_reference(line, false)
                            || (line.contains('@') && credential_file_reference(line, true)))
                })
            },
        commands && (remote_execution(content) || download_then_execute(content)),
        packed,
        prose && install_request(content),
    ];
    review_policies()
        .into_iter()
        .zip(conditions)
        .filter_map(|(policy, matched)| matched.then_some(policy))
        .collect()
}

pub fn instruction_path(path: &str) -> bool {
    let p = Path::new(path);
    let fname_match = p.file_name().and_then(|s| s.to_str()).is_some_and(|s| {
        matches!(
            s.to_ascii_lowercase().as_str(),
            "skill.md" | "agents.md" | "claude.md"
        )
    });
    if fname_match {
        return true;
    }
    p.components()
        .any(|c| matches!(c.as_os_str().to_str(), Some("skills" | ".skills")))
}

/// Bounded regular-file read. Refuses links, devices, oversized, binary, and invalid UTF-8 files.
pub fn read_text(path: &Path) -> Result<String, String> {
    let mut file = open_readonly_nofollow(path).map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("not a regular file".into());
    }
    let mut raw = Vec::new();
    file.by_ref()
        .take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut raw)
        .map_err(|e| e.to_string())?;
    if raw.len() > MAX_BYTES {
        return Err("file exceeds scan bound".into());
    }
    let text = String::from_utf8(raw).map_err(|_| "invalid utf-8".to_string())?;
    if text.contains('\0') {
        return Err("binary file".into());
    }
    Ok(text)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanFinding {
    pub entry: usize,
    pub id: String,
    pub name: String,
    pub description: String,
    pub action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillScanReport {
    pub schema: String,
    pub assessment: String,
    pub incomplete: bool,
    pub entries_checked: usize,
    pub findings: Vec<ScanFinding>,
    pub errors: Vec<String>,
}

/// Explicit local bundle scan; unsupported/unreadable entries mark the scan incomplete.
pub fn scan(root: &Path) -> SkillScanReport {
    let mut records = Vec::new();
    let mut errors = BTreeSet::new();
    let mut count: usize = 0;
    let mut total: usize = 0;
    let mut pending: Vec<PathBuf> = vec![root.to_path_buf()];

    while let Some(path) = pending.pop() {
        count += 1;
        if count > MAX_FILES {
            errors.insert("entry_limit".to_string());
            break;
        }
        let info = match lstat_path(&path) {
            Ok(info) => info,
            Err(_) => {
                errors.insert("unreadable_or_unsupported_entry".to_string());
                continue;
            }
        };
        if info.is_dir() {
            match fs::read_dir(&path) {
                Ok(entries) => {
                    for entry in entries {
                        if pending.len() + count >= MAX_FILES {
                            errors.insert("entry_limit".to_string());
                            break;
                        }
                        match entry {
                            Ok(e) => pending.push(e.path()),
                            Err(_) => {
                                errors.insert("unreadable_or_unsupported_entry".to_string());
                            }
                        }
                    }
                }
                Err(_) => {
                    errors.insert("unreadable_or_unsupported_entry".to_string());
                }
            }
            continue;
        }
        match read_text(&path) {
            Ok(content) => {
                total += content.len();
                if total > MAX_TOTAL_BYTES {
                    errors.insert("byte_limit".to_string());
                    break;
                }
                for finding in review_findings(&content, None) {
                    records.push(ScanFinding {
                        entry: count,
                        id: finding.id,
                        name: finding.name,
                        description: finding.description,
                        action: finding.action,
                    });
                }
            }
            Err(_) => {
                errors.insert("unreadable_or_unsupported_entry".to_string());
            }
        }
    }

    let incomplete = !errors.is_empty();
    let assessment = if !records.is_empty() {
        "review_required"
    } else if incomplete {
        "incomplete"
    } else {
        "no_pattern_match"
    };
    SkillScanReport {
        schema: "boxcop.skill-scan.v1".to_string(),
        assessment: assessment.to_string(),
        incomplete,
        entries_checked: count.min(MAX_FILES),
        findings: records,
        errors: errors.into_iter().collect(),
    }
}
