//! Offline skill heuristics; never executes, imports, or fetches content.

use crate::commands::{credential_file_egress, download_then_execute, remote_execution};
use crate::fs_util::{fstat_fd, is_dir, is_reg, lstat_path};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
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

pub fn skill_policies() -> Vec<SkillPolicy> {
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
    ]
    .into_iter()
    .map(|(id, name, desc)| SkillPolicy {
        id: id.to_string(),
        name: name.to_string(),
        description: desc.to_string(),
        action: "block".to_string(),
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
        .filter_map(|(policy, matched)| if matched { Some(policy) } else { None })
        .collect()
}

pub fn instruction_path(path: &str) -> bool {
    let p = Path::new(path);
    let fname_match = p
        .file_name()
        .and_then(|s| s.to_str())
        .map(|s| {
            matches!(
                s.to_ascii_lowercase().as_str(),
                "skill.md" | "agents.md" | "claude.md"
            )
        })
        .unwrap_or(false);
    if fname_match {
        return true;
    }
    p.components().any(|c| {
        let s = c.as_os_str().to_str();
        matches!(s, Some("skills") | Some(".skills"))
    })
}

/// Bounded regular-file read. Refuses links, devices, oversized, binary, and invalid UTF-8 files.
pub fn read_text(path: &Path) -> Result<String, String> {
    let c_path =
        CString::new(path.as_os_str().as_bytes()).map_err(|_| "invalid path".to_string())?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().to_string());
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    let info = fstat_fd(file.as_raw_fd()).map_err(|e| e.to_string())?;
    if !is_reg(info.st_mode) {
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
        if is_dir(info.st_mode) {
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
                for finding in findings(&content) {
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
