//! Offline advisory matching for literal install commands and local verified package policy.

use crate::fs_util::shlex_tokenize;
use crate::local_package_policy::local_policy;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::LazyLock;

pub const REVIEWED_AT: &str = "2026-10-27";
pub const LITELLM_SOURCE: &str = "https://docs.litellm.ai/blog/security-incident-oct-21-2026";
pub const PHP_SOURCE: &str = "https://www.php.net/archive/2026.php#2026-10-21-5";

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Finding {
    pub policy: String,
    pub reason: String,
    pub source: String,
}

static SEP_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[-_.]+").unwrap());
static PHP_VER_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,3}$").unwrap());
static ENV_ASSIGN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z_0-9]*=[^$`]*$").unwrap());
static PY_EXE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^python(?:3(?:\.\d+)?)?$").unwrap());
static PIP_EXE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^pip(?:3(?:\.\d+)?)?$").unwrap());
static PIP_SPEC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[\w,.-]+\])?==([A-Za-z0-9.!+_-]+)$").unwrap()
});
static NPM_SPEC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^((?:@[A-Za-z0-9._-]+/)?[A-Za-z0-9._-]+)@([0-9][A-Za-z0-9.+_-]*)$").unwrap()
});

pub fn assess(name: &str, version: &str, ecosystem: Option<&str>) -> Option<Finding> {
    if let Some(eco @ ("npm" | "PyPI")) = ecosystem {
        if let Some(policy) = local_policy() {
            let verdict = policy.assess(eco, name, version);
            if verdict["decision"].as_str() == Some("block") {
                if let Some(row) = verdict["reports"].as_array().and_then(|arr| {
                    arr.iter()
                        .find(|r| r["disposition"].as_str() == Some("block"))
                }) {
                    return Some(Finding {
                        policy: "known-malicious-package".to_string(),
                        reason: "This package release is listed as malicious in the verified package policy. Read the source report and choose an unaffected release.".to_string(),
                        source: row["url"].as_str().unwrap_or("").to_string(),
                    });
                }
            }
        }
    }
    let normalized = SEP_RE
        .replace_all(&name.to_ascii_lowercase(), "-")
        .into_owned();
    if matches!(ecosystem, None | Some("PyPI"))
        && normalized == "litellm"
        && matches!(version, "1.82.7" | "1.82.8" | "1.107.0")
    {
        let src = if version == "1.107.0" {
            LITELLM_SOURCE
        } else {
            "https://blog.pypi.org/posts/2026-04-02-incident-report-litellm-telnyx-supply-chain-attack/"
        };
        return Some(Finding {
            policy: "known-malicious-package".to_string(),
            reason: "This exact LiteLLM release is a confirmed malicious distribution. Choose an unaffected release and investigate any previous execution.".to_string(),
            source: src.to_string(),
        });
    }
    if matches!(ecosystem, None | Some("npm"))
        && normalized == "@subql/common"
        && version == "5.8.3"
    {
        return Some(Finding {
            policy: "known-malicious-package".to_string(),
            reason: "This exact SubQuery package release contains credential-stealing malware. Choose an unaffected release and investigate any previous execution.".to_string(),
            source: "https://www.stepsecurity.io/blog/subql-ecosystem-compromised".to_string(),
        });
    }
    if ecosystem.is_some() || normalized != "php" {
        return None;
    }
    if !PHP_VER_RE.is_match(version) {
        return Some(Finding {
            policy: "unresolved-runtime-version".to_string(),
            reason: "PHP version or vendor patch status is unresolved. Verify the exact artifact against its vendor advisory before installation.".to_string(),
            source: PHP_SOURCE.to_string(),
        });
    }
    let mut parts = version.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
    let major = parts.next().unwrap_or(0);
    let minor = parts.next().unwrap_or(0);
    let patch = parts.next().unwrap_or(0);
    let fixed_patch = match (major, minor) {
        (8, 2) => Some(35),
        (8, 3) => Some(36),
        (8, 4) => Some(27),
        (8, 5) => Some(12),
        _ => None,
    };
    if let Some(fp) = fixed_patch {
        if patch < fp {
            return Some(Finding {
                policy: "vulnerable-runtime".to_string(),
                reason: "This upstream PHP release predates the PHP2Shell fixes (CVE-2026-109618 and CVE-2026-109619). Install a patched release before serving web requests.".to_string(),
                source: PHP_SOURCE.to_string(),
            });
        }
    }
    if (major, minor) < (8, 2) {
        return Some(Finding {
            policy: "unsupported-runtime".to_string(),
            reason: "This PHP branch is no longer supported upstream. Verify a maintained vendor backport or upgrade; age alone does not prove a particular exploit applies.".to_string(),
            source: PHP_SOURCE.to_string(),
        });
    }
    None
}

pub fn command_findings(command: &str) -> Vec<Finding> {
    let Ok(words) = shlex_tokenize(command, " \t\r", ";&|\n") else {
        return Vec::new();
    };
    if words.len() > 512 {
        return Vec::new();
    }
    let mut segments: Vec<Vec<String>> = Vec::new();
    let mut current: Vec<String> = Vec::new();
    for word in words {
        if !word.is_empty() && word.chars().all(|c| matches!(c, ';' | '&' | '|' | '\n')) {
            segments.push(std::mem::take(&mut current));
        } else {
            current.push(word);
        }
    }
    segments.push(current);
    let mut found: Vec<Finding> = Vec::new();
    let mut seen: HashSet<Finding> = HashSet::new();
    let mut push_unique = |f: Finding| {
        if seen.insert(f.clone()) {
            found.push(f);
        }
    };

    for seg in segments {
        let mut args: &[String] = &seg;
        while !args.is_empty()
            && (matches!(args[0].as_str(), "sudo" | "env" | "command")
                || ENV_ASSIGN_RE.is_match(&args[0]))
        {
            args = &args[1..];
        }
        if args.is_empty() {
            continue;
        }
        let mut exe = args[0].rsplit('/').next().unwrap_or(&args[0]);
        let mut rest: &[String] = &args[1..];
        if PY_EXE_RE.is_match(exe) && rest.len() >= 2 && rest[0] == "-m" && rest[1] == "pip" {
            exe = "pip";
            rest = &rest[2..];
        }
        if exe == "uv" && rest.first().map(String::as_str) == Some("pip") {
            exe = "pip";
            rest = &rest[1..];
        }
        if (PIP_EXE_RE.is_match(exe) && rest.first().map(String::as_str) == Some("install"))
            || (exe == "uv" && matches!(rest.first().map(String::as_str), Some("add" | "tool")))
        {
            for arg in &rest[1..] {
                if let Some(caps) = PIP_SPEC_RE.captures(arg) {
                    if let Some(f) = assess(&caps[1], &caps[2], Some("PyPI")) {
                        push_unique(f);
                    }
                }
            }
        }
        if matches!(exe, "npm" | "pnpm" | "yarn")
            && matches!(
                rest.first().map(String::as_str),
                Some("install" | "i" | "add")
            )
        {
            for arg in &rest[1..] {
                if let Some(caps) = NPM_SPEC_RE.captures(arg) {
                    if let Some(f) = assess(&caps[1], &caps[2], Some("npm")) {
                        push_unique(f);
                    }
                }
            }
        }
        if matches!(exe, "mise" | "asdf" | "phpenv")
            && matches!(
                rest.first().map(|s| s.as_str()),
                Some("install") | Some("use")
            )
        {
            for (idx, arg) in rest.iter().enumerate().skip(1) {
                let ver = if let Some(v) = arg.strip_prefix("php@") {
                    Some(v)
                } else if arg == "php" && idx + 1 < rest.len() {
                    Some(rest[idx + 1].as_str())
                } else {
                    None
                };
                if let Some(v) = ver {
                    if let Some(f) = assess("php", v, None) {
                        push_unique(f);
                    }
                }
            }
        }
        if exe == "phpenv" && rest.len() == 2 && rest[0] == "install" {
            if let Some(f) = assess("php", &rest[1], None) {
                push_unique(f);
            }
        }
        if exe == "brew"
            && matches!(
                rest.first().map(|s| s.as_str()),
                Some("install") | Some("reinstall")
            )
        {
            for arg in &rest[1..] {
                if let Some(v) = arg.strip_prefix("php@") {
                    if let Some(f) = assess("php", v, None) {
                        push_unique(f);
                    }
                }
            }
        }
    }
    found
}
