//! Bounded command-text heuristics; NOT a shell parser or execution sandbox.

use crate::fs_util::posix_normpath;
use regex::Regex;
use std::collections::HashSet;
use std::sync::LazyLock;

const INTERPRETERS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "fish",
    "csh",
    "tcsh",
    "perl",
    "ruby",
    "node",
    "php",
    "pwsh",
    "powershell",
    "iex",
    "invoke-expression",
    "eval",
    "source",
    ".",
];

const WRAPPERS: &[&str] = &["sudo", "doas", "env", "nohup", "exec", "command", "time"];

pub const IDENTITY_FLAGS: &[&str] = &[
    "-i",
    "--key",
    "--cert",
    "--identity",
    "--identity-file",
    "--private-key",
    "identityfile",
];

static ASSIGNMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*=").unwrap());
static PYTHON: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^python(?:[23](?:\.\d+)?)?$").unwrap());

static NETWORK_CORE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:curl|wget|netcat|ncat|nc|socat|scp|sftp|rsync|ssh|ftp|telnet|https|http|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)(?:\.exe)?").unwrap()
});
static FETCH_TOOL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:curl|wget|netcat|ncat|nc|socat|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)(?:\.exe)?").unwrap()
});
static FETCH_DOTNET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:DownloadString|DownloadData|FromBase64String)\b").unwrap()
});
static DECODE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\bbase64\b[^|;\r\n]*(?:\s--decode\b|\s-[A-Za-z]*[dD][A-Za-z]*\b)|\bopenssl\s+(?:enc|base64)\b[^|;\r\n]*\s-d\b|\bxxd\b[^|;\r\n]*\s-r\b",
    )
    .unwrap()
});
static SEPARATORS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r";|&&|\|\||[\r\n]").unwrap());

static JSON_READER_SINGLE_EXACT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\s*python(?:[23](?:\.\d+)?)?\s+-c\s+'import\s+json,\s*sys;\s*print\(json\.load\(sys\.stdin\)(?:\[(?:'\w+'|"\w+"|\d+)\])*\)'"#).unwrap()
});
static JSON_READER_DOUBLE_EXACT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\s*python(?:[23](?:\.\d+)?)?\s+-c\s+"import\s+json,\s*sys;\s*print\(json\.load\(sys\.stdin\)(?:\[(?:'\w+'|"\w+"|\d+)\])*\)""#).unwrap()
});

static STDOUT_GET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*curl\s+(?:(?:-[sfSL]+|(?:-m|--max-time)\s+\d+)\s+)*https?://[A-Za-z0-9./_:%?=~-]+\s*$").unwrap()
});
static IEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:iex|invoke-expression)\b").unwrap());
static MSHTA: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\bmshta(?:\.exe)?\b\s+["']?(?:https?://|javascript:|vbscript:)"#).unwrap()
});
static POWERSHELL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:powershell|pwsh)(?:\.exe)?\b(.*)").unwrap());
static PS_FLAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:^|\s)-([A-Za-z]+)").unwrap());
static SUBST_MARKER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\$\(|<\(|`").unwrap());
static CHMOD_EXEC: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bchmod\b[^;\r\n]*\+x\b").unwrap());

pub static HOME_PREFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:~|\$HOME|\$\{HOME\}|/home/[^/]+|/Users/[^/]+|/root)(?:/|$)").unwrap()
});
static CARGO_HOME_PREFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:\$CARGO_HOME|\$\{CARGO_HOME(?:(?::[-=?+]?|[-=?+])[^}]*)?\})/").unwrap()
});
static TOKEN_SPLIT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\s|;&()<>]+").unwrap());

static CREDENTIAL_FILES: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    [
        ".aws/credentials",
        ".netrc",
        ".kube/config",
        ".docker/config.json",
        ".git-credentials",
        ".pgpass",
        ".npmrc",
        ".pypirc",
        ".cargo/credentials.toml",
        ".cargo/credentials",
        ".config/gcloud/application_default_credentials.json",
        ".config/gcloud/credentials.db",
        ".azure/accesstokens.json",
        ".azure/msal_token_cache.json",
    ]
    .into_iter()
    .collect()
});

const CREDENTIAL_DIRS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".config/gcloud",
    ".azure",
];
const CREDENTIAL_ROOT_COMPONENTS: &[&str] = &[
    ".aws", ".ssh", ".gnupg", ".kube", ".docker", ".cargo", ".config", ".azure",
];
const SSH_NOT_SECRET: &[&str] = &[
    "known_hosts",
    "known_hosts2",
    "authorized_keys",
    "authorized_keys2",
    "config",
];
const DOTENV_TEMPLATES: &[&str] = &["example", "sample", "template", "dist", "defaults"];

fn is_tool_boundary_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '.' || c == '-'
}

fn has_tool_match(re: &Regex, text: &str, reject_scheme: bool) -> bool {
    for m in re.find_iter(text) {
        let before_ok = text[..m.start()]
            .chars()
            .next_back()
            .map(|c| !is_tool_boundary_char(c))
            .unwrap_or(true);
        if !before_ok {
            continue;
        }
        let tail = &text[m.end()..];
        let after_ok = tail
            .chars()
            .next()
            .map(|c| !is_tool_boundary_char(c))
            .unwrap_or(true);
        if !after_ok {
            continue;
        }
        if reject_scheme && tail.starts_with("://") {
            continue;
        }
        return true;
    }
    false
}

fn wrapper_takes_value(wrapper: &str, option: &str) -> bool {
    match wrapper {
        "sudo" => matches!(
            option,
            "-u" | "-g" | "-h" | "-p" | "-C" | "-D" | "-R" | "-T" | "--user" | "--group" | "--host"
        ),
        "doas" => matches!(option, "-u" | "-C"),
        "env" => matches!(
            option,
            "-u" | "--unset" | "-C" | "--chdir" | "-S" | "--split-string"
        ),
        "time" => matches!(option, "-o" | "--output" | "-f" | "--format"),
        _ => false,
    }
}

fn normalize_name(word: &str) -> String {
    let trimmed = word.trim_matches(|c| matches!(c, '"' | '\'' | '(' | ')' | '{' | '}'));
    let normalized = trimmed.replace('\\', "/");
    let base = normalized.rsplit('/').next().unwrap_or(&normalized);
    let lower = base.to_ascii_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
}

fn command_words(stage: &str) -> Vec<String> {
    let stripped = stage.trim().trim_start_matches('&');
    let words: Vec<String> = stripped
        .split_whitespace()
        .map(|w| {
            w.trim_matches(|c| matches!(c, '"' | '\'' | '(' | ')' | '{' | '}'))
                .to_string()
        })
        .collect();
    let mut index = 0;
    while index < words.len() {
        let word = &words[index];
        if ASSIGNMENT.is_match(word) {
            index += 1;
            continue;
        }
        let wrapper = normalize_name(word);
        if !WRAPPERS.contains(&wrapper.as_str()) {
            return words[index..].to_vec();
        }
        index += 1;
        while index < words.len() && words[index].starts_with('-') {
            let option = words[index].as_str();
            index += 1;
            if option == "--" {
                break;
            }
            if wrapper_takes_value(&wrapper, option) {
                index += 1;
            }
        }
    }
    Vec::new()
}

fn is_interpreter(word: &str) -> bool {
    let name = normalize_name(word);
    INTERPRETERS.contains(&name.as_str()) || PYTHON.is_match(&name)
}

fn reads_stdin_as_data(words: &[String]) -> bool {
    if words.is_empty() || !PYTHON.is_match(&normalize_name(&words[0])) {
        return false;
    }
    let Some(index) = words.iter().position(|w| w == "-m") else {
        return false;
    };
    let flags_before = &words[1..index];
    index + 1 < words.len()
        && words[index + 1] == "json.tool"
        && flags_before
            .iter()
            .all(|f| f.starts_with('-') && f != "-" && f != "-c")
}

fn is_source(text: &str) -> bool {
    has_tool_match(&FETCH_TOOL, text, false) || FETCH_DOTNET.is_match(text) || DECODE.is_match(text)
}

pub fn has_network_tool(text: &str) -> bool {
    has_tool_match(&NETWORK_CORE, text, true)
}

fn strip_json_reader(text: &str) -> String {
    let mut current = text.to_string();
    for re in [&*JSON_READER_DOUBLE_EXACT, &*JSON_READER_SINGLE_EXACT] {
        let mut out = String::with_capacity(current.len());
        let mut last = 0;
        for m in re.find_iter(&current) {
            let preceded_by_pipe = current[..m.start()].ends_with('|');
            let after_ok = match current[m.end()..].chars().next() {
                None => true,
                Some(c) => c.is_whitespace() || matches!(c, '|' | ';' | '&'),
            };
            if preceded_by_pipe && after_ok {
                out.push_str(&current[last..m.start()]);
                out.push_str(" python -m json.tool ");
                last = m.end();
            }
        }
        out.push_str(&current[last..]);
        current = out;
    }
    current
}

pub fn remote_execution(text: &str) -> bool {
    let rewritten = strip_json_reader(text);
    for region in SEPARATORS.split(&rewritten) {
        if IEX.is_match(region) && is_source(region) {
            return true;
        }
        if MSHTA.is_match(region) {
            return true;
        }
        if let Some(caps) = POWERSHELL.captures(region) {
            let tail = caps.get(1).map_or("", |m| m.as_str());
            for f in PS_FLAG.captures_iter(tail) {
                let (Some(m), Some(flag_m)) = (f.get(0), f.get(1)) else {
                    continue;
                };
                let after_ok = tail[m.end()..]
                    .chars()
                    .next()
                    .is_none_or(char::is_whitespace);
                if !after_ok {
                    continue;
                }
                let flag = flag_m.as_str().to_ascii_lowercase();
                if flag == "ec" || "encodedcommand".starts_with(&flag) {
                    return true;
                }
            }
        }

        let mut sourced = false;
        for stage in region.split('|') {
            let words = command_words(stage);
            if sourced
                && !words.is_empty()
                && is_interpreter(&words[0])
                && !reads_stdin_as_data(&words)
            {
                return true;
            }
            sourced |= is_source(stage);
        }

        for marker in SUBST_MARKER.find_iter(region) {
            let closing = if marker.as_str() == "`" { '`' } else { ')' };
            let Some(rel_end) = region[marker.end()..].find(closing) else {
                continue;
            };
            let inner = &region[marker.end()..marker.end() + rel_end];
            if !is_source(inner) {
                continue;
            }
            let words = command_words(&region[..marker.start()]);
            if words.is_empty() || !is_interpreter(&words[0]) {
                continue;
            }
            let name = normalize_name(&words[0]);
            let args: Vec<&str> = words[1..]
                .iter()
                .map(|s| s.as_str())
                .filter(|s| !s.is_empty())
                .collect();
            let code_flag = args.iter().any(|a| {
                matches!(
                    a.to_ascii_lowercase().as_str(),
                    "-c" | "-e" | "-r" | "-command"
                )
            });
            if matches!(
                name.as_str(),
                "eval" | "source" | "." | "iex" | "invoke-expression"
            ) || code_flag
                || args.is_empty()
            {
                return true;
            }
        }
    }
    false
}

pub fn download_then_execute(text: &str) -> bool {
    let mut downloaded = false;
    for region in SEPARATORS.split(text) {
        let words = command_words(region);
        if downloaded
            && !words.is_empty()
            && (is_interpreter(&words[0]) || CHMOD_EXEC.is_match(region))
        {
            return true;
        }
        let has_fetch = has_tool_match(&FETCH_TOOL, region, false) || FETCH_DOTNET.is_match(region);
        downloaded |= has_fetch && !STDOUT_GET.is_match(region);
    }
    false
}

fn matches_credential_suffix(suffix: &str) -> bool {
    if CREDENTIAL_FILES.contains(suffix)
        || CREDENTIAL_DIRS.contains(&suffix)
        || suffix.starts_with(".gnupg/")
    {
        return true;
    }
    if let Some((directory, fname)) = suffix.rsplit_once('/') {
        return directory == ".ssh" && !SSH_NOT_SECRET.contains(&fname) && !fname.ends_with(".pub");
    }
    false
}

pub fn is_credential_path(token: &str, include_dotenv: bool) -> bool {
    let raw = if let Some((_, after)) = token.split_once("=@") {
        after
    } else if let Some(after) = token.strip_prefix('@') {
        after
    } else {
        token
    };
    let unquoted = raw.replace(['"', '\''], "");
    let path = unquoted.as_str();
    let name = path.trim_end_matches('/').rsplit('/').next().unwrap_or("");
    if include_dotenv
        && (name == ".env"
            || (name.starts_with(".env.")
                && !DOTENV_TEMPLATES.contains(&name[5..].to_ascii_lowercase().as_str())))
    {
        return true;
    }
    if path.contains("://") {
        return false;
    }
    if let Some(m) = CARGO_HOME_PREFIX.find(path) {
        let sub = posix_normpath(&path[m.end()..])
            .trim_matches('/')
            .trim_end_matches('*')
            .trim_end_matches('/')
            .to_ascii_lowercase();
        return matches!(sub.as_str(), "credentials.toml" | "credentials");
    }
    let relative = if let Some(m) = HOME_PREFIX.find(path) {
        &path[m.end()..]
    } else {
        path
    };
    let normalized = posix_normpath(relative)
        .trim_matches('/')
        .trim_end_matches('*')
        .trim_end_matches('/')
        .to_ascii_lowercase();
    if matches_credential_suffix(&normalized) {
        return true;
    }
    let components: Vec<&str> = normalized.split('/').collect();
    for (idx, comp) in components.iter().enumerate() {
        if CREDENTIAL_ROOT_COMPONENTS.contains(comp) || CREDENTIAL_FILES.contains(comp) {
            let suffix = components[idx..].join("/");
            if matches_credential_suffix(&suffix) {
                return true;
            }
        }
    }
    false
}

fn candidate_paths(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut skip_next = false;
    for token in TOKEN_SPLIT.split(text) {
        let bare = token.trim_matches(|c| matches!(c, '"' | '\'' | '`'));
        if bare.is_empty() {
            continue;
        }
        if skip_next {
            skip_next = false;
            continue;
        }
        let lowered = bare.to_ascii_lowercase();
        if IDENTITY_FLAGS.contains(&lowered.as_str()) {
            skip_next = true;
            continue;
        }
        if lowered.starts_with("identityfile=")
            || lowered.starts_with("--key=")
            || lowered.starts_with("--cert=")
            || lowered.starts_with("--private-key=")
        {
            continue;
        }
        if lowered.starts_with("-i") && bare.len() > 2 && HOME_PREFIX.is_match(&bare[2..]) {
            continue;
        }
        out.push(bare.to_string());
    }
    out
}

pub fn credential_file_reference(text: &str, include_dotenv: bool) -> bool {
    candidate_paths(text)
        .iter()
        .any(|path| is_credential_path(path, include_dotenv))
}

pub fn credential_file_egress(text: &str) -> bool {
    has_network_tool(text) && credential_file_reference(text, true)
}
