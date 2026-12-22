//! Opt-in, local inspection of installed skills. This is post-install detection,
//! not authorization of an agent's first read or of a command.
mod bundle;
mod quarantine;

use crate::desktop::private_directory_fd;
use crate::fs_util::{
    atomic_write, flock_exclusive, fstatat_nofollow, home_dir, open_lock_file, open_root,
    posix_normpath,
};
use crate::json_util::parse_strict_json;
use crate::skill_feed::{self, digest_valid, Indicators, Snapshot};
use crate::skill_security::skill_policies;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io;
use std::os::fd::OwnedFd;
use std::path::{Component, Path, PathBuf};

const MAX_ROWS: usize = 512;
const MAX_PROJECTS: usize = 32;
const ROOTS: [&str; 4] = [
    ".agents/skills",
    ".claude/skills",
    ".codex/skills",
    ".cursor/skills",
];
const CACHE: &str = "text-checks-v1.json";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Finding {
    id: String,
    path: PathBuf,
    rule: String,
    reason: String,
    confirmed: bool,
    observed_at: i64,
}

#[derive(Serialize)]
struct Report {
    schema: &'static str,
    checked_at: i64,
    checked: usize,
    incomplete: bool,
    incomplete_paths: BTreeSet<PathBuf>,
    hash_only: usize,
    feed_revision: u64,
    feed_published_at: i64,
    stale: bool,
    findings: Vec<Finding>,
    quarantined: Vec<quarantine::Held>,
}

impl Report {
    // Report representative roots, never untrusted file names or snippets
    // from inside a skill. A very large tree must not flood the UI.
    fn gap(&mut self, path: &Path) {
        self.incomplete = true;
        if self.incomplete_paths.len() < 8 && valid_path(path) {
            self.incomplete_paths.insert(path.to_owned());
        }
    }
}

fn valid_path(path: &Path) -> bool {
    path.is_absolute()
        && path.parent().is_some()
        && !path.components().any(|c| matches!(c, Component::ParentDir))
        && path.to_str().is_some_and(|s| {
            s.len() <= 1024
                && !s.chars().any(|c| {
                    c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
                })
        })
}

fn roots(scopes: &[PathBuf]) -> Vec<PathBuf> {
    scopes
        .iter()
        .flat_map(|s| ROOTS.map(|r| s.join(r)))
        .collect()
}

// Treat lock metadata as a hint only. In particular, ignore paths, commands
// and checksums in a lock file. Never use it to select an inspection root.
fn reported_sources(
    scope: &Path,
    global: bool,
    rules: &Indicators,
) -> io::Result<BTreeSet<String>> {
    let (parent, name) = if global {
        (scope.join(".agents"), ".skill-lock.json")
    } else {
        (scope.to_owned(), "skills-lock.json")
    };
    let data = bundle::read_file(open_root(&parent)?, name, 2 << 20)?;
    let lock = parse_strict_json(&data).map_err(|_| io::ErrorKind::InvalidData)?;
    let skills = lock
        .get("skills")
        .and_then(Value::as_object)
        .ok_or(io::ErrorKind::InvalidData)?;
    Ok(skills
        .iter()
        .filter(|(_, item)| {
            ["source", "sourceUrl"].iter().any(|key| {
                item.get(key)
                    .and_then(Value::as_str)
                    .is_some_and(|value| rules.matches_source(value))
            })
        })
        .map(|(name, _)| name.clone())
        .collect())
}

// A normal agent link into the shared store is already checked via its real
// directory. Do not traverse arbitrary links supplied in a repository.
fn shared_link(dir: &OwnedFd, root: &Path, name: &str, scope: &Path) -> bool {
    let Ok(target) = rustix::fs::readlinkat(dir, name, Vec::new()) else {
        return false;
    };
    let Ok(target) = target.to_str() else {
        return false;
    };
    let full = root.join(target);
    let shared = scope.join(ROOTS[0]);
    root != shared
        && full
            .to_str()
            .is_some_and(|p| Path::new(&posix_normpath(p)) == shared.join(name))
}

fn evidence(bundle: &bundle::Bundle, reported: bool) -> Option<(String, String)> {
    if bundle.confirmed {
        return Some((
            "skill-known-malware".into(),
            "A file in this skill exactly matches a confirmed malicious file.".into(),
        ));
    }
    if reported {
        return Some(("skill-reported-source".into(), "The lockfile names a source linked to malicious skills. Check the installed copy before use.".into()));
    }
    skill_policies()
        .into_iter()
        .rev()
        .find(|p| bundle.rules.contains(&p.id))
        .map(|p| (p.id, p.description))
}

enum Action<'a> {
    Scan,
    Protect,
    Quarantine(&'a str),
}

fn scan(
    state: &Path,
    state_fd: &OwnedFd,
    vault: &OwnedFd,
    scopes: &[PathBuf],
    feed: &Snapshot,
    action: Action<'_>,
) -> Result<Report, String> {
    let cached = bundle::read_file(state_fd, CACHE, 2 << 20).ok();
    let cache = cached
        .as_ref()
        .filter(|_| !matches!(action, Action::Quarantine(_)))
        .and_then(|data| serde_json::from_slice(data).ok())
        .unwrap_or_default();
    let mut scanner = bundle::Scanner::new(&feed.rules, cache);
    let mut vault_incomplete = false;
    let quarantined = quarantine::list(vault, &mut vault_incomplete);
    let mut report = Report {
        schema: "boxcop.skill-protection.v1",
        checked_at: Utc::now().timestamp(),
        checked: 0,
        incomplete: vault_incomplete,
        incomplete_paths: BTreeSet::new(),
        hash_only: 0,
        feed_revision: feed.rules.revision,
        feed_published_at: feed.issued_at,
        stale: feed.stale(),
        findings: Vec::new(),
        quarantined,
    };
    if vault_incomplete {
        report.gap(&state.join("quarantine"));
    }
    let mut manual_done = false;
    let mut remaining = 4096;
    'scopes: for (index, scope) in scopes.iter().enumerate() {
        if open_root(scope).is_err() {
            report.gap(scope);
            continue;
        }
        let reported = match reported_sources(scope, index == 0, &feed.rules) {
            Ok(names) => names,
            Err(err) => {
                if err.kind() != io::ErrorKind::NotFound {
                    report.gap(&scope.join(if index == 0 {
                        ".agents/.skill-lock.json"
                    } else {
                        "skills-lock.json"
                    }));
                }
                BTreeSet::new()
            }
        };
        for subdir in ROOTS {
            let root = scope.join(subdir);
            let dir = match open_root(&root) {
                Ok(fd) => fd,
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => {
                    report.gap(&root);
                    continue;
                }
            };
            let mut partial = false;
            let names = bundle::names(&dir, &mut remaining, &mut partial);
            if partial {
                report.gap(&root);
            }
            for name in names {
                if report.checked >= MAX_ROWS || scanner.remaining == 0 {
                    report.gap(&root);
                    break 'scopes;
                }
                let path = root.join(&name);
                if !valid_path(&path) {
                    report.gap(&root);
                    continue;
                }
                let Ok(info) = fstatat_nofollow(&dir, &name) else {
                    report.gap(&path);
                    continue;
                };
                if info.is_symlink() {
                    if !shared_link(&dir, &root, &name, scope) {
                        report.gap(&path);
                    }
                    continue;
                }
                if !info.is_dir() {
                    continue;
                }
                let bundle = match scanner.inspect(&dir, &path, &name) {
                    Ok(bundle) => bundle,
                    Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                    Err(_) => {
                        report.gap(&path);
                        continue;
                    }
                };
                report.checked += 1;
                if bundle.incomplete {
                    report.gap(&path);
                }
                let Some((rule, reason)) = evidence(&bundle, reported.contains(&name)) else {
                    continue;
                };
                let item = Finding {
                    id: bundle.id(),
                    path,
                    rule,
                    reason,
                    confirmed: bundle.confirmed,
                    observed_at: report.checked_at,
                };
                let should_hold = match action {
                    Action::Scan => false,
                    Action::Protect => item.confirmed,
                    Action::Quarantine(id) => item.id == id,
                };
                if should_hold {
                    // Never move an item we could not display for recovery.
                    if !vault_incomplete && report.quarantined.len() < MAX_ROWS {
                        if let Ok(held) =
                            quarantine::hold(vault, &dir, &name, &item, &bundle, &feed.rules)
                        {
                            report.quarantined.push(held);
                            manual_done = true;
                            continue;
                        }
                    }
                    report.gap(&item.path);
                }
                report.findings.push(item);
            }
        }
    }
    if matches!(action, Action::Quarantine(_)) && !manual_done {
        return Err("Skill changed, could not be moved, or is no longer flagged".into());
    }
    report.hash_only = scanner.hash_only;
    report
        .quarantined
        .sort_by_key(|h| std::cmp::Reverse(h.item.observed_at));
    if let Ok(data) = serde_json::to_vec(&scanner.cache) {
        if data.len() <= 2 << 20 && cached.as_ref() != Some(&data) {
            let _ = atomic_write(&state.join(CACHE), &data);
        }
    }
    Ok(report)
}

// No action accepts a skill path. Selection is by a re-derived finding ID
// or an opaque quarantine receipt in the private store.
fn run(args: &[String]) -> Result<Value, String> {
    let [action, flag, data, rest @ ..] = args else {
        return Err("Invalid arguments".into());
    };
    if flag != "--data-dir" || !valid_path(Path::new(data)) {
        return Err("Invalid data directory".into());
    }
    let (id, opts) = match rest {
        [id, opts @ ..] if digest_valid(id) => (Some(id.as_str()), opts),
        _ => (None, rest),
    };
    let mut scopes = vec![home_dir()];
    if !valid_path(&scopes[0]) || opts.len() > MAX_PROJECTS * 2 {
        return Err("Invalid roots".into());
    }
    for pair in opts.chunks(2) {
        let [flag, project] = pair else {
            return Err("Invalid project".into());
        };
        let path = PathBuf::from(project);
        if flag != "--project" || !valid_path(&path) {
            return Err("Invalid project".into());
        }
        if !scopes.contains(&path) {
            scopes.push(path);
        }
    }
    let state = Path::new(data).join("skill-protection");
    let state_fd = private_directory_fd(state.to_str().ok_or("Invalid directory")?)?;
    if action == "refresh" && rest.is_empty() {
        return Ok(json!({"changed": skill_feed::refresh(&state)?}));
    }
    let lock = open_lock_file(&state.join("scan.lock")).map_err(|e| e.to_string())?;
    flock_exclusive(&lock, true).map_err(|e| e.to_string())?;
    let vault = private_directory_fd(
        state
            .join("quarantine")
            .to_str()
            .ok_or("Invalid directory")?,
    )?;
    let snapshot = skill_feed::current(&state);
    let operation = match (action.as_str(), id) {
        ("scan", None) => Action::Scan,
        ("protect", None) => Action::Protect,
        ("quarantine", Some(id)) => Action::Quarantine(id),
        ("held", None) => {
            let mut incomplete = false;
            let items = quarantine::list(&vault, &mut incomplete);
            return Ok(json!({"quarantined":items,"incomplete":incomplete}));
        }
        ("restore", Some(id)) => {
            quarantine::restore(&vault, id, &roots(&scopes), &snapshot.rules)
                .map_err(|e| e.to_string())?;
            return Ok(json!({"restored":true}));
        }
        _ => return Err("Invalid operation".into()),
    };
    serde_json::to_value(scan(
        &state, &state_fd, &vault, &scopes, &snapshot, operation,
    )?)
    .map_err(|e| e.to_string())
}

pub fn main(args: &[String]) -> i32 {
    match run(args) {
        Ok(result) => {
            println!("{result}");
            0
        }
        Err(_) => {
            eprintln!("Skill protection could not complete this operation.");
            1
        }
    }
}

#[cfg(test)]
mod tests;
