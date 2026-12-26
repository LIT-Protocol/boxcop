//! Opt-in, local inspection of installed skills. This is post-install detection,
//! not authorization of an agent's first read or of a command.
mod bundle;
mod quarantine;

use crate::desktop::private_directory_fd;
use crate::fs_util::{
    atomic_write, flock_exclusive, fstatat_nofollow, home_dir, open_lock_file, open_root,
};
use crate::json_util::parse_strict_json;
use crate::skill_feed::{self, digest_valid, Indicators, Snapshot};
use crate::skill_security::review_policies;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io;
use std::os::fd::OwnedFd;
use std::path::{Component, Path, PathBuf};
use std::rc::Rc;
use std::sync::LazyLock;

// Bound UI/receipt sizes independently of how many skills we can check.
const MAX_ROWS: usize = 512;
const MAX_SKILLS: usize = 4096;
const ROOT_ENTRIES: usize = 8192;
const MAX_PROJECTS: usize = 32;
const ROOTS: [&str; 4] = [
    ".agents/skills",
    ".claude/skills",
    ".codex/skills",
    ".cursor/skills",
];
const CACHE: &str = "text-checks-v2.json";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Finding {
    id: String,
    path: PathBuf,
    rule: String,
    reason: String,
    confirmed: bool,
    #[serde(default)]
    unlisted: bool,
    observed_at: i64,
}

#[derive(Serialize)]
struct Report {
    schema: &'static str,
    checked_at: i64,
    checked: usize,
    incomplete: bool,
    needs_attention: bool,
    incomplete_paths: BTreeSet<PathBuf>,
    unmatched_locks: Vec<PathBuf>,
    hash_only: usize,
    deferred: usize,
    omitted_findings: usize,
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

    fn access_error(&mut self, path: &Path, error: &io::Error) {
        self.gap(path);
        // Absent projects and unsupported layouts are informational. An
        // unexpected I/O or permission error needs the user's attention.
        self.needs_attention |= !matches!(
            error.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory | io::ErrorKind::InvalidData
        ) && error.raw_os_error() != Some(nix::libc::ELOOP);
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

// The skills CLI records a display name in the lock but sanitizes it for
// installation (vercel-labs/skills, src/skills/sanitize.ts). Use this only
// for comparison with discovered names, never as a filesystem path.
fn lock_name(name: &str) -> String {
    static SEPARATOR: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new("[^a-z0-9._]+").unwrap());
    let lower = name.to_lowercase();
    let sanitized = SEPARATOR.replace_all(&lower, "-");
    let trimmed = sanitized.trim_matches(['.', '-']);
    if trimmed.bytes().any(|c| c.is_ascii_alphanumeric()) {
        trimmed[..trimmed.len().min(255)].to_owned()
    } else {
        lower
    }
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
        .map(|(name, _)| lock_name(name))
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
    let shared = scope.join(ROOTS[0]);
    root != shared
        && (Path::new(target) == shared.join(name)
            || Path::new(target) == Path::new("../../.agents/skills").join(name))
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
    review_policies()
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

struct Candidate {
    parent: Rc<OwnedFd>,
    path: PathBuf,
    name: String,
    reported: bool,
    rank: usize,
}

// Discover only direct, real skill directories. Keep the parent descriptors
// pinned for inspection and moves, never a file descriptor per skill.
fn discover(scopes: &[PathBuf], rules: &Indicators, report: &mut Report) -> Vec<Candidate> {
    let mut remaining = ROOT_ENTRIES;
    let mut candidates = Vec::new();
    for (index, scope) in scopes.iter().enumerate() {
        if let Err(err) = open_root(scope) {
            report.access_error(scope, &err);
            continue;
        }
        let lock_path = scope.join(if index == 0 {
            ".agents/.skill-lock.json"
        } else {
            "skills-lock.json"
        });
        let reported = match reported_sources(scope, index == 0, rules) {
            Ok(names) => names,
            Err(err) => {
                if err.kind() != io::ErrorKind::NotFound {
                    report.access_error(&lock_path, &err);
                }
                BTreeSet::new()
            }
        };
        let mut unmatched = reported.clone();
        for (agent, subdir) in ROOTS.iter().enumerate() {
            let root = scope.join(subdir);
            for held in &report.quarantined {
                let path = &held.item.path;
                if path.parent() == Some(&root) {
                    if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
                        unmatched.remove(&lock_name(name));
                    }
                }
            }
            let dir = match open_root(&root) {
                Ok(fd) => Rc::new(fd),
                Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                Err(err) => {
                    report.access_error(&root, &err);
                    continue;
                }
            };
            let mut partial = false;
            // Leave discovery slots even for the last configured root. A
            // directory full of unrelated entries must not hide a project.
            let later = (scopes.len() - index) * ROOTS.len() - agent - 1;
            let allowance = remaining.saturating_sub(later * 32);
            let mut slots = allowance;
            let names = bundle::names(&*dir, &mut slots, &mut partial);
            remaining -= allowance - slots;
            if partial {
                report.gap(&root);
            }
            let mut rank = 0;
            for name in names {
                let path = root.join(&name);
                if !valid_path(&path) {
                    report.gap(&root);
                    continue;
                }
                let info = match fstatat_nofollow(&*dir, &name) {
                    Ok(info) => info,
                    Err(err) => {
                        report.access_error(&path, &err);
                        continue;
                    }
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

                match bundle::skill_directory(&dir, &name) {
                    Ok(_) => {}
                    Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
                    Err(err) => {
                        report.access_error(&path, &err);
                        continue;
                    }
                }
                let key = lock_name(&name);
                unmatched.remove(&key);
                candidates.push(Candidate {
                    parent: Rc::clone(&dir),
                    path,
                    name,
                    reported: reported.contains(&key),
                    rank,
                });
                rank += 1;
            }
        }
        if !unmatched.is_empty() {
            report.unmatched_locks.push(lock_path);
        }
    }
    // Take one skill per root before returning for a second. Keep ties in
    // configured order so a normal pass and a user action see the same work.
    candidates.sort_by_key(|candidate| candidate.rank);
    if candidates.len() > MAX_SKILLS {
        for skipped in candidates.drain(MAX_SKILLS..) {
            report.gap(&skipped.path);
        }
    }
    candidates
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
        needs_attention: vault_incomplete,
        incomplete_paths: BTreeSet::new(),
        unmatched_locks: Vec::new(),
        hash_only: 0,
        deferred: 0,
        omitted_findings: 0,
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
    let candidates = discover(scopes, &feed.rules, &mut report);
    let count = candidates.len();
    for (index, candidate) in candidates.into_iter().enumerate() {
        let Candidate {
            parent,
            path,
            name,
            reported,
            ..
        } = candidate;
        let dir = &*parent;
        let bundle = match scanner.inspect_shared(dir, &path, &name, count - index) {
            Ok(bundle) => bundle,
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                report.access_error(&path, &err);
                continue;
            }
        };
        report.checked += 1;
        if bundle.incomplete {
            report.gap(&path);
        }
        report.needs_attention |= bundle.access_error;
        // A manual action must not depend on cached evidence or the
        // remaining text budget of unrelated skills. Recheck just the
        // selected bundle uncached before deciding if it is flagged.
        let selected = matches!(action, Action::Quarantine(id) if bundle.id() == id);
        let bundle = if selected {
            bundle
                .recheck_selection(dir, &path, &name, &feed.rules)
                .map_err(|_| "Skill changed or could not be verified")?
        } else {
            bundle
        };
        let Some((rule, reason)) = evidence(&bundle, reported) else {
            continue;
        };
        let item = Finding {
            id: bundle.id(),
            path,
            rule,
            reason,
            confirmed: bundle.confirmed,
            unlisted: bundle.unlisted,
            observed_at: report.checked_at,
        };
        let should_hold = match action {
            Action::Scan => false,
            Action::Protect => item.confirmed,
            Action::Quarantine(_) => selected,
        };
        if should_hold {
            // Never move an item we could not display for recovery.
            if !vault_incomplete && report.quarantined.len() < MAX_ROWS {
                if let Ok(held) = quarantine::hold(
                    vault,
                    dir,
                    &name,
                    &item,
                    &bundle,
                    &feed.rules,
                    matches!(action, Action::Protect),
                ) {
                    report.quarantined.push(held);
                    manual_done = true;
                    continue;
                }
            }
            report.gap(&item.path);
            report.needs_attention = true;
        }
        report.findings.push(item);
    }
    // Display limits must never decide how far the scan gets. Keep confirmed
    // matches first and report any overflow separately from coverage gaps.
    if report.findings.len() > MAX_ROWS {
        report.findings.sort_by_key(|item| !item.confirmed);
        report.omitted_findings = report.findings.len() - MAX_ROWS;
        report.findings.truncate(MAX_ROWS);
    }
    if matches!(action, Action::Quarantine(_)) && !manual_done {
        return Err("Skill changed, could not be moved, or is no longer flagged".into());
    }
    report.hash_only = scanner.hash_only;
    report.deferred = scanner.deferred;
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
    let (allow_confirmed, opts) = match opts {
        [flag, rest @ ..] if action == "restore" && flag == "--allow-confirmed" => (true, rest),
        _ => (false, opts),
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
            use quarantine::RestoreError;
            return match quarantine::restore(
                &vault,
                id,
                &roots(&scopes),
                &snapshot.rules,
                allow_confirmed,
            ) {
                Ok(()) => Ok(json!({"restored":true})),
                Err(RestoreError::Changed) => Ok(json!({"restored":false, "reason":"changed"})),
                Err(RestoreError::Confirmed) => Ok(json!({"restored":false, "reason":"confirmed"})),
                Err(RestoreError::Io(err)) => Err(err.to_string()),
            };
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
            i32::from(result.get("restored") == Some(&Value::Bool(false)))
        }
        Err(_) => {
            eprintln!("Skill protection could not complete this operation.");
            1
        }
    }
}

#[cfg(test)]
mod tests;
