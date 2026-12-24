//! Run one command contained: `--contain [--allow-host H]... [--allow-write DIR]... -- <command> [args...]`.

use crate::event_log::EventLog;
use crate::fs_util::{home_dir, private_directory, random_hex};
use crate::package_scripts::{
    append_device_write_allows, cargo_home_files, collect_all_ancestors, collect_pinned_ancestors,
    constant_time_eq, contained_npmrc, initiator, is_inside_project_metadata, is_safe_write_root,
    is_secret_env, is_valid_host, npm_config_files, realpath_best_effort, resolve_address,
    resolve_existing_or_ancestor, sandbox_available, sb_quote, state_directory, with_resolved,
    ProxyDecision, ProxyGuard, ProxyServer, CARGO_CFG_PARAMS, CARGO_CRED_PARAMS, CLONE_DENY_PARAMS,
    CONTAINMENT_LOG, ESCAPE_DENIALS, NPM_CONFIG_PARAMS, PINNED_ANCESTOR_PARAMS, SANDBOX,
};
use rustix::process::{kill_process, Pid, Signal};
use serde_json::{Map, Value};
use signal_hook::consts::signal::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::flag::register_conditional_default;
use signal_hook::iterator::{Handle as SignalHandle, Signals};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::thread::JoinHandle;
use tempfile::Builder;

pub const UNAVAILABLE: i32 = 126;

pub const WRITE_DENIED_FILES: &[&str] = &[
    ".npmrc",
    ".yarnrc",
    ".yarnrc.yml",
    ".gitconfig",
    ".cargo/config.toml",
    ".cargo/config",
    ".zshenv",
    ".zshrc",
    ".zprofile",
    ".zlogin",
    ".zlogout",
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".profile",
    ".claude.json",
];

pub const WRITE_DENIED_FOLDERS: &[&str] = &[
    "Library/LaunchAgents",
    ".config/fish",
    ".config/git",
    ".claude",
    ".codex",
    ".cursor",
    ".gemini",
    ".config/opencode",
    ".ssh",
];

/// `~/.npmrc` holds registry tokens. A contained process gets a token-free copy of its
/// routing lines instead (see `package_scripts::contained_npmrc`).
pub const READ_DENIED_FILES: &[&str] = &[
    ".npmrc",
    ".netrc",
    ".git-credentials",
    ".pypirc",
    ".docker/config.json",
    ".cargo/credentials.toml",
    ".cargo/credentials",
];

pub const READ_DENIED_FOLDERS: &[&str] = &[
    ".ssh",
    ".aws",
    ".gnupg",
    ".config/gcloud",
    ".azure",
    ".kube",
    ".config/gh",
    "Library/Keychains",
];

pub fn run_profile(home: &Path, state: &Path, port: u16) -> String {
    run_profile_with_writes(home, state, port, &[])
}

pub fn run_profile_with_writes(
    home: &Path,
    state: &Path,
    port: u16,
    allow_writes: &[PathBuf],
) -> String {
    run_profile_with(home, state, port, allow_writes, &[])
}

/// `deny_reads` are further files (npm configuration or custom `CARGO_HOME` credentials)
/// no contained command may read or move/modify.
pub fn run_profile_with(
    home: &Path,
    state: &Path,
    port: u16,
    allow_writes: &[PathBuf],
    deny_reads: &[PathBuf],
) -> String {
    run_profile_with_denies(home, state, port, allow_writes, deny_reads, &[])
}

/// Like `run_profile_with`, plus `deny_writes` for extra configuration files (such as
/// custom `CARGO_HOME/config.toml`) that must remain unwritable even inside allowed roots.
pub fn run_profile_with_denies(
    home: &Path,
    state: &Path,
    port: u16,
    allow_writes: &[PathBuf],
    deny_reads: &[PathBuf],
    deny_writes: &[PathBuf],
) -> String {
    let home_real = realpath_best_effort(home);
    let home_real_path = Path::new(&home_real);
    let state_real = realpath_best_effort(state);
    let pkg_dir = Path::new(&state_real)
        .parent()
        .map(|p| p.join("package-protection").to_string_lossy().into_owned())
        .unwrap_or_else(|| "package-protection".to_string());

    let mut lines = vec![
        "(version 1)".to_string(),
        "(allow default)".to_string(),
        "(deny network*)".to_string(),
        format!("(allow network-outbound (remote ip \"localhost:{port}\"))"),
        ESCAPE_DENIALS.to_string(),
        "(deny file-write*)".to_string(),
    ];
    append_device_write_allows(&mut lines);
    let mut allowed: BTreeSet<String> = BTreeSet::new();
    for raw in allow_writes {
        if let Some(resolved) = resolve_existing_or_ancestor(raw) {
            if is_safe_write_root(&resolved, home_real_path) {
                allowed.insert(resolved.to_string_lossy().into_owned());
            }
        }
    }
    if !allowed.is_empty() {
        lines.push("(allow file-write*".to_string());
        for path in &allowed {
            lines.push(format!("  (subpath {})", sb_quote(path)));
        }
        lines.push(")".to_string());
    }
    let mut denied_file_writes: BTreeSet<String> = BTreeSet::new();
    let mut denied_folder_writes: BTreeSet<String> = BTreeSet::new();
    let mut extra_read_denies: BTreeSet<String> = BTreeSet::new();

    for name in WRITE_DENIED_FILES.iter().chain(READ_DENIED_FILES.iter()) {
        for path in with_resolved(format!("{home_real}/{name}")) {
            denied_file_writes.insert(path);
        }
    }
    for name in WRITE_DENIED_FOLDERS
        .iter()
        .chain(READ_DENIED_FOLDERS.iter())
    {
        for path in with_resolved(format!("{home_real}/{name}")) {
            denied_folder_writes.insert(path);
        }
    }
    for folder in [state_real, pkg_dir] {
        for path in with_resolved(folder) {
            denied_folder_writes.insert(path);
        }
    }
    for path in deny_writes {
        for resolved in with_resolved(path.to_string_lossy().into_owned()) {
            denied_file_writes.insert(resolved);
        }
    }
    for path in deny_reads {
        for resolved in with_resolved(path.to_string_lossy().into_owned()) {
            extra_read_denies.insert(resolved.clone());
            // Keep read-denied files unwritable/unmovable inside allowed roots so a
            // contained process cannot rename a credential out from under its read rule.
            denied_file_writes.insert(resolved);
        }
    }

    let allowed_paths: Vec<&Path> = allowed.iter().map(Path::new).collect();
    let all_denied_targets: Vec<String> = denied_file_writes
        .iter()
        .chain(denied_folder_writes.iter())
        .cloned()
        .collect();
    let pinned_ancestors = collect_pinned_ancestors(&allowed_paths, &all_denied_targets);

    lines.push("(deny file-write*".to_string());
    for path in &denied_file_writes {
        lines.push(format!("  (literal {})", sb_quote(path)));
    }
    for path in &denied_folder_writes {
        lines.push(format!("  (subpath {})", sb_quote(path)));
    }
    lines.push(")".to_string());
    // Prevent renaming an ancestor directory inside an allowed root to move a symlinked
    // denied target (such as a dotfiles repo or Cargo home) out from under its literal deny rule.
    if !pinned_ancestors.is_empty() {
        lines.push("(deny file-write-unlink file-write-create".to_string());
        for anc in pinned_ancestors {
            lines.push(format!("  (literal {})", sb_quote(&anc)));
        }
        lines.push(")".to_string());
    }
    lines.push(read_denials(&home_real));
    if !extra_read_denies.is_empty() {
        lines.push("(deny file-read*".to_string());
        for path in &extra_read_denies {
            lines.push(format!("  (literal {})", sb_quote(path)));
        }
        lines.push(")".to_string());
        let extra_list: Vec<String> = extra_read_denies.iter().cloned().collect();
        let extra_clone_ancestors = collect_all_ancestors(&extra_list);
        lines.push("(deny file-clone".to_string());
        for path in &extra_read_denies {
            lines.push(format!("  (literal {})", sb_quote(path)));
        }
        for anc in extra_clone_ancestors {
            lines.push(format!("  (literal {})", sb_quote(&anc)));
        }
        lines.push(")".to_string());
    }
    lines.push(String::new());
    lines.join("\n")
}

/// The credential read and directory-clone denials shared by `--contain` and the
/// install-script profile. Denying `file-clone` on every ancestor directory of each
/// read-denied target stops `clonefile(2)` on `~/.cargo`, `~/.docker`, `~/.config`,
/// or `$HOME` from copying credentials to a new path outside literal read rules.
pub fn read_denials(home_real: &str) -> String {
    let mut denied_files: BTreeSet<String> = BTreeSet::new();
    let mut denied_folders: BTreeSet<String> = BTreeSet::new();
    for name in READ_DENIED_FILES {
        for path in with_resolved(format!("{home_real}/{name}")) {
            denied_files.insert(path);
        }
    }
    for name in READ_DENIED_FOLDERS {
        for path in with_resolved(format!("{home_real}/{name}")) {
            denied_folders.insert(path);
        }
    }
    let all_targets: Vec<String> = denied_files
        .iter()
        .chain(denied_folders.iter())
        .cloned()
        .collect();
    let clone_ancestors = collect_all_ancestors(&all_targets);

    let mut lines = vec!["(deny file-read*".to_string()];
    for path in &denied_files {
        lines.push(format!("  (literal {})", sb_quote(path)));
    }
    for path in &denied_folders {
        lines.push(format!("  (subpath {})", sb_quote(path)));
    }
    lines.push(")".to_string());
    lines.push("(deny file-clone".to_string());
    for path in &denied_files {
        lines.push(format!("  (literal {})", sb_quote(path)));
    }
    for path in &denied_folders {
        lines.push(format!("  (subpath {})", sb_quote(path)));
    }
    for anc in &clone_ancestors {
        lines.push(format!("  (literal {})", sb_quote(anc)));
    }
    lines.push(")".to_string());
    lines.join("\n")
}

const NPMRC_LIMIT: u64 = 1024 * 1024;

fn is_npm_userconfig(name: &OsStr) -> bool {
    name.to_str()
        .is_some_and(|n| n.eq_ignore_ascii_case("npm_config_userconfig"))
}

/// The npm user configuration a contained process would have read. npm reads the
/// variable's name in any letter case.
fn npm_userconfig(env: &[(OsString, OsString)], home: &Path) -> PathBuf {
    env.iter()
        .find(|(name, value)| is_npm_userconfig(name) && !value.is_empty())
        .map(|(_, value)| PathBuf::from(value))
        .unwrap_or_else(|| home.join(".npmrc"))
}

/// The token-free copy of the npm user configuration (see `contained_npmrc`). A missing
/// file, or one that is not a regular file, gives an empty copy. A file that cannot be
/// read in full is an error: a partial copy could lose the registry routing.
fn npmrc_copy(env: &[(OsString, OsString)], home: &Path) -> Result<String, String> {
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    const FAILED: &str = "the npm configuration could not be read in full";
    // Opening a FIFO with no writer would block forever, so it is opened without
    // blocking and only read once the open file is known to be a regular one.
    let opened = fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
        .open(npm_userconfig(env, home));
    let file = match opened {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(String::new()),
        Err(_) => return Err(FAILED.into()),
    };
    if !file.metadata().map_err(|_| FAILED)?.is_file() {
        return Ok(String::new());
    }
    let mut bytes = Vec::new();
    file.take(NPMRC_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| FAILED)?;
    if bytes.len() as u64 > NPMRC_LIMIT {
        return Err(FAILED.into());
    }
    Ok(contained_npmrc(&String::from_utf8_lossy(&bytes)))
}

/// `--script-env [--npmrc-out FILE] [--npm-config-params] -- COMMAND [ARGUMENTS...]`:
/// replace this process with the command, without the secrets in the environment. With
/// `--npmrc-out`, the token-free copy of the npm user configuration is written there
/// first and npm is pointed at it. With `--npm-config-params`, the command is
/// `sandbox-exec` and gets one `-D NPM_CONFIG_<n>=FILE` for each other npm configuration
/// file in use, which its profile makes unreadable. The install-script wrapper runs every
/// contained script through this. Nothing is run when any step fails.
pub fn script_env_main(arguments: &[OsString]) -> i32 {
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::os::unix::process::CommandExt as _;
    const USAGE: &str =
        "Usage: --script-env [--npmrc-out FILE] [--npm-config-params] -- COMMAND [ARGUMENTS...]";
    let refuse = |why: &str| {
        eprintln!("BoxCop install-script protection: {why}, so the script was not run.");
        UNAVAILABLE
    };
    let mut npmrc_out: Option<PathBuf> = None;
    let mut config_params = false;
    let mut rest = arguments;
    let command = loop {
        match rest {
            [flag, file, tail @ ..] if flag == "--npmrc-out" && npmrc_out.is_none() => {
                npmrc_out = Some(PathBuf::from(file));
                rest = tail;
            }
            [flag, tail @ ..] if flag == "--npm-config-params" && !config_params => {
                config_params = true;
                rest = tail;
            }
            [dashes, command @ ..] if dashes == "--" && !command.is_empty() => break command,
            _ => {
                eprintln!("{USAGE}");
                return 2;
            }
        }
    };
    let original: Vec<(OsString, OsString)> = std::env::vars_os().collect();
    let mut env: Vec<(OsString, OsString)> = original
        .iter()
        .filter(|(name, value)| !is_secret_env(&name.to_string_lossy(), &value.to_string_lossy()))
        .cloned()
        .collect();
    let mut inserted: Vec<OsString> = Vec::new();
    if config_params {
        let cwd = std::env::current_dir().ok();
        let home = home_dir();
        let home_real = realpath_best_effort(&home);
        let files = npm_config_files(&original, cwd.as_deref(), false);
        if files.len() > NPM_CONFIG_PARAMS {
            return refuse(&format!(
                "there are more npm configuration paths than can be protected ({} > {NPM_CONFIG_PARAMS})",
                files.len()
            ));
        }
        for index in 0..NPM_CONFIG_PARAMS {
            let mut value = OsString::from(format!("NPM_CONFIG_{index}="));
            if let Some(file) = files.get(index) {
                value.push(file);
            }
            inserted.push("-D".into());
            inserted.push(value);
        }
        let (cargo_creds, cargo_cfgs) = cargo_home_files(&original, cwd.as_deref(), Some(&home));
        if cargo_creds.len() > CARGO_CRED_PARAMS {
            return refuse(&format!(
                "there are more Cargo credential paths than can be protected ({} > {CARGO_CRED_PARAMS})",
                cargo_creds.len()
            ));
        }
        if cargo_cfgs.len() > CARGO_CFG_PARAMS {
            return refuse(&format!(
                "there are more Cargo configuration paths than can be protected ({} > {CARGO_CFG_PARAMS})",
                cargo_cfgs.len()
            ));
        }
        for index in 0..CARGO_CRED_PARAMS {
            let mut value = OsString::from(format!("CARGO_CRED_{index}="));
            if let Some(file) = cargo_creds.get(index) {
                value.push(file);
            }
            inserted.push("-D".into());
            inserted.push(value);
        }
        for index in 0..CARGO_CFG_PARAMS {
            let mut value = OsString::from(format!("CARGO_CFG_{index}="));
            if let Some(file) = cargo_cfgs.get(index) {
                value.push(file);
            }
            inserted.push("-D".into());
            inserted.push(value);
        }
        // Deny `file-clone` on every ancestor of dynamic read-denied paths (`NPM_CONFIG_*`
        // and `CARGO_CRED_*`) so cloning a custom/linked Cargo home or project folder
        // cannot copy credentials to an unprotected path (`/` is always statically denied).
        let dynamic_read_strings: Vec<String> = files
            .iter()
            .chain(cargo_creds.iter())
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        let clone_ancestors: Vec<String> = collect_all_ancestors(&dynamic_read_strings)
            .into_iter()
            .filter(|anc| anc != "/")
            .collect();
        if clone_ancestors.len() > CLONE_DENY_PARAMS {
            return refuse(&format!(
                "there are more credential ancestor folders than can be clone-denied ({} > {CLONE_DENY_PARAMS})",
                clone_ancestors.len()
            ));
        }
        for index in 0..CLONE_DENY_PARAMS {
            let mut value = OsString::from(format!("CLONE_DENY_{index}="));
            if let Some(anc) = clone_ancestors.get(index) {
                value.push(anc);
            }
            inserted.push("-D".into());
            inserted.push(value);
        }
        // Mirror `--contain`'s ancestor pinning for the dynamic write roots passed to
        // `sandbox-exec` (`PACKAGE_DIR`, `CACHE_DIR`, `TMP_DIR`, `PACKAGE_CACHE_DIR`).
        let mut allowed_roots: Vec<PathBuf> = Vec::new();
        let mut profile_dir: Option<PathBuf> = None;
        let mut idx = 1usize;
        while idx + 1 < command.len() {
            if command[idx] == "-D" {
                if let Some(param) = command[idx + 1].to_str() {
                    if let Some((key, val)) = param.split_once('=') {
                        if matches!(
                            key,
                            "PACKAGE_DIR" | "CACHE_DIR" | "TMP_DIR" | "PACKAGE_CACHE_DIR"
                        ) && !val.is_empty()
                        {
                            allowed_roots.push(PathBuf::from(val));
                        }
                    }
                }
                idx += 2;
            } else if command[idx] == "-f" {
                profile_dir = Path::new(&command[idx + 1]).parent().map(Path::to_path_buf);
                idx += 2;
            } else {
                break;
            }
        }
        let allowed_refs: Vec<&Path> = allowed_roots.iter().map(PathBuf::as_path).collect();
        let mut denied_targets: Vec<String> = Vec::new();
        for name in WRITE_DENIED_FILES
            .iter()
            .chain(READ_DENIED_FILES.iter())
            .chain(WRITE_DENIED_FOLDERS.iter())
            .chain(READ_DENIED_FOLDERS.iter())
        {
            denied_targets.extend(with_resolved(format!("{home_real}/{name}")));
        }
        if let Some(dir) = profile_dir {
            let dir_real = realpath_best_effort(&dir);
            let pkg_dir = Path::new(&dir_real)
                .parent()
                .map(|p| p.join("package-protection").to_string_lossy().into_owned())
                .unwrap_or_else(|| "package-protection".to_string());
            denied_targets.extend(with_resolved(dir_real));
            denied_targets.extend(with_resolved(pkg_dir));
        }
        for path in files
            .iter()
            .chain(cargo_creds.iter())
            .chain(cargo_cfgs.iter())
        {
            denied_targets.push(path.to_string_lossy().into_owned());
        }
        let pinned: Vec<String> = collect_pinned_ancestors(&allowed_refs, &denied_targets)
            .into_iter()
            .collect();
        if pinned.len() > PINNED_ANCESTOR_PARAMS {
            return refuse(&format!(
                "there are more protected parent folders than can be pinned ({} > {PINNED_ANCESTOR_PARAMS})",
                pinned.len()
            ));
        }
        for index in 0..PINNED_ANCESTOR_PARAMS {
            let mut value = OsString::from(format!("PINNED_ANCESTOR_{index}="));
            if let Some(anc) = pinned.get(index) {
                value.push(anc);
            }
            inserted.push("-D".into());
            inserted.push(value);
        }
    }
    if let Some(out) = npmrc_out {
        let text = match npmrc_copy(&original, &home_dir()) {
            Ok(text) => text,
            Err(why) => return refuse(&why),
        };
        let written = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&out)
            .and_then(|mut file| io::Write::write_all(&mut file, text.as_bytes()));
        if written.is_err() {
            return refuse("the npm configuration could not be copied");
        }
        env.retain(|(name, _)| !is_npm_userconfig(name));
        for key in ["npm_config_userconfig", "NPM_CONFIG_USERCONFIG"] {
            env.push((key.into(), out.clone().into_os_string()));
        }
    }
    let error = Command::new(&command[0])
        .args(inserted)
        .args(&command[1..])
        .env_clear()
        .envs(env)
        .exec();
    refuse(&format!("the script could not be started ({error})"))
}

pub fn parse_host(value: &str) -> Result<(String, Option<u16>), String> {
    let cleaned = value.trim().to_ascii_lowercase();
    let cleaned = cleaned.trim_end_matches('.');
    let (host, port_opt) = match cleaned.split_once(':') {
        Some((h, p)) => (h, Some(p)),
        None => (cleaned, None),
    };
    if !is_valid_host(host) {
        return Err("Use a hostname, optionally followed by :port".into());
    }
    let port = match port_opt {
        None => None,
        Some(p) => {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err("Use a hostname, optionally followed by :port".into());
            }
            let num = p
                .parse::<u16>()
                .map_err(|_| "Use a hostname, optionally followed by :port".to_string())?;
            if num == 0 {
                return Err("Use a hostname, optionally followed by :port".into());
            }
            Some(num)
        }
    };
    Ok((host.to_string(), port))
}

pub struct RunGuard {
    allowed: HashSet<(String, Option<u16>)>,
    program: String,
    agent: Option<String>,
    log: Option<EventLog>,
    allow_private: bool,
    pub token: String,
}

impl RunGuard {
    pub fn new(
        allowed: impl IntoIterator<Item = (String, Option<u16>)>,
        program: String,
        agent: Option<String>,
        log: Option<EventLog>,
        allow_private: bool,
    ) -> Self {
        Self {
            allowed: allowed.into_iter().collect(),
            program,
            agent,
            log,
            allow_private,
            token: random_hex(16),
        }
    }
}

impl ProxyGuard for RunGuard {
    fn error_code(&self) -> &'static str {
        "BOXCOP_CONTAINED_RUN_NETWORK"
    }

    fn refusal_text(&self) -> &'static str {
        "BoxCop blocked this destination for a contained run. Allow the host for this run if it is expected."
    }

    fn check_request(&self, token: Option<&str>, host_raw: &str, port: u16) -> ProxyDecision {
        let token_ok = token.is_some_and(|t| {
            t.len() == self.token.len() && constant_time_eq(t.as_bytes(), self.token.as_bytes())
        });
        if !token_ok {
            return ProxyDecision::Unauthenticated;
        }
        let host = host_raw.to_ascii_lowercase();
        let host = host.trim_end_matches('.');
        let allowed = is_valid_host(host)
            && (self.allowed.contains(&(host.to_string(), Some(port)))
                || (matches!(port, 80 | 443) && self.allowed.contains(&(host.to_string(), None))));
        if !allowed {
            let clipped: String = host.chars().take(253).collect();
            if let Some(ref log) = self.log {
                let dest = if clipped.is_empty() {
                    "an unnamed destination"
                } else {
                    clipped.as_str()
                };
                let mut entry = Map::new();
                entry.insert("kind".into(), Value::String("run".into()));
                entry.insert("program".into(), Value::String(self.program.clone()));
                entry.insert(
                    "agent".into(),
                    self.agent.clone().map(Value::String).unwrap_or(Value::Null),
                );
                entry.insert("host".into(), Value::String(clipped.clone()));
                entry.insert("port".into(), Value::Number(port.into()));
                entry.insert(
                    "message".into(),
                    Value::String(format!(
                        "A contained run of {} tried to connect to {dest}. BoxCop blocked the connection because that destination was not allowed for this run.",
                        self.program
                    )),
                );
                let repeat_key = format!("run|{}|{}|{}", self.program, clipped, port);
                log.append(entry, Some(&repeat_key));
            }
        }
        if allowed {
            ProxyDecision::Allow
        } else {
            ProxyDecision::Denied
        }
    }

    fn decide(&self, token: Option<&str>, host_raw: &str, port: u16) -> bool {
        self.check_request(token, host_raw, port) == ProxyDecision::Allow
    }

    fn resolve(&self, host: &str, port: u16) -> io::Result<SocketAddr> {
        resolve_address(host, port, self.allow_private)
    }
}

const FORWARDED_SIGNALS: [i32; 3] = [SIGINT, SIGTERM, SIGHUP];

struct ForwarderState {
    active_runs: usize,
    use_default: Arc<AtomicBool>,
}

static SIGNAL_STATE: LazyLock<Mutex<ForwarderState>> = LazyLock::new(|| {
    let use_default = Arc::new(AtomicBool::new(true));
    for sig in FORWARDED_SIGNALS {
        let _ = register_conditional_default(sig, Arc::clone(&use_default));
    }
    Mutex::new(ForwarderState {
        active_runs: 0,
        use_default,
    })
});

struct SignalForwarder {
    handle: SignalHandle,
    thread: Option<JoinHandle<()>>,
}

impl SignalForwarder {
    fn start(child_pid: Pid) -> Option<Self> {
        {
            let mut state = SIGNAL_STATE.lock().unwrap_or_else(|e| e.into_inner());
            state.active_runs += 1;
            state.use_default.store(false, Ordering::SeqCst);
        }
        let Ok(mut signals) = Signals::new(FORWARDED_SIGNALS) else {
            let mut state = SIGNAL_STATE.lock().unwrap_or_else(|e| e.into_inner());
            state.active_runs = state.active_runs.saturating_sub(1);
            if state.active_runs == 0 {
                state.use_default.store(true, Ordering::SeqCst);
            }
            return None;
        };
        let handle = signals.handle();
        let thread = std::thread::spawn(move || {
            for sig in &mut signals {
                if let Some(signal) = Signal::from_named_raw(sig) {
                    let _ = kill_process(child_pid, signal);
                }
            }
        });
        Some(Self {
            handle,
            thread: Some(thread),
        })
    }
}

impl Drop for SignalForwarder {
    fn drop(&mut self) {
        self.handle.close();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let mut state = SIGNAL_STATE.lock().unwrap_or_else(|e| e.into_inner());
        state.active_runs = state.active_runs.saturating_sub(1);
        if state.active_runs == 0 {
            state.use_default.store(true, Ordering::SeqCst);
        }
    }
}

fn validate_explicit_writes(paths: &[PathBuf], home_real: &Path) -> Result<Vec<PathBuf>, String> {
    let mut resolved_list = Vec::with_capacity(paths.len());
    for explicit in paths {
        let Some(resolved) = resolve_existing_or_ancestor(explicit) else {
            return Err("Allowed write paths must be absolute without '..' segments".into());
        };
        if !is_safe_write_root(&resolved, home_real) {
            return Err("Refusing to allow writes to a broad system, temp, or home root".into());
        }
        resolved_list.push(resolved);
    }
    Ok(resolved_list)
}

#[derive(Default)]
pub struct RunOptions<'a> {
    pub home: Option<&'a Path>,
    pub directory: Option<&'a Path>,
    pub allow_private: bool,
    pub env: Option<HashMap<String, String>>,
    pub cwd: Option<&'a Path>,
    pub allow_writes: Vec<PathBuf>,
}

pub fn run(
    command: &[String],
    allow_hosts: &[String],
    opts: RunOptions<'_>,
) -> Result<i32, String> {
    if command.is_empty() {
        return Err("A command is required".into());
    }
    let parsed_hosts: Vec<(String, Option<u16>)> = allow_hosts
        .iter()
        .map(|h| parse_host(h))
        .collect::<Result<_, _>>()?;
    let home = opts.home.map(PathBuf::from).unwrap_or_else(home_dir);
    let home_real = PathBuf::from(realpath_best_effort(&home));
    let mut allow_writes = validate_explicit_writes(&opts.allow_writes, &home_real)?;
    let directory = opts
        .directory
        .map(PathBuf::from)
        .unwrap_or_else(state_directory);
    if !sandbox_available() {
        eprintln!("BoxCop could not start the macOS sandbox here, so the command was not run.");
        return Ok(UNAVAILABLE);
    }
    let program: String = Path::new(&command[0])
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(64).collect())
        .unwrap_or_else(|| "a command".to_string());
    private_directory(&directory).map_err(|e| e.to_string())?;
    let guard = Arc::new(RunGuard::new(
        parsed_hosts,
        program,
        initiator(std::process::id() as i32),
        Some(EventLog::new(directory.join(CONTAINMENT_LOG))),
        opts.allow_private,
    ));
    let proxy = ProxyServer::start(guard.clone(), 0).map_err(|e| e.to_string())?;
    let port = proxy.port;

    let mut env: HashMap<String, String> = opts.env.unwrap_or_else(|| std::env::vars().collect());
    let cwd_resolved = opts
        .cwd
        .map(PathBuf::from)
        .or_else(|| std::env::current_dir().ok())
        .and_then(|cwd| resolve_existing_or_ancestor(&cwd))
        .filter(|resolved| is_safe_write_root(resolved, &home_real));
    if let Some(ref resolved) = cwd_resolved {
        allow_writes.push(resolved.clone());
    }
    let cache_candidate = env
        .get("npm_config_cache")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".npm"));
    if let Some(resolved) = resolve_existing_or_ancestor(&cache_candidate) {
        let widens_cwd = cwd_resolved
            .as_ref()
            .is_some_and(|cwd| cwd != &resolved && cwd.starts_with(&resolved));
        if is_safe_write_root(&resolved, &home_real)
            && !is_inside_project_metadata(&resolved)
            && !widens_cwd
        {
            allow_writes.push(resolved);
        }
    }

    let temp_dir = Builder::new()
        .prefix("boxcop-contain-")
        .tempdir()
        .map_err(|e| e.to_string())?;
    let run_tmp = temp_dir.path().join("tmp");
    fs::create_dir(&run_tmp).map_err(|e| e.to_string())?;
    let run_tmp_real = resolve_existing_or_ancestor(&run_tmp).unwrap_or(run_tmp);
    if is_safe_write_root(&run_tmp_real, &home_real) {
        let run_tmp_str = run_tmp_real.to_string_lossy().into_owned();
        for key in ["TMPDIR", "TMP", "TEMP"] {
            env.insert(key.to_string(), run_tmp_str.clone());
        }
        allow_writes.push(run_tmp_real);
    }
    // Other npm configuration files in use (a custom user or global one, the project's
    // and its parents') are unreadable too, under their own and their resolved names.
    let original: Vec<(OsString, OsString)> = env
        .iter()
        .map(|(name, value)| (name.into(), value.into()))
        .collect();
    let run_cwd = opts
        .cwd
        .map(PathBuf::from)
        .or_else(|| std::env::current_dir().ok());
    let mut deny_reads = npm_config_files(&original, run_cwd.as_deref(), true);
    let (cargo_creds, cargo_cfgs) = cargo_home_files(&original, run_cwd.as_deref(), None);
    deny_reads.extend(cargo_creds);
    let profile_path = temp_dir.path().join("profile.sb");
    fs::write(
        &profile_path,
        run_profile_with_denies(
            &home,
            &directory,
            port,
            &allow_writes,
            &deny_reads,
            &cargo_cfgs,
        ),
    )
    .map_err(|e| e.to_string())?;

    let address = format!("http://boxcop:{}@127.0.0.1:{port}", guard.token);
    // `~/.npmrc` is unreadable inside the sandbox. npm treats an unreadable user
    // configuration as empty and would quietly fall back to the public registry, so the
    // command gets a token-free copy of the routing lines instead.
    let npmrc_path = temp_dir.path().join("npmrc");
    let npmrc = match npmrc_copy(&original, &home) {
        Ok(text) => text,
        Err(why) => {
            eprintln!("BoxCop: {why}, so the command was not run.");
            proxy.shutdown();
            return Ok(UNAVAILABLE);
        }
    };
    fs::write(&npmrc_path, npmrc).map_err(|e| e.to_string())?;
    env.retain(|name, value| {
        !is_secret_env(name, value) && !name.eq_ignore_ascii_case("npm_config_userconfig")
    });
    let npmrc_value = npmrc_path.to_string_lossy().into_owned();
    for key in ["npm_config_userconfig", "NPM_CONFIG_USERCONFIG"] {
        env.insert(key.to_string(), npmrc_value.clone());
    }
    for key in ["NO_PROXY", "no_proxy", "npm_config_noproxy"] {
        env.remove(key);
    }
    for key in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "http_proxy",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
        "npm_config_proxy",
        "npm_config_https_proxy",
    ] {
        env.insert(key.to_string(), address.clone());
    }
    env.insert("NODE_USE_ENV_PROXY".to_string(), "1".to_string());
    env.insert("BOXCOP_CONTAINED".to_string(), "1".to_string());

    let mut cmd = Command::new(SANDBOX);
    cmd.arg("-f").arg(&profile_path).args(command);
    cmd.env_clear().envs(&env);
    if let Some(cwd) = opts.cwd {
        cmd.current_dir(cwd);
    }
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(_) => {
            eprintln!("BoxCop could not start the command.");
            proxy.shutdown();
            return Ok(UNAVAILABLE);
        }
    };

    let _forwarder = SignalForwarder::start(Pid::from_child(&child));
    let status = child.wait();
    drop(_forwarder);
    proxy.shutdown();

    let exit_code = match status {
        Ok(st) => match st.code() {
            Some(c) => c,
            None => 128 + st.signal().unwrap_or(1),
        },
        Err(_) => UNAVAILABLE,
    };
    Ok(exit_code)
}

pub fn main_args(arguments: &[String]) -> i32 {
    let mut hosts = Vec::new();
    let mut allow_writes = Vec::new();
    let mut index = 0;
    while index < arguments.len() && arguments[index] != "--" {
        if index + 1 >= arguments.len() {
            break;
        }
        if arguments[index] == "--allow-host" {
            hosts.push(arguments[index + 1].clone());
            index += 2;
        } else if arguments[index] == "--allow-write" {
            allow_writes.push(PathBuf::from(&arguments[index + 1]));
            index += 2;
        } else {
            break;
        }
    }
    let command = if index < arguments.len() && arguments[index] == "--" {
        &arguments[index + 1..]
    } else {
        &[]
    };
    if command.is_empty() {
        eprintln!("Usage: --contain [--allow-host HOST[:PORT]]... [--allow-write DIR]... -- COMMAND [ARGUMENTS...]");
        return 2;
    }
    for value in &hosts {
        if let Err(err) = parse_host(value) {
            eprintln!("{err}");
            return 2;
        }
    }
    let home_real = PathBuf::from(realpath_best_effort(&home_dir()));
    if let Err(err) = validate_explicit_writes(&allow_writes, &home_real) {
        eprintln!("{err}");
        return 2;
    }
    match run(
        command,
        &hosts,
        RunOptions {
            allow_writes,
            ..Default::default()
        },
    ) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("{err}");
            2
        }
    }
}
