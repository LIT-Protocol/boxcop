//! Run one command contained: `--contain [--allow-host H]... -- <command> [args...]`.

use crate::event_log::EventLog;
use crate::fs_util::{home_dir, private_directory, random_hex};
use crate::package_scripts::{
    contained_npmrc, initiator, is_secret_env, is_valid_host, realpath_best_effort,
    resolve_address, sandbox_available, sb_quote, state_directory, with_resolved, ProxyGuard,
    ProxyServer, CONTAINMENT_LOG, ESCAPE_DENIALS, SANDBOX,
};
use rustix::process::{kill_process, Pid, Signal};
use serde_json::{Map, Value};
use signal_hook::consts::signal::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::flag::register_conditional_default;
use signal_hook::iterator::{Handle as SignalHandle, Signals};
use std::collections::{HashMap, HashSet};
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

/// Credentials a contained process must not read. Shared by `--contain` and by install
/// scripts. `~/.npmrc` holds registry tokens; nested npm is pointed at a copy of its
/// routing lines instead (see `package_scripts::contained_npmrc`).
pub const READ_DENIED_FILES: &[&str] = &[
    ".npmrc",
    ".netrc",
    ".git-credentials",
    ".pypirc",
    ".docker/config.json",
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

fn push_home_rules(lines: &mut Vec<String>, home_real: &str, files: &[&str], folders: &[&str]) {
    for name in files {
        for path in with_resolved(format!("{home_real}/{name}")) {
            lines.push(format!("  (literal {})", sb_quote(&path)));
        }
    }
    for name in folders {
        for path in with_resolved(format!("{home_real}/{name}")) {
            lines.push(format!("  (subpath {})", sb_quote(&path)));
        }
    }
}

/// The `(deny file-write* ...)` rule for persistence and configuration paths in the home
/// folder and for BoxCop's own state (`state` and its sibling `package-protection`).
/// Sandbox rules are applied last-match-wins, so a profile places this after any rule
/// that allows writes.
pub fn write_denials(home_real: &str, state_real: &str) -> String {
    let pkg_dir = Path::new(state_real)
        .parent()
        .map(|p| p.join("package-protection").to_string_lossy().into_owned())
        .unwrap_or_else(|| "package-protection".to_string());
    let mut lines = vec!["(deny file-write*".to_string()];
    push_home_rules(
        &mut lines,
        home_real,
        WRITE_DENIED_FILES,
        WRITE_DENIED_FOLDERS,
    );
    for folder in [state_real.to_string(), pkg_dir] {
        for path in with_resolved(folder) {
            lines.push(format!("  (subpath {})", sb_quote(&path)));
        }
    }
    lines.push(")".to_string());
    lines.join("\n")
}

/// The `(deny file-read* ...)` rule for credential locations in the home folder, plus
/// any further filters (already sandbox syntax) given in `extra`.
pub fn read_denials(home_real: &str, extra: &[String]) -> String {
    let mut lines = vec!["(deny file-read*".to_string()];
    push_home_rules(
        &mut lines,
        home_real,
        READ_DENIED_FILES,
        READ_DENIED_FOLDERS,
    );
    for rule in extra {
        lines.push(format!("  {rule}"));
    }
    lines.push(")".to_string());
    lines.join("\n")
}

pub fn run_profile(home: &Path, state: &Path, port: u16) -> String {
    let home_real = realpath_best_effort(home);
    let state_real = realpath_best_effort(state);
    let lines = [
        "(version 1)".to_string(),
        "(allow default)".to_string(),
        "(deny network*)".to_string(),
        format!("(allow network-outbound (remote ip \"localhost:{port}\"))"),
        ESCAPE_DENIALS.to_string(),
        write_denials(&home_real, &state_real),
        read_denials(&home_real, &[]),
        String::new(),
    ];
    lines.join("\n")
}

/// The npm user configuration a `--contain` run would have read: the copy given to the
/// contained command keeps only its registry routing lines (see `contained_npmrc`).
fn npm_userconfig(env: &HashMap<String, String>, home: &Path) -> PathBuf {
    ["npm_config_userconfig", "NPM_CONFIG_USERCONFIG"]
        .iter()
        .find_map(|key| env.get(*key).filter(|v| !v.is_empty()))
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".npmrc"))
}

fn read_limited(path: &Path, limit: u64) -> String {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    use std::os::unix::fs::OpenOptionsExt as _;
    // Opening a FIFO with no writer would block forever, so it is opened without
    // blocking and only read once the open file is known to be a regular one.
    let opened = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open(path);
    if let Ok(file) = opened {
        if file.metadata().is_ok_and(|m| m.is_file()) {
            let _ = file.take(limit).read_to_end(&mut bytes);
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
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

    fn decide(&self, token: Option<&str>, host_raw: &str, port: u16) -> bool {
        let host = host_raw.to_ascii_lowercase();
        let host = host.trim_end_matches('.');
        let allowed = token == Some(self.token.as_str())
            && is_valid_host(host)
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
        allowed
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

#[derive(Default)]
pub struct RunOptions<'a> {
    pub home: Option<&'a Path>,
    pub directory: Option<&'a Path>,
    pub allow_private: bool,
    pub env: Option<HashMap<String, String>>,
    pub cwd: Option<&'a Path>,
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

    let temp_dir = Builder::new()
        .prefix("boxcop-contain-")
        .tempdir()
        .map_err(|e| e.to_string())?;
    let profile_path = temp_dir.path().join("profile.sb");
    fs::write(&profile_path, run_profile(&home, &directory, port)).map_err(|e| e.to_string())?;

    let address = format!("http://boxcop:{}@127.0.0.1:{port}", guard.token);
    let mut env: HashMap<String, String> = opts.env.unwrap_or_else(|| std::env::vars().collect());
    // `~/.npmrc` is unreadable inside the sandbox. npm treats an unreadable user
    // configuration as empty and would quietly fall back to the public registry, so the
    // command gets a token-free copy of the routing lines instead.
    let npmrc_path = temp_dir.path().join("npmrc");
    let npmrc = contained_npmrc(&read_limited(&npm_userconfig(&env, &home), 1024 * 1024));
    fs::write(&npmrc_path, npmrc).map_err(|e| e.to_string())?;
    env.retain(|name, value| !is_secret_env(name, value));
    for key in ["NO_PROXY", "no_proxy", "npm_config_noproxy"] {
        env.remove(key);
    }
    let npmrc_value = npmrc_path.to_string_lossy().into_owned();
    for key in ["npm_config_userconfig", "NPM_CONFIG_USERCONFIG"] {
        env.insert(key.to_string(), npmrc_value.clone());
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
    let mut index = 0;
    while index < arguments.len() && arguments[index] != "--" {
        if arguments[index] != "--allow-host" || index + 1 >= arguments.len() {
            break;
        }
        hosts.push(arguments[index + 1].clone());
        index += 2;
    }
    let command = if index < arguments.len() && arguments[index] == "--" {
        &arguments[index + 1..]
    } else {
        &[]
    };
    if command.is_empty() {
        eprintln!("Usage: --contain [--allow-host HOST[:PORT]]... -- COMMAND [ARGUMENTS...]");
        return 2;
    }
    for value in &hosts {
        if let Err(err) = parse_host(value) {
            eprintln!("{err}");
            return 2;
        }
    }
    match run(command, &hosts, RunOptions::default()) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("{err}");
            2
        }
    }
}
