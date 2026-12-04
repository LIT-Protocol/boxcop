//! Run one command contained: `--contain [--allow-host H]... -- <command> [args...]`.

use crate::event_log::EventLog;
use crate::fs_util::{home_dir, private_directory, random_hex};
use crate::package_scripts::{
    initiator, is_valid_host, realpath_best_effort, resolve_address, sandbox_available, sb_quote,
    state_directory, with_resolved, ProxyGuard, ProxyServer, CONTAINMENT_LOG, ESCAPE_DENIALS,
    SANDBOX,
};
use serde_json::{Map, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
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

pub const READ_DENIED_FILES: &[&str] = &[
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

pub fn run_profile(home: &Path, state: &Path, port: u16) -> String {
    let home_real = realpath_best_effort(home);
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
        "(deny file-write*".to_string(),
    ];
    for name in WRITE_DENIED_FILES {
        for path in with_resolved(format!("{home_real}/{name}")) {
            lines.push(format!("  (literal {})", sb_quote(&path)));
        }
    }
    for name in WRITE_DENIED_FOLDERS {
        for path in with_resolved(format!("{home_real}/{name}")) {
            lines.push(format!("  (subpath {})", sb_quote(&path)));
        }
    }
    lines.push(format!("  (subpath {})", sb_quote(&state_real)));
    lines.push(format!("  (subpath {})", sb_quote(&pkg_dir)));
    lines.push(")".to_string());
    lines.push("(deny file-read*".to_string());
    for name in READ_DENIED_FILES {
        for path in with_resolved(format!("{home_real}/{name}")) {
            lines.push(format!("  (literal {})", sb_quote(&path)));
        }
    }
    for name in READ_DENIED_FOLDERS {
        for path in with_resolved(format!("{home_real}/{name}")) {
            lines.push(format!("  (subpath {})", sb_quote(&path)));
        }
    }
    lines.push(")".to_string());
    lines.push(String::new());
    lines.join("\n")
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
    blocked: Mutex<Vec<(String, u16)>>,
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
            blocked: Mutex::new(Vec::new()),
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
            {
                let mut guard = self.blocked.lock().unwrap();
                if !guard.iter().any(|(h, p)| h == &clipped && *p == port) && guard.len() < 256 {
                    guard.push((clipped.clone(), port));
                }
            }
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

static ACTIVE_CHILD_PID: AtomicI32 = AtomicI32::new(0);

extern "C" fn forward_signal(sig: libc::c_int) {
    let pid = ACTIVE_CHILD_PID.load(Ordering::SeqCst);
    if pid > 0 {
        unsafe {
            libc::kill(pid, sig);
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

    ACTIVE_CHILD_PID.store(child.id() as i32, Ordering::SeqCst);
    let prev_int = unsafe {
        libc::signal(
            libc::SIGINT,
            forward_signal as *const () as libc::sighandler_t,
        )
    };
    let prev_term = unsafe {
        libc::signal(
            libc::SIGTERM,
            forward_signal as *const () as libc::sighandler_t,
        )
    };
    let prev_hup = unsafe {
        libc::signal(
            libc::SIGHUP,
            forward_signal as *const () as libc::sighandler_t,
        )
    };

    let status = child.wait();

    ACTIVE_CHILD_PID.store(0, Ordering::SeqCst);
    unsafe {
        libc::signal(libc::SIGINT, prev_int);
        libc::signal(libc::SIGTERM, prev_term);
        libc::signal(libc::SIGHUP, prev_hup);
    }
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
