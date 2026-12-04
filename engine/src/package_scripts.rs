//! Contain dependency install scripts: no network except an allowlisting local proxy.

use crate::event_log::EventLog;
use crate::fs_util::{atomic_write, format_iso_utc_secs, home_dir, private_directory, random_hex};
use crate::http_util::{
    bind_loopback, read_http_request, wake_loopback, write_http_response, HttpRequest, Semaphore,
};
use crate::json_util::canonical;
use crate::package_routing::read_config;
use base64::Engine as _;
use chrono::Utc;
use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::{BTreeSet, VecDeque};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use url::Url;

pub const BEGIN: &str = "# BEGIN BOXCOP INSTALL SCRIPT PROTECTION";
pub const END: &str = "# END BOXCOP INSTALL SCRIPT PROTECTION";
pub const PORT: u16 = 8795;
pub const REGISTRY_PORT: u16 = 8794;
pub const CONTAINMENT_LOG: &str = "blocked-connections.json";
pub const SANDBOX: &str = "/usr/bin/sandbox-exec";

static HOST_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
        .unwrap()
});
static PACKAGE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:@[a-z0-9~][a-z0-9._~-]*/)?[a-z0-9~][a-z0-9._~-]*$").unwrap());
static SAFE_PATH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^/[A-Za-z0-9 _./@+-]+$").unwrap());
static SCRIPT_SHELL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^\s*script-shell\s*=\s*(.*?)\s*$").unwrap());
static MANAGED_BLOCK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"{}\nscript-shell=[^\n]*\n{}\n",
        regex::escape(BEGIN),
        regex::escape(END)
    ))
    .unwrap()
});

pub fn is_valid_host(value: &str) -> bool {
    (1..=253).contains(&value.len()) && HOST_RE.is_match(value)
}

pub fn is_valid_package(value: &str) -> bool {
    (1..=214).contains(&value.len()) && PACKAGE_RE.is_match(value)
}

pub const DEFAULT_HOSTS: &[&str] = &["registry.npmjs.org", "nodejs.org"];
pub const GITHUB_RELEASES: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

pub fn package_default_hosts(package: &str) -> &'static [&'static str] {
    match package {
        "electron" | "sharp" | "better-sqlite3" | "sqlite3" | "bcrypt" | "canvas" | "keytar"
        | "node-sass" => GITHUB_RELEASES,
        "puppeteer" => &["storage.googleapis.com", "googlechromelabs.github.io"],
        "cypress" => &["download.cypress.io", "cdn.cypress.io"],
        "prisma" | "@prisma/engines" => &["binaries.prisma.sh"],
        "@sentry/cli" => &["downloads.sentry-cdn.com"],
        _ => &[],
    }
}

static AGENT_PATTERNS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    vec![
        (
            "Claude Code",
            Regex::new(r"(^|/)claude(\s|$)|claude-code").unwrap(),
        ),
        (
            "Codex",
            Regex::new(r"(^|/)codex(\s|$)|@openai/codex").unwrap(),
        ),
        (
            "Cursor",
            Regex::new(r"Cursor\.app/|(^|/)cursor-agent(\s|$)").unwrap(),
        ),
    ]
});

pub fn state_directory() -> PathBuf {
    home_dir().join("Library/Application Support/BoxCop/script-protection")
}

// --- npm routing -----------------------------------------------------------

fn routing_block(shell: &str) -> String {
    format!("{BEGIN}\nscript-shell={shell}\n{END}\n")
}

fn script_shell_setting(text: &str) -> Option<String> {
    SCRIPT_SHELL_RE
        .captures_iter(text)
        .last()
        .and_then(|c| c.get(1))
        .map(|m| {
            m.as_str()
                .trim_matches(|ch| ch == '"' || ch == '\'')
                .to_string()
        })
}

pub fn enable_routing(home: &Path, state: &Path, shell: &Path) -> Result<(), String> {
    let path = home.join(".npmrc");
    let receipt = state.join("npm-script-shell.json");
    let shell_str = shell.to_string_lossy();
    if !SAFE_PATH_RE.is_match(&shell_str) {
        return Err("The BoxCop data folder path cannot be written to npm configuration".into());
    }
    let text = read_config(&path)?;
    let block = routing_block(&shell_str);
    if text.contains(BEGIN) || text.contains(END) {
        if !text.contains(&block) || !receipt.exists() {
            return Err("Existing BoxCop install-script routing needs manual review".into());
        }
        if script_shell_setting(&text).as_deref() != Some(shell_str.as_ref()) {
            return Err(
                "Another script-shell setting overrides BoxCop install-script protection".into(),
            );
        }
        return Ok(());
    }
    if script_shell_setting(&text).is_some() {
        return Err(
            "Existing npm script-shell setting preserved; remove it to enable install-script protection"
                .into(),
        );
    }
    let newline = !text.is_empty() && !text.ends_with('\n');
    let receipt_bytes = canonical(&json!({
        "created": !path.exists(),
        "added_newline": newline,
    }))?;
    atomic_write(&receipt, &receipt_bytes).map_err(|e| e.to_string())?;
    let mut updated = text;
    if newline {
        updated.push('\n');
    }
    updated.push_str(&block);
    atomic_write(&path, updated.as_bytes()).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn disable_routing(home: &Path, state: &Path) -> Result<(), String> {
    let path = home.join(".npmrc");
    let receipt = state.join("npm-script-shell.json");
    let text = read_config(&path)?;
    if !text.contains(BEGIN) && !text.contains(END) {
        let _ = fs::remove_file(&receipt);
        return Ok(());
    }
    let blocks: Vec<&str> = MANAGED_BLOCK_RE
        .find_iter(&text)
        .map(|m| m.as_str())
        .collect();
    if blocks.len() != 1 || text.matches(BEGIN).count() != 1 || text.matches(END).count() != 1 {
        return Err(
            "BoxCop install-script routing was edited; remove the marked block manually".into(),
        );
    }
    let value: Value = if receipt.exists() {
        let bytes = fs::read(&receipt).map_err(|e| e.to_string())?;
        serde_json::from_slice(&bytes).map_err(|e| e.to_string())?
    } else {
        json!({})
    };
    let suffix = text.ends_with(blocks[0]);
    let mut restored = text.replacen(blocks[0], "", 1);
    if suffix
        && value
            .get("added_newline")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        && restored.ends_with('\n')
    {
        restored.pop();
    }
    if restored.is_empty()
        && value
            .get("created")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
    {
        fs::remove_file(&path).map_err(|e| e.to_string())?;
    } else {
        atomic_write(&path, restored.as_bytes()).map_err(|e| e.to_string())?;
    }
    let _ = fs::remove_file(&receipt);
    Ok(())
}

pub fn routing_status(home: &Path, shell: &Path) -> Result<(bool, bool), String> {
    let text = read_config(&home.join(".npmrc"))?;
    let shell_str = shell.to_string_lossy();
    let managed = text.contains(BEGIN) || text.contains(END);
    let configured = text.contains(&routing_block(&shell_str))
        && script_shell_setting(&text).as_deref() == Some(shell_str.as_ref());
    Ok((managed, configured))
}

// --- wrapper and sandbox profile -------------------------------------------

fn sh_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

pub fn sb_quote(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

pub fn realpath_best_effort(path: &Path) -> String {
    fs::canonicalize(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .to_string_lossy()
        .into_owned()
}

pub fn wrapper(directory: &Path, port: u16, registry_port: u16) -> String {
    let dir_q = sh_quote(&directory.to_string_lossy());
    format!(
        "#!/bin/sh\n\
# Managed by BoxCop install-script protection. Turn it off in BoxCop; do not edit.\n\
D={dir_q}\n\
contain=\n\
case \"$npm_lifecycle_event\" in\n\
  preinstall|install|postinstall|preprepare|prepare|postprepare|prepublish|prepack|postpack)\n\
    case \"$PWD/\" in */node_modules/*) contain=1;; esac\n\
    if [ -z \"$contain\" ] && [ -n \"$npm_config_cache\" ]; then\n\
      case \"$PWD/\" in \"$npm_config_cache\"/*) contain=1;; esac\n\
    fi;;\n\
esac\n\
[ -n \"$contain\" ] || exec /bin/sh \"$@\"\n\
# A sandbox cannot be nested. Inside an agent's own sandbox (or one of ours),\n\
# that outer sandbox already applies to this script and all its children.\n\
{SANDBOX} -p '(version 1)(allow default)' /usr/bin/true 2>/dev/null || exec /bin/sh \"$@\"\n\
token=$(/usr/bin/curl -s -m 2 --unix-socket \"$D/control.sock\" \\\n\
  --data-urlencode \"package=$npm_package_name\" --data-urlencode \"version=$npm_package_version\" \\\n\
  --data-urlencode \"event=$npm_lifecycle_event\" --data-urlencode \"project=${{npm_config_local_prefix:-$INIT_CWD}}\" \\\n\
  http://boxcop/run 2>/dev/null)\n\
case \"$token\" in ''|*[!0-9a-f]*) token=offline;; esac\n\
proxy=\"http://boxcop:$token@127.0.0.1:{port}\"\n\
export HTTP_PROXY=\"$proxy\" HTTPS_PROXY=\"$proxy\" http_proxy=\"$proxy\" https_proxy=\"$proxy\"\n\
export npm_config_proxy=\"$proxy\" npm_config_https_proxy=\"$proxy\" NODE_USE_ENV_PROXY=1\n\
export NO_PROXY=\"127.0.0.1:{registry_port}\" no_proxy=\"127.0.0.1:{registry_port}\" npm_config_noproxy=\"127.0.0.1:{registry_port}\"\n\
exec {SANDBOX} -f \"$D/profile.sb\" /bin/sh \"$@\"\n"
    )
}

pub fn profile(home: &Path, directory: &Path, port: u16, registry_port: u16) -> String {
    let home_real = realpath_best_effort(home);
    let dir_real = realpath_best_effort(directory);
    let pkg_dir = Path::new(&dir_real)
        .parent()
        .map(|p| p.join("package-protection").to_string_lossy().into_owned())
        .unwrap_or_else(|| "package-protection".to_string());
    let files = [
        ".npmrc",
        ".zshenv",
        ".zshrc",
        ".zprofile",
        ".zlogin",
        ".bashrc",
        ".bash_profile",
        ".bash_login",
        ".profile",
    ];
    let folders = [
        dir_real,
        pkg_dir,
        format!("{home_real}/Library/LaunchAgents"),
        format!("{home_real}/.config/fish"),
    ];
    let mut lines = vec![
        "(version 1)".to_string(),
        "(allow default)".to_string(),
        "(deny network*)".to_string(),
        format!(
            "(allow network-outbound (remote ip \"localhost:{port}\") (remote ip \"localhost:{registry_port}\"))"
        ),
        "(deny file-write*".to_string(),
    ];
    for name in files {
        lines.push(format!(
            "  (literal {})",
            sb_quote(&format!("{home_real}/{name}"))
        ));
    }
    for folder in folders {
        lines.push(format!("  (subpath {})", sb_quote(&folder)));
    }
    lines.push(")".to_string());
    lines.push(String::new());
    lines.join("\n")
}

pub fn sandbox_available() -> bool {
    if !cfg!(target_os = "macos") {
        return false;
    }
    let c_path = CString::new(SANDBOX).unwrap();
    if unsafe { libc::access(c_path.as_ptr(), libc::X_OK) } != 0 {
        return false;
    }
    Command::new(SANDBOX)
        .args(["-p", "(version 1)(allow default)", "/usr/bin/true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

// --- initiator & global IP checks ------------------------------------------

pub fn initiator(mut pid: i32) -> Option<String> {
    let output = Command::new("/bin/ps")
        .args(["-axo", "pid=,ppid=,command="])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut table = std::collections::HashMap::new();
    for line in stdout.lines() {
        let trimmed = line.trim_start();
        let Some((p_str, after_pid)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        let Some((pp_str, cmd)) = after_pid.trim_start().split_once(char::is_whitespace) else {
            continue;
        };
        if let (Ok(p), Ok(pp)) = (p_str.parse::<i32>(), pp_str.parse::<i32>()) {
            table.insert(p, (pp, cmd.trim_start().to_string()));
        }
    }
    for _ in 0..32 {
        let (ppid, cmd) = table.get(&pid)?;
        let snippet: String = cmd.chars().take(512).collect();
        for (label, pattern) in AGENT_PATTERNS.iter() {
            if pattern.is_match(&snippet) {
                return Some((*label).to_string());
            }
        }
        pid = *ppid;
    }
    None
}

pub fn is_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_global_v4(v4),
        IpAddr::V6(v6) => is_global_v6(v6),
    }
}

fn is_global_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(o[0] == 0
        || o[0] == 10
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || o[0] == 127
        || (o[0] == 169 && o[1] == 254)
        || (o[0] == 172 && (o[1] & 0xf0) == 16)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0 && o[3] != 9 && o[3] != 10)
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        || o[0] >= 224)
}

fn is_global_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_global_v4(v4);
    }
    let s = ip.segments();
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || (s[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
        || (s[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
        || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
        || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001)
        || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0)
        || s[0] == 0x2002
    // 6to4
    {
        return false;
    }
    if s[0] == 0x2001 && (s[1] & 0xfe00) == 0 {
        // 2001::/23 IETF protocol assignments (non-global except specific allocations)
        let allowed_ietf = (s == [0x2001, 1, 0, 0, 0, 0, 0, 1])
            || (s == [0x2001, 1, 0, 0, 0, 0, 0, 2])
            || s[1] == 3
            || (s[1] == 4 && s[2] == 0x0112)
            || (s[1] & 0xfff0) == 0x0020
            || (s[1] & 0xfff0) == 0x0030;
        return allowed_ietf;
    }
    true
}

pub fn resolve_address(host: &str, port: u16, allow_private: bool) -> io::Result<SocketAddr> {
    let addrs = (host, port).to_socket_addrs()?;
    for addr in addrs {
        if allow_private || is_global_ip(addr.ip()) {
            return Ok(addr);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::PermissionDenied,
        "No public address",
    ))
}

// --- Guard trait and Script Guard ------------------------------------------

pub trait ProxyGuard: Send + Sync {
    fn error_code(&self) -> &'static str;
    fn refusal_text(&self) -> &'static str;
    fn decide(&self, token: Option<&str>, host: &str, port: u16) -> bool;
    fn resolve(&self, host: &str, port: u16) -> io::Result<SocketAddr>;
}

#[derive(Clone)]
struct RunInfo {
    token: String,
    package: Option<String>,
    version: Option<String>,
    event: Option<String>,
    project: Option<String>,
    agent: Option<String>,
    started: Instant,
}

#[derive(Clone)]
struct BlockedRow {
    key: (Option<String>, Option<String>, String, u16),
    id: String,
    time: String,
    package: Option<String>,
    package_version: Option<String>,
    event: Option<String>,
    agent: Option<String>,
    project: Option<String>,
    host: String,
    port: u16,
    count: u64,
    message: String,
}

struct GuardState {
    runs: VecDeque<RunInfo>,
    blocked: VecDeque<BlockedRow>,
    exceptions: BTreeSet<(String, String)>,
}

pub struct Guard {
    pub path: PathBuf,
    pub allow_private: bool,
    pub ports: Vec<u16>,
    pub log: Option<EventLog>,
    state: Mutex<GuardState>,
}

impl Guard {
    pub fn new(
        directory: impl AsRef<Path>,
        allow_private: bool,
        ports: Vec<u16>,
        log: Option<EventLog>,
    ) -> Self {
        let path = directory.as_ref().join("exceptions.json");
        let mut exceptions = BTreeSet::new();
        if let Ok(raw) = fs::read(&path) {
            if let Ok(Value::Array(rows)) = serde_json::from_slice::<Value>(&raw) {
                for row in rows {
                    if let (Some(pkg), Some(host)) = (
                        row.get("package").and_then(|v| v.as_str()),
                        row.get("host").and_then(|v| v.as_str()),
                    ) {
                        if is_valid_package(pkg) && is_valid_host(host) {
                            exceptions.insert((pkg.to_string(), host.to_string()));
                        }
                    }
                }
            }
        }
        Self {
            path,
            allow_private,
            ports,
            log,
            state: Mutex::new(GuardState {
                runs: VecDeque::new(),
                blocked: VecDeque::new(),
                exceptions,
            }),
        }
    }

    pub fn register(
        &self,
        package: Option<&str>,
        version: Option<&str>,
        event: Option<&str>,
        project: Option<&str>,
        agent: Option<String>,
    ) -> String {
        let token = random_hex(16);
        let valid_pkg = package
            .filter(|p| is_valid_package(p))
            .map(|p| p.chars().take(214).collect());
        let ver = version
            .filter(|v| !v.is_empty())
            .map(|v| v.chars().take(64).collect());
        let ev = event
            .filter(|e| !e.is_empty())
            .map(|e| e.chars().take(32).collect());
        let proj = project
            .filter(|p| !p.is_empty())
            .map(|p| p.chars().take(1024).collect());
        let info = RunInfo {
            token: token.clone(),
            package: valid_pkg,
            version: ver,
            event: ev,
            project: proj,
            agent,
            started: Instant::now(),
        };
        let mut st = self.state.lock().unwrap();
        st.runs.push_back(info);
        while st.runs.len() > 512
            || st
                .runs
                .front()
                .map(|r| r.started.elapsed() > Duration::from_secs(7200))
                .unwrap_or(false)
        {
            st.runs.pop_front();
        }
        token
    }

    pub fn decide_detail(&self, token: Option<&str>, host_raw: &str, port: u16) -> bool {
        let host = host_raw.to_ascii_lowercase();
        let host = host.trim_end_matches('.');
        let mut st = self.state.lock().unwrap();
        let run = token.and_then(|tok| st.runs.iter().find(|r| r.token == tok).cloned());
        let pkg = run.as_ref().and_then(|r| r.package.as_deref());
        let allowed = self.ports.contains(&port)
            && is_valid_host(host)
            && (DEFAULT_HOSTS.contains(&host)
                || pkg
                    .map(|p| {
                        package_default_hosts(p).contains(&host)
                            || st.exceptions.contains(&(p.to_string(), host.to_string()))
                    })
                    .unwrap_or(false));
        if !allowed {
            let host_clipped: String = host.chars().take(253).collect();
            self.record_blocked(&mut st, run.as_ref(), &host_clipped, port);
        }
        allowed
    }

    fn record_blocked(&self, st: &mut GuardState, run: Option<&RunInfo>, host: &str, port: u16) {
        let pkg = run.and_then(|r| r.package.clone());
        let ver = run.and_then(|r| r.version.clone());
        let ev = run.and_then(|r| r.event.clone());
        let agent = run.and_then(|r| r.agent.clone());
        let project = run.and_then(|r| r.project.clone());
        let key = (pkg.clone(), ver.clone(), host.to_string(), port);
        let name = pkg.as_ref().map(|p| match ver.as_ref() {
            Some(v) => format!("{p}@{v}"),
            None => p.clone(),
        });
        let script = format!("{} script", ev.as_deref().unwrap_or("install"));
        let subject = match (&agent, &name) {
            (Some(a), Some(n)) => format!("{a} started an install of {n}, whose {script}"),
            (None, Some(n)) => format!("The {script} of {n}"),
            _ => "A package install script".to_string(),
        };
        let dest = if host.is_empty() {
            "an unnamed destination"
        } else {
            host
        };
        let message = format!(
            "{subject} tried to connect to {dest}. BoxCop blocked the connection because package install scripts can only reach approved destinations."
        );

        if let Some(ref log) = self.log {
            let mut entry = Map::new();
            entry.insert("kind".into(), Value::String("script".into()));
            entry.insert(
                "package".into(),
                pkg.clone().map(Value::String).unwrap_or(Value::Null),
            );
            entry.insert(
                "package_version".into(),
                ver.clone().map(Value::String).unwrap_or(Value::Null),
            );
            entry.insert(
                "agent".into(),
                agent.clone().map(Value::String).unwrap_or(Value::Null),
            );
            entry.insert("host".into(), Value::String(host.to_string()));
            entry.insert("port".into(), Value::Number(port.into()));
            entry.insert("message".into(), Value::String(message.clone()));
            let repeat_key = format!(
                "script|{}|{}|{}|{}",
                pkg.as_deref().unwrap_or("None"),
                ver.as_deref().unwrap_or("None"),
                host,
                port
            );
            log.append(entry, Some(&repeat_key));
        }

        let now_str = format_iso_utc_secs(Utc::now());
        for item in &mut st.blocked {
            if item.key == key {
                item.count += 1;
                item.time = now_str;
                return;
            }
        }
        st.blocked.push_front(BlockedRow {
            key,
            id: random_hex(8),
            time: now_str,
            package: pkg,
            package_version: ver,
            event: ev,
            agent,
            project,
            host: host.to_string(),
            port,
            count: 1,
            message,
        });
        while st.blocked.len() > 50 {
            st.blocked.pop_back();
        }
    }

    pub fn change(&self, action: &str, package: &str, host_raw: &str) -> Result<(), String> {
        let host = host_raw.to_ascii_lowercase();
        let host = host.trim_end_matches('.');
        if !is_valid_package(package) || !is_valid_host(host) {
            return Err("Choose a package name and a destination hostname".into());
        }
        let mut st = self.state.lock().unwrap();
        let pair = (package.to_string(), host.to_string());
        if action == "allow" {
            st.exceptions.insert(pair);
            st.blocked
                .retain(|item| !(item.package.as_deref() == Some(package) && item.host == host));
        } else {
            st.exceptions.remove(&pair);
        }
        let rows: Vec<Value> = st
            .exceptions
            .iter()
            .map(|(p, h)| json!({"package": p, "host": h}))
            .collect();
        let encoded = canonical(&Value::Array(rows))?;
        atomic_write(&self.path, &encoded).map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn snapshot(&self) -> (Vec<Value>, Vec<Value>) {
        let st = self.state.lock().unwrap();
        let blocked = st
            .blocked
            .iter()
            .map(|item| {
                json!({
                    "id": item.id,
                    "time": item.time,
                    "package": item.package,
                    "package_version": item.package_version,
                    "event": item.event,
                    "agent": item.agent,
                    "project": item.project,
                    "host": item.host,
                    "port": item.port,
                    "count": item.count,
                    "message": item.message,
                })
            })
            .collect();
        let exceptions = st
            .exceptions
            .iter()
            .map(|(p, h)| json!({"package": p, "host": h}))
            .collect();
        (blocked, exceptions)
    }

    pub fn address(&self, host: &str, port: u16) -> io::Result<SocketAddr> {
        resolve_address(host, port, self.allow_private)
    }
}

impl ProxyGuard for Guard {
    fn error_code(&self) -> &'static str {
        "BOXCOP_INSTALL_SCRIPT_NETWORK"
    }

    fn refusal_text(&self) -> &'static str {
        "BoxCop blocked this destination for package install scripts. Allow it in BoxCop if it is expected."
    }

    fn decide(&self, token: Option<&str>, host: &str, port: u16) -> bool {
        self.decide_detail(token, host, port)
    }

    fn resolve(&self, host: &str, port: u16) -> io::Result<SocketAddr> {
        self.address(host, port)
    }
}

// --- ProxyServer (CONNECT + forward HTTP) ----------------------------------

pub struct ProxyServer {
    pub port: u16,
    stop: Arc<AtomicBool>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl ProxyServer {
    pub fn start(guard: Arc<dyn ProxyGuard>, port: u16) -> io::Result<Self> {
        let (listener, actual_port) = bind_loopback(port)?;
        let stop = Arc::new(AtomicBool::new(false));
        let slots = Arc::new(Semaphore::new(64));
        let stop_clone = stop.clone();
        let handle = thread::Builder::new()
            .name("boxcop-script-proxy".to_string())
            .spawn(move || {
                Self::serve_loop(listener, guard, slots, stop_clone);
            })?;
        Ok(Self {
            port: actual_port,
            stop,
            handle: Mutex::new(Some(handle)),
        })
    }

    pub fn shutdown(&self) {
        if !self.stop.swap(true, Ordering::SeqCst) {
            wake_loopback(self.port);
        }
        if let Some(h) = self.handle.lock().unwrap().take() {
            let _ = h.join();
        }
    }

    fn serve_loop(
        listener: TcpListener,
        guard: Arc<dyn ProxyGuard>,
        slots: Arc<Semaphore>,
        stop: Arc<AtomicBool>,
    ) {
        for stream in listener.incoming() {
            if stop.load(Ordering::SeqCst) {
                break;
            }
            let Ok(stream) = stream else {
                continue;
            };
            let g = guard.clone();
            let s = slots.clone();
            let _ = thread::Builder::new()
                .name("boxcop-script-proxy-conn".to_string())
                .spawn(move || handle_proxy_connection(stream, g, s));
        }
    }
}

impl Drop for ProxyServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn proxy_token(req: &HttpRequest) -> Option<String> {
    let header = req.header("Proxy-Authorization")?;
    let (scheme, value) = header.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(value.trim())
        .ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (_, tok) = text.split_once(':')?;
    Some(tok.to_string())
}

fn send_proxy_refusal(stream: &mut TcpStream, guard: &dyn ProxyGuard, status: u16, message: &str) {
    let body = canonical(&json!({"error": guard.error_code(), "message": message}))
        .unwrap_or_else(|_| b"{}".to_vec());
    let len_str = body.len().to_string();
    let _ = write_http_response(
        stream,
        status,
        None,
        &[
            ("Content-Type", "application/json"),
            ("Content-Length", len_str.as_str()),
        ],
        Some(&body),
    );
}

fn parse_target_host_port(netloc: &str, default_port: u16) -> Result<(String, u16), ()> {
    let parsed = Url::parse(&format!("http://{netloc}")).map_err(|_| ())?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(());
    }
    let host = parsed.host_str().ok_or(())?.to_string();
    let port = parsed.port().unwrap_or(default_port);
    Ok((host, port))
}

fn relay_bidirectional(left: &mut TcpStream, right: &mut TcpStream) {
    let left_fd = left.as_raw_fd();
    let right_fd = right.as_raw_fd();
    let mut buf = [0u8; 65536];
    loop {
        let mut fds = [
            libc::pollfd {
                fd: left_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: right_fd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, 120_000) };
        if rc <= 0 {
            return;
        }
        if (fds[0].revents & (libc::POLLERR | libc::POLLNVAL)) != 0
            || (fds[1].revents & (libc::POLLERR | libc::POLLNVAL)) != 0
        {
            return;
        }
        if (fds[0].revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
            match left.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    if right.write_all(&buf[..n]).is_err() {
                        return;
                    }
                }
            }
        }
        if (fds[1].revents & (libc::POLLIN | libc::POLLHUP)) != 0 {
            match right.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    if left.write_all(&buf[..n]).is_err() {
                        return;
                    }
                }
            }
        }
    }
}

fn handle_proxy_connection(
    mut stream: TcpStream,
    guard: Arc<dyn ProxyGuard>,
    slots: Arc<Semaphore>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let Ok(read_clone) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(read_clone);
    let Ok(Some(req)) = read_http_request(&mut reader) else {
        return;
    };

    if req.method == "CONNECT" {
        let Ok((host, port)) = parse_target_host_port(&req.target, 443) else {
            send_proxy_refusal(&mut stream, &*guard, 400, "Unsupported request target");
            return;
        };
        let Some(_slot) = slots.try_acquire() else {
            send_proxy_refusal(&mut stream, &*guard, 503, "The BoxCop proxy is busy");
            return;
        };
        if !guard.decide(proxy_token(&req).as_deref(), &host, port) {
            send_proxy_refusal(&mut stream, &*guard, 403, guard.refusal_text());
            return;
        }
        let Ok(addr) = guard.resolve(&host, port) else {
            send_proxy_refusal(&mut stream, &*guard, 502, "Destination unavailable");
            return;
        };
        let Ok(mut upstream) = TcpStream::connect_timeout(&addr, Duration::from_secs(15)) else {
            send_proxy_refusal(&mut stream, &*guard, 502, "Destination unavailable");
            return;
        };
        if stream
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .is_err()
            || stream.flush().is_err()
        {
            return;
        }
        // Flush any buffered bytes already read by BufReader before switching to raw relay.
        let buffered = reader.buffer().to_vec();
        if !buffered.is_empty() && upstream.write_all(&buffered).is_err() {
            return;
        }
        relay_bidirectional(&mut stream, &mut upstream);
        return;
    }

    if !matches!(
        req.method.as_str(),
        "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS"
    ) {
        send_proxy_refusal(&mut stream, &*guard, 501, "Unsupported method");
        return;
    }

    let parsed = match Url::parse(&req.target) {
        Ok(u) => u,
        Err(_) => {
            send_proxy_refusal(&mut stream, &*guard, 400, "Unsupported proxy request");
            return;
        }
    };
    let host = match parsed.host_str() {
        Some(h) if !h.is_empty() => h.to_string(),
        _ => {
            send_proxy_refusal(&mut stream, &*guard, 400, "Unsupported proxy request");
            return;
        }
    };
    let port = parsed.port().unwrap_or(80);
    let length: usize = match req.header("Content-Length") {
        None => 0,
        Some(v) => match v.parse::<usize>() {
            Ok(n) => n,
            Err(_) => {
                send_proxy_refusal(&mut stream, &*guard, 400, "Unsupported request target");
                return;
            }
        },
    };
    if parsed.scheme() != "http"
        || req.header("Transfer-Encoding").is_some()
        || length > 64 * 1024 * 1024
    {
        send_proxy_refusal(&mut stream, &*guard, 400, "Unsupported proxy request");
        return;
    }

    let Some(_slot) = slots.try_acquire() else {
        send_proxy_refusal(&mut stream, &*guard, 503, "The BoxCop proxy is busy");
        return;
    };
    if !guard.decide(proxy_token(&req).as_deref(), &host, port) {
        send_proxy_refusal(&mut stream, &*guard, 403, guard.refusal_text());
        return;
    }
    let Ok(addr) = guard.resolve(&host, port) else {
        send_proxy_refusal(&mut stream, &*guard, 502, "Destination unavailable");
        return;
    };
    let Ok(mut upstream) = TcpStream::connect_timeout(&addr, Duration::from_secs(15)) else {
        send_proxy_refusal(&mut stream, &*guard, 502, "Destination unavailable");
        return;
    };
    let mut path_and_query = parsed.path().to_string();
    if path_and_query.is_empty() {
        path_and_query.push('/');
    }
    if let Some(q) = parsed.query() {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }
    let mut head_buf = format!("{} {} HTTP/1.0\r\n", req.method, path_and_query);
    for (name, value) in &req.headers {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "proxy-authorization" | "proxy-connection" | "connection" | "keep-alive"
        ) {
            continue;
        }
        head_buf.push_str(&format!("{name}: {value}\r\n"));
    }
    head_buf.push_str("Connection: close\r\n\r\n");
    if upstream.write_all(head_buf.as_bytes()).is_err() {
        return;
    }
    let mut remaining = length;
    let mut buf = [0u8; 65536];
    while remaining > 0 {
        let to_read = remaining.min(buf.len());
        match reader.read(&mut buf[..to_read]) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if upstream.write_all(&buf[..n]).is_err() {
                    return;
                }
                remaining -= n;
            }
        }
    }
    let _ = upstream.set_read_timeout(Some(Duration::from_secs(120)));
    loop {
        match upstream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if stream.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        }
    }
    let _ = stream.flush();
}

// --- ControlServer (Unix domain socket) ------------------------------------

pub type InitiatorFn = Arc<dyn Fn(i32) -> Option<String> + Send + Sync>;

pub struct ControlServer {
    pub path: PathBuf,
    stop: Arc<AtomicBool>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl ControlServer {
    pub fn start(
        guard: Arc<Guard>,
        path: PathBuf,
        initiator_fn: Option<InitiatorFn>,
    ) -> Result<Self, String> {
        if path.as_os_str().as_bytes().len() > 100 {
            return Err(
                "The BoxCop data folder path is too long for install-script protection".into(),
            );
        }
        let _ = fs::remove_file(&path);
        let listener = UnixListener::bind(&path).map_err(|e| e.to_string())?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = stop.clone();
        let init_fn = initiator_fn.unwrap_or_else(|| Arc::new(initiator));
        let handle = thread::Builder::new()
            .name("boxcop-script-control".to_string())
            .spawn(move || {
                for stream in listener.incoming() {
                    if stop_clone.load(Ordering::SeqCst) {
                        break;
                    }
                    let Ok(stream) = stream else {
                        continue;
                    };
                    let g = guard.clone();
                    let inf = init_fn.clone();
                    let _ = thread::Builder::new()
                        .name("boxcop-script-control-conn".to_string())
                        .spawn(move || handle_control_connection(stream, g, inf));
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(Self {
            path,
            stop,
            handle: Mutex::new(Some(handle)),
        })
    }

    pub fn shutdown(&self) {
        if !self.stop.swap(true, Ordering::SeqCst) {
            let _ = UnixStream::connect(&self.path);
        }
        if let Some(h) = self.handle.lock().unwrap().take() {
            let _ = h.join();
        }
        let _ = fs::remove_file(&self.path);
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn peer_pid(_stream: &UnixStream) -> Option<i32> {
    #[cfg(target_os = "macos")]
    {
        let mut pid: libc::pid_t = 0;
        let mut len: libc::socklen_t = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
        // SOL_LOCAL = 0, LOCAL_PEERPID = 2 on macOS
        let rc = unsafe {
            libc::getsockopt(
                _stream.as_raw_fd(),
                0,
                2,
                (&mut pid as *mut libc::pid_t).cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc == 0 {
            Some(pid)
        } else {
            None
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

fn handle_control_connection(mut stream: UnixStream, guard: Arc<Guard>, initiator_fn: InitiatorFn) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let Ok(read_clone) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(read_clone);
    let Ok(Some(req)) = read_http_request(&mut reader) else {
        return;
    };
    let res: Result<Vec<u8>, ()> = (|| {
        if req.method != "POST" || req.target != "/run" {
            return Err(());
        }
        let len: usize = req
            .header("Content-Length")
            .unwrap_or("0")
            .parse()
            .map_err(|_| ())?;
        if len > 8192 {
            return Err(());
        }
        let mut body = vec![0u8; len];
        reader.read_exact(&mut body).map_err(|_| ())?;
        let mut form = std::collections::HashMap::new();
        for (k, v) in url::form_urlencoded::parse(&body) {
            form.entry(k.into_owned()).or_insert_with(|| v.into_owned());
        }
        let agent = peer_pid(&stream).and_then(|pid| initiator_fn(pid));
        let token = guard.register(
            form.get("package").map(|s| s.as_str()),
            form.get("version").map(|s| s.as_str()),
            form.get("event").map(|s| s.as_str()),
            form.get("project").map(|s| s.as_str()),
            agent,
        );
        Ok(token.into_bytes())
    })();
    match res {
        Ok(body) => {
            let ls = body.len().to_string();
            let _ = write_http_response(
                &mut stream,
                200,
                None,
                &[("Content-Length", ls.as_str())],
                Some(&body),
            );
        }
        Err(()) => {
            let _ = write_http_response(
                &mut stream,
                400,
                None,
                &[("Content-Length", "0")],
                Some(b""),
            );
        }
    }
}

// --- Engine-owned ScriptRuntime --------------------------------------------

struct ScriptState {
    guard: Option<Arc<Guard>>,
    proxy: Option<ProxyServer>,
    control: Option<ControlServer>,
    message: Option<String>,
    initialized: bool,
    closed: bool,
}

pub struct ScriptRuntime {
    pub home: PathBuf,
    pub directory: PathBuf,
    pub port: u16,
    pub allow_private: bool,
    pub ports: Vec<u16>,
    pub shell: PathBuf,
    available_fn: Arc<dyn Fn() -> bool + Send + Sync>,
    initiator_fn: Option<InitiatorFn>,
    state: Mutex<ScriptState>,
}

impl Default for ScriptRuntime {
    fn default() -> Self {
        Self::new(None, None, PORT, false, vec![80, 443], None, None)
    }
}

impl ScriptRuntime {
    pub fn new(
        home: Option<PathBuf>,
        directory: Option<PathBuf>,
        port: u16,
        allow_private: bool,
        ports: Vec<u16>,
        available_fn: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
        initiator_fn: Option<InitiatorFn>,
    ) -> Self {
        let home = home.unwrap_or_else(home_dir);
        let directory = directory.unwrap_or_else(state_directory);
        let shell = directory.join("boxcop-script-shell");
        Self {
            home,
            directory,
            port,
            allow_private,
            ports,
            shell,
            available_fn: available_fn.unwrap_or_else(|| Arc::new(sandbox_available)),
            initiator_fn,
            state: Mutex::new(ScriptState {
                guard: None,
                proxy: None,
                control: None,
                message: None,
                initialized: false,
                closed: false,
            }),
        }
    }

    pub fn has_proxy(&self) -> bool {
        self.state.lock().unwrap().proxy.is_some()
    }

    pub fn proxy_port(&self) -> Option<u16> {
        self.state.lock().unwrap().proxy.as_ref().map(|p| p.port)
    }

    pub fn status(&self) -> Value {
        let st = self.state.lock().unwrap();
        self.status_locked(&st)
    }

    fn status_locked(&self, st: &ScriptState) -> Value {
        let (managed, configured) =
            routing_status(&self.home, &self.shell).unwrap_or((true, false));
        let listening = st.proxy.is_some();
        let (blocked, exceptions) = match st.guard {
            Some(ref g) => g.snapshot(),
            None => (Vec::new(), Vec::new()),
        };
        let summary = st.message.clone().unwrap_or_else(|| {
            if listening && configured {
                "Install scripts can only reach approved destinations".to_string()
            } else if configured {
                "Install scripts are contained with no network until BoxCop protection starts"
                    .to_string()
            } else if managed {
                "Install-script routing needs review".to_string()
            } else {
                "Ready to enable".to_string()
            }
        });
        json!({
            "routed": managed,
            "active": listening && configured,
            "summary": summary,
            "blocked": blocked,
            "exceptions": exceptions,
        })
    }

    pub fn command(&self, action: &str, package: &str, host: &str) -> Value {
        let mut st = self.state.lock().unwrap();
        if !st.closed {
            let mut effective = action;
            if effective != "status" {
                st.message = None;
            }
            if effective == "status" && !st.initialized {
                st.initialized = true;
                if routing_status(&self.home, &self.shell)
                    .map(|(managed, _)| managed)
                    .unwrap_or(false)
                {
                    effective = "enable";
                }
            }
            let res: Result<(), String> = match effective {
                "enable" => self.enable_locked(&mut st),
                "disable" => disable_routing(&self.home, &self.directory).map(|()| {
                    self.stop_locked(&mut st);
                    st.message = None;
                }),
                "allow" | "revoke" => {
                    if let Some(ref g) = st.guard {
                        g.change(effective, package, host)
                    } else {
                        Guard::new(
                            &self.directory,
                            self.allow_private,
                            self.ports.clone(),
                            None,
                        )
                        .change(effective, package, host)
                    }
                }
                _ => Ok(()),
            };
            if let Err(err) = res {
                st.message = Some(err);
            }
        }
        self.status_locked(&st)
    }

    fn enable_locked(&self, st: &mut ScriptState) -> Result<(), String> {
        if !(self.available_fn)() {
            return Err(
                "Install-script protection needs the macOS sandbox, which is unavailable here"
                    .into(),
            );
        }
        private_directory(&self.directory).map_err(|e| e.to_string())?;
        atomic_write(
            &self.directory.join("profile.sb"),
            profile(&self.home, &self.directory, self.port, REGISTRY_PORT).as_bytes(),
        )
        .map_err(|e| e.to_string())?;

        // Write wrapper executable atomically with 0o755 before renaming into place.
        let tmp_shell = self
            .directory
            .join(format!(".boxcop-script-shell.{}", random_hex(4)));
        let c_tmp = CString::new(tmp_shell.as_os_str().as_bytes())
            .map_err(|_| "Invalid shell path".to_string())?;
        let fd = unsafe {
            libc::open(
                c_tmp.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC,
                0o700 as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error().to_string());
        }
        let write_res = (|| -> io::Result<()> {
            let mut file = unsafe { File::from_raw_fd(fd) };
            file.write_all(wrapper(&self.directory, self.port, REGISTRY_PORT).as_bytes())?;
            file.flush()?;
            unsafe {
                libc::fchmod(file.as_raw_fd(), 0o755);
            }
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_shell);
            return Err(e.to_string());
        }
        if let Err(e) = fs::rename(&tmp_shell, &self.shell) {
            let _ = fs::remove_file(&tmp_shell);
            return Err(e.to_string());
        }

        if st.proxy.is_none() {
            let guard = Arc::new(Guard::new(
                &self.directory,
                self.allow_private,
                self.ports.clone(),
                Some(EventLog::new(self.directory.join(CONTAINMENT_LOG))),
            ));
            let proxy = match ProxyServer::start(guard.clone(), self.port) {
                Ok(p) => p,
                Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
                    return Err(format!(
                        "Port {} is already in use; close the other instance of BoxCop and retry",
                        self.port
                    ));
                }
                Err(e) => {
                    return Err(format!(
                        "Install-script protection failed ({e}). Retry or disable it."
                    ));
                }
            };
            let control = match ControlServer::start(
                guard.clone(),
                self.directory.join("control.sock"),
                self.initiator_fn.clone(),
            ) {
                Ok(c) => c,
                Err(err) => {
                    proxy.shutdown();
                    return Err(err);
                }
            };
            st.guard = Some(guard);
            st.proxy = Some(proxy);
            st.control = Some(control);
        }
        if let Err(err) = enable_routing(&self.home, &self.directory, &self.shell) {
            self.stop_locked(st);
            return Err(err);
        }
        st.message = None;
        Ok(())
    }

    fn stop_locked(&self, st: &mut ScriptState) {
        if let Some(proxy) = st.proxy.take() {
            proxy.shutdown();
        }
        if let Some(control) = st.control.take() {
            control.shutdown();
        }
    }

    pub fn close(&self) {
        let mut st = self.state.lock().unwrap();
        st.closed = true;
        self.stop_locked(&mut st);
    }
}
