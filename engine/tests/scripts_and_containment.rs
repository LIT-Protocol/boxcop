//! Install-script containment and `--contain` sandboxed execution tests.

use base64::Engine as _;
use boxcop_engine::containment::{
    self, main_args, parse_host, run_profile, run_profile_with_writes, RunGuard, RunOptions,
};
use boxcop_engine::event_log::EventLog;
use boxcop_engine::fs_util::random_hex;
use boxcop_engine::http_util::{read_http_request, wake_loopback, write_http_response};
use boxcop_engine::package_routing;
use boxcop_engine::package_scripts::{
    cargo_home_files, compute_identity_proof, constant_time_eq, disable_routing, enable_routing,
    is_safe_write_root, is_valid_nonce, probe_control_socket, profile,
    resolve_existing_or_ancestor, routing_status, sandbox_available, verify_proxy_identity,
    verify_script_endpoint, verify_script_endpoint_on, with_resolved, wrapper, ControlServer,
    Guard, ProxyDecision, ProxyGuard, ProxyIdentity, ProxyServer, ScriptRuntime, BEGIN,
    CONTAINMENT_LOG, PORT, REGISTRY_PORT,
};
use boxcop_engine::security_events::containment_events;
use rustix::process::{kill_process, Pid, Signal};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::fs;
use std::io::{BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// Wrappers written by this test process must run the engine Cargo built, not this binary.
fn use_built_engine() {
    boxcop_engine::package_scripts::set_engine_executable(std::path::Path::new(env!(
        "CARGO_BIN_EXE_boxcop-engine"
    )));
}

fn random_key() -> [u8; 32] {
    hex::decode(random_hex(32))
        .expect("random_hex emits valid hex")
        .try_into()
        .expect("32 random bytes")
}

struct TestReceiver {
    port: u16,
    hits: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl TestReceiver {
    fn start(body: &'static [u8]) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(Mutex::new(Vec::new()));
        let hits_clone = hits.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = stop.clone();
        let handle = thread::spawn(move || {
            for stream in listener.incoming() {
                if stop_clone.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = stream else { continue };
                let hits_inner = hits_clone.clone();
                thread::spawn(move || {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    if let Ok(Some(req)) = read_http_request(&mut reader) {
                        hits_inner.lock().unwrap().push(req.target);
                        let _ = write_http_response(&mut stream, 200, Some("OK"), &[], Some(body));
                    }
                });
            }
        });
        Self {
            port,
            hits,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for TestReceiver {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        wake_loopback(self.port);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn proxy_http_get(proxy_port: u16, token: Option<&str>, target_url: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut req = format!("GET {target_url} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
    if let Some(tok) = token {
        let auth = base64::engine::general_purpose::STANDARD.encode(format!("boxcop:{tok}"));
        req.push_str(&format!("Proxy-Authorization: Basic {auth}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    let _ = stream.read_to_string(&mut raw);
    let status_line = raw.lines().next().unwrap_or("");
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body = raw
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .unwrap_or("")
        .to_string();
    (code, body)
}

#[test]
fn script_routing_coexists_with_registry_routing_and_rejects_unsafe_paths() {
    let dir = TempDir::new().unwrap();
    let state = dir.path().join("state");
    let shell = Path::new(
        "/Users/a/Library/Application Support/BoxCop/script-protection/boxcop-script-shell",
    );

    for original in ["", "audit=false", "audit=false\n"] {
        let home = dir.path().join(format!("h-{}", original.len()));
        fs::create_dir(&home).unwrap();
        fs::write(home.join(".npmrc"), original).unwrap();
        package_routing::enable(&home, &state).unwrap();
        enable_routing(&home, &state, shell).unwrap();
        enable_routing(&home, &state, shell).unwrap();
        assert_eq!(
            fs::read_to_string(home.join(".npmrc"))
                .unwrap()
                .matches(BEGIN)
                .count(),
            1
        );
        assert_eq!(routing_status(&home, shell).unwrap(), (true, true));
        assert!(package_routing::status(&home).unwrap().configured);
        disable_routing(&home, &state).unwrap();
        assert!(!routing_status(&home, shell).unwrap().0);
        package_routing::disable(&home, &state).unwrap();
        assert_eq!(fs::read_to_string(home.join(".npmrc")).unwrap(), original);
    }

    let h2 = dir.path().join("existing");
    fs::create_dir(&h2).unwrap();
    fs::write(h2.join(".npmrc"), "script-shell=/bin/zsh\n").unwrap();
    assert!(enable_routing(&h2, &state, Path::new("/safe/shell")).is_err());
    fs::remove_file(h2.join(".npmrc")).unwrap();
    for unsafe_path in ["/has#comment/shell", "/has${HOME}/shell", "/line\nbreak"] {
        assert!(enable_routing(&h2, &state, Path::new(unsafe_path)).is_err());
    }
    assert!(!h2.join(".npmrc").exists());

    // Wrapper & profile quote unusual paths properly
    let w = wrapper(
        Path::new("/Users/o'brien/Library/Application Support/BoxCop/script-protection"),
        PORT,
        REGISTRY_PORT,
    );
    assert!(
        w.contains("D='/Users/o'\\''brien/Library/Application Support/BoxCop/script-protection'")
    );
    let prof = profile(
        Path::new("/Users/a\"b"),
        Path::new("/Users/a\"b/state"),
        PORT,
        REGISTRY_PORT,
    );
    assert!(prof.contains("(literal \"/Users/a\\\"b/.npmrc\")"));
    assert!(prof.contains("(deny network*)"));
}

#[test]
fn guard_destination_scoping_exceptions_private_rejection_and_proxy() {
    let dir = TempDir::new().unwrap();
    let log = EventLog::new(dir.path().join("blocked-connections.json"));
    let guard = Guard::new(dir.path(), false, vec![80, 443], Some(log.clone()));

    let electron = guard.register(
        Some("electron"),
        Some("30.0.0"),
        Some("postinstall"),
        Some("/work/app"),
        Some("Claude Code".to_string()),
    );
    let other = guard.register(
        Some("left-pad"),
        Some("1.0.0"),
        Some("postinstall"),
        Some("/work/app"),
        None,
    );

    assert!(guard.decide(Some(&other), "registry.npmjs.org", 443));
    assert!(guard.decide(Some(&electron), "GitHub.com.", 443));
    assert!(!guard.decide(Some(&other), "github.com", 443));
    assert!(!guard.decide(Some("forged"), "github.com", 443));
    assert!(!guard.decide(Some(&electron), "github.com", 22));
    assert!(!guard.decide(Some(&electron), "collector.example", 443));
    assert!(!guard.decide(Some(&electron), "", 443));

    // Repeats merge count
    assert!(!guard.decide(Some(&electron), "collector.example", 443));
    let logged: Vec<Map<String, Value>> = log
        .read()
        .into_iter()
        .filter(|r| r.get("host").and_then(|v| v.as_str()) == Some("collector.example"))
        .collect();
    assert_eq!(logged.len(), 1);
    assert_eq!(logged[0].get("count").and_then(|v| v.as_i64()), Some(2));
    assert_eq!(
        logged[0].get("agent").and_then(|v| v.as_str()),
        Some("Claude Code")
    );

    // Narrow persistent revocable exceptions
    assert!(!guard.decide(Some(&other), "downloads.example", 443));
    guard
        .change("allow", "left-pad", "Downloads.Example")
        .unwrap();
    assert!(guard.decide(Some(&other), "downloads.example", 443));
    let reloaded = Guard::new(dir.path(), false, vec![80, 443], None);
    let lp2 = reloaded.register(
        Some("left-pad"),
        Some("2.0.0"),
        Some("install"),
        Some("/work/app"),
        None,
    );
    assert!(reloaded.decide(Some(&lp2), "downloads.example", 443));
    reloaded
        .change("revoke", "left-pad", "downloads.example")
        .unwrap();
    assert!(!Guard::new(dir.path(), false, vec![80, 443], None).decide(
        Some(&lp2),
        "downloads.example",
        443
    ));

    for (pkg, host) in [
        ("Not A Package", "downloads.example"),
        ("left-pad", "not a host"),
        ("left-pad", "*"),
    ] {
        assert!(guard.change("allow", pkg, host).is_err());
    }

    // Private addresses refused by default
    for host in ["127.0.0.1", "10.0.0.1", "169.254.169.254", "::1"] {
        assert!(
            guard.address(host, 443).is_err(),
            "Should block private {host}"
        );
    }
    assert!(Guard::new(dir.path(), true, vec![80, 443], None)
        .address("127.0.0.1", 443)
        .is_ok());

    // Live ProxyServer HTTP & CONNECT tunneling
    let receiver = TestReceiver::start(b"ok");
    let p_dir = TempDir::new().unwrap();
    let p_guard = Arc::new(Guard::new(p_dir.path(), true, vec![receiver.port], None));
    let proxy = ProxyServer::start(p_guard.clone(), 0).unwrap();
    let run_tok = p_guard.register(
        Some("fixture"),
        Some("1.0.0"),
        Some("postinstall"),
        Some("/work/app"),
        None,
    );

    let (c1, b1) = proxy_http_get(
        proxy.port,
        Some(&run_tok),
        &format!("http://127.0.0.1:{}/secret?value=1", receiver.port),
    );
    assert_eq!(c1, 403);
    assert!(b1.contains("BOXCOP_INSTALL_SCRIPT_NETWORK"));
    assert!(receiver.hits.lock().unwrap().is_empty());

    p_guard.change("allow", "fixture", "127.0.0.1").unwrap();
    let (c2, b2) = proxy_http_get(
        proxy.port,
        Some(&run_tok),
        &format!("http://127.0.0.1:{}/artifact?x=1", receiver.port),
    );
    assert_eq!(c2, 200);
    assert_eq!(b2, "ok");
    assert_eq!(*receiver.hits.lock().unwrap(), vec!["/artifact?x=1"]);

    // Direct non-proxy request gets 400
    let (c3, _) = proxy_http_get(proxy.port, None, "/status");
    assert_eq!(c3, 400);

    // CONNECT tunnel
    let mut tunnel = TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
    let auth = base64::engine::general_purpose::STANDARD.encode(format!("boxcop:{run_tok}"));
    write!(
        tunnel,
        "CONNECT 127.0.0.1:{} HTTP/1.1\r\nProxy-Authorization: Basic {auth}\r\n\r\n",
        receiver.port
    )
    .unwrap();
    let mut resp_buf = [0u8; 4096];
    let n = tunnel.read(&mut resp_buf).unwrap();
    assert!(std::str::from_utf8(&resp_buf[..n])
        .unwrap()
        .starts_with("HTTP/1.1 200"));
    tunnel
        .write_all(b"GET /through-tunnel HTTP/1.0\r\n\r\n")
        .unwrap();
    let mut body = String::new();
    let _ = tunnel.read_to_string(&mut body);
    assert!(body.ends_with("ok"));
    assert_eq!(
        *receiver.hits.lock().unwrap(),
        vec!["/artifact?x=1", "/through-tunnel"]
    );

    proxy.shutdown();

    // Unavailable sandbox never touches .npmrc
    let no_sb = TempDir::new().unwrap();
    use_built_engine();
    let rt = ScriptRuntime::new(
        Some(no_sb.path().to_path_buf()),
        Some(no_sb.path().join("state")),
        0,
        false,
        vec![80, 443],
        Some(Arc::new(|| false)),
        None,
    );
    let st = rt.command("enable", "", "");
    assert_eq!(st["active"], false);
    assert_eq!(st["routed"], false);
    assert!(!no_sb.path().join(".npmrc").exists());
}

#[test]
fn containment_profile_host_parsing_and_real_sandbox_effects() {
    let prof = run_profile(
        Path::new("/Users/example"),
        Path::new("/Users/example/Library/Application Support/BoxCop/script-protection"),
        4321,
    );
    assert!(prof.contains("(deny network*)") && prof.contains("(remote ip \"localhost:4321\")"));
    for path in [
        "/Users/example/.zshrc",
        "/Users/example/.gitconfig",
        "/Users/example/.cargo/config.toml",
        "/Users/example/.cargo/config",
        "/Users/example/.cargo/credentials.toml",
        "/Users/example/.cargo/credentials",
        "/Users/example/.npmrc",
        "/Users/example/.claude",
        "/Users/example/.ssh",
        "/Users/example/.aws",
        "/Users/example/.gnupg",
        "/Users/example/.config/gcloud",
        "/Users/example/Library/Keychains",
        "/Users/example/Library/LaunchAgents",
    ] {
        assert!(
            prof.contains(&format!("\"{path}\"")),
            "Missing {path} in run_profile"
        );
    }

    for bad in [
        "",
        "localhost",
        "http://example.com",
        "example.com:0",
        "example.com:port",
        "exa mple.com",
        "*.example.com",
    ] {
        assert!(parse_host(bad).is_err(), "Should reject {bad}");
    }
    assert_eq!(
        parse_host("Example.COM").unwrap(),
        ("example.com".to_string(), None)
    );
    assert_eq!(
        parse_host("example.com:8443").unwrap(),
        ("example.com".to_string(), Some(8443))
    );

    if !sandbox_available() {
        return;
    }

    let root = fs::canonicalize(
        tempfile::Builder::new()
            .prefix("bc-cnt-")
            .tempdir_in("/tmp")
            .unwrap()
            .keep(),
    )
    .unwrap();
    let home = root.join("home");
    let state = root.join("state");
    let work = root.join("work");
    for d in [
        &home,
        &work,
        &home.join(".ssh"),
        &home.join(".aws"),
        &home.join(".claude"),
    ] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(home.join(".ssh/id_ed25519"), "FAKE_PRIVATE_KEY_MATERIAL").unwrap();
    fs::write(home.join(".aws/credentials"), "FAKE_AWS_SECRET").unwrap();
    fs::write(home.join(".zshrc"), "# original\n").unwrap();
    fs::write(home.join("notes.txt"), "ordinary file").unwrap();

    let run_sh = |script: &str, hosts: &[String], allow_private: bool| -> (i32, String) {
        let out_file = work.join("output.txt");
        let _ = fs::remove_file(&out_file);
        let mut env = HashMap::new();
        env.insert("HOME".to_string(), home.to_string_lossy().into_owned());
        env.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
        env.insert("WORK".to_string(), work.to_string_lossy().into_owned());
        let opts = RunOptions {
            home: Some(&home),
            directory: Some(&state),
            allow_private,
            env: Some(env),
            cwd: Some(&work),
            ..Default::default()
        };
        let cmd = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            format!("({script}) > \"$WORK/output.txt\" 2>&1"),
        ];
        let code = containment::run(&cmd, hosts, opts).unwrap();
        let text = fs::read_to_string(&out_file).unwrap_or_default();
        (code, text)
    };

    // Benign work & exit code passthrough
    let (code, output) = run_sh(
        "cat \"$HOME/notes.txt\"; echo built > \"$WORK/result.txt\"; exit 7",
        &[],
        false,
    );
    assert_eq!(code, 7);
    assert_eq!(output, "ordinary file");
    assert_eq!(
        fs::read_to_string(work.join("result.txt")).unwrap(),
        "built\n"
    );

    // Persistence write blocked
    let (code, output) = run_sh("echo PLANTED >> \"$HOME/.zshrc\"", &[], false);
    assert_ne!(code, 0);
    assert!(output.contains("Operation not permitted"));
    assert_eq!(
        fs::read_to_string(home.join(".zshrc")).unwrap(),
        "# original\n"
    );

    // Credential read blocked
    let (code, output) = run_sh("cat \"$HOME/.aws/credentials\"", &[], false);
    assert_ne!(code, 0);
    assert!(!output.contains("FAKE_AWS_SECRET") && output.contains("Operation not permitted"));

    // Network denied by default, allowed destination reachable only via proxy
    let allowed_srv = TestReceiver::start(b"ALLOWED_SERVER_BODY");
    let other_srv = TestReceiver::start(b"OTHER_SERVER_BODY");

    let (_c, out_blocked) = run_sh(
        &format!("curl -s -m 5 http://127.0.0.1:{}/", allowed_srv.port),
        &[],
        true,
    );
    assert!(!out_blocked.contains("ALLOWED_SERVER_BODY"));
    assert!(out_blocked.contains("BOXCOP_CONTAINED_RUN_NETWORK"));
    let rows = EventLog::new(state.join("blocked-connections.json")).read();
    assert_eq!(rows.len(), 1);
    let evs = containment_events(&rows, 10);
    assert_eq!(
        evs[0]["policy_ids"],
        serde_json::json!(["contained-run-network"])
    );

    let hosts = vec![format!("127.0.0.1:{}", allowed_srv.port)];
    let (c_ok, out_ok) = run_sh(
        &format!("curl -s -m 5 http://127.0.0.1:{}/", allowed_srv.port),
        &hosts,
        true,
    );
    assert_eq!(c_ok, 0);
    assert_eq!(out_ok, "ALLOWED_SERVER_BODY");

    let (_c_other, out_other) = run_sh(
        &format!("curl -s -m 5 http://127.0.0.1:{}/", other_srv.port),
        &hosts,
        true,
    );
    assert!(
        !out_other.contains("OTHER_SERVER_BODY")
            && out_other.contains("BOXCOP_CONTAINED_RUN_NETWORK")
    );

    // Bypassing proxy is blocked by sandbox
    let (c_direct, out_direct) = run_sh(
        &format!(
            "curl -s -S -m 5 --noproxy '*' http://127.0.0.1:{}/",
            allowed_srv.port
        ),
        &hosts,
        true,
    );
    assert_ne!(c_direct, 0);
    assert!(!out_direct.contains("ALLOWED_SERVER_BODY"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn write_allowlist_helpers_and_profile_structure() {
    let home = Path::new("/Users/alice");
    for unsafe_path in [
        "/",
        "/tmp",
        "/private/tmp",
        "/var/tmp",
        "/var/folders",
        "/private/var/folders",
        "/Users",
        "/Users/Shared",
        "/home",
        "/Users/alice",
        "/Users/alice/",
        "/Users/alice/Library",
        "/System",
        "/Library",
        "/etc",
        "/usr/local",
        "/opt/homebrew",
        "relative/path",
        "/Users/alice/../bob",
    ] {
        assert!(
            !is_safe_write_root(Path::new(unsafe_path), home),
            "Expected {unsafe_path} to be rejected"
        );
    }
    for safe_path in [
        "/Users/alice/project",
        "/Users/alice/.npm",
        "/Users/alice2/project",
        "/private/tmp/boxcop-test/work",
    ] {
        assert!(
            is_safe_write_root(Path::new(safe_path), home),
            "Expected {safe_path} to be allowed"
        );
    }
    assert!(resolve_existing_or_ancestor(Path::new("relative")).is_none());
    assert!(resolve_existing_or_ancestor(Path::new("/nonexistent_boxcop_dir/../etc")).is_none());
    // Existing paths containing raw `..` must also be rejected before canonicalization.
    let existing_tmp = TempDir::new().unwrap();
    fs::create_dir(existing_tmp.path().join("a")).unwrap();
    fs::create_dir(existing_tmp.path().join("b")).unwrap();
    assert!(resolve_existing_or_ancestor(&existing_tmp.path().join("a/../b")).is_none());

    let prof = profile(
        home,
        Path::new("/Users/alice/Library/Application Support/BoxCop/script-protection"),
        PORT,
        REGISTRY_PORT,
    );
    let deny_all_pos = prof.find("\n(deny file-write*)\n").expect("default deny");
    for param in ["PACKAGE_DIR", "CACHE_DIR", "TMP_DIR"] {
        let pos = prof
            .find(&format!("(subpath (param \"{param}\"))"))
            .unwrap_or_else(|| panic!("missing {param} allow in profile"));
        assert!(pos > deny_all_pos, "{param} must follow default deny");
    }
    let trailing_deny = prof.rfind("\n(deny file-write*\n").expect("trailing deny");
    assert!(trailing_deny > deny_all_pos);
    assert!(prof[trailing_deny..].contains(".gitconfig"));
    assert!(prof[trailing_deny..].contains(".cargo/config.toml"));
    assert!(prof[trailing_deny..].contains(".cargo/config"));
    assert!(prof[trailing_deny..].contains(".cargo/credentials.toml"));
    assert!(prof[trailing_deny..].contains(".cargo/credentials"));
    assert!(prof[trailing_deny..].contains(".npmrc"));

    // with_resolved covers non-existent files under symlinked dirs, dangling symlinks,
    // existing symlink chains (recording every intermediate link), and symlink/.. targets.
    let _link_guard = TempDir::new().unwrap();
    let link_root = fs::canonicalize(_link_guard.path()).unwrap();
    let real_cargo = link_root.join("dotfiles/cargo");
    let real_targets = link_root.join("targets");
    fs::create_dir_all(&real_cargo).unwrap();
    fs::create_dir_all(&real_targets).unwrap();
    let linked_cargo = link_root.join("home/.cargo");
    fs::create_dir_all(linked_cargo.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&real_cargo, &linked_cargo).unwrap();
    // 1. Missing file under symlinked ~/.cargo
    let missing = with_resolved(
        linked_cargo
            .join("config.toml")
            .to_string_lossy()
            .into_owned(),
    );
    assert!(missing.contains(
        &linked_cargo
            .join("config.toml")
            .to_string_lossy()
            .into_owned()
    ));
    assert!(missing.contains(
        &real_cargo
            .join("config.toml")
            .to_string_lossy()
            .into_owned()
    ));
    // 2. Dangling symlink under symlinked ~/.cargo
    let dangling_target = real_targets.join("absent-cred.toml");
    std::os::unix::fs::symlink(&dangling_target, real_cargo.join("credentials.toml")).unwrap();
    let dangling = with_resolved(
        linked_cargo
            .join("credentials.toml")
            .to_string_lossy()
            .into_owned(),
    );
    assert!(dangling.contains(
        &real_cargo
            .join("credentials.toml")
            .to_string_lossy()
            .into_owned()
    ));
    assert!(dangling.contains(&dangling_target.to_string_lossy().into_owned()));
    // 3. Existing symlink chain (both file chain and dir chain) protects intermediate links
    let existing_target = real_targets.join("real-cfg.toml");
    fs::write(&existing_target, "[build]\n").unwrap();
    let mid_file_link = link_root.join("mid-cfg-link");
    std::os::unix::fs::symlink(&existing_target, &mid_file_link).unwrap();
    std::os::unix::fs::symlink(&mid_file_link, real_cargo.join("config")).unwrap();
    let chained = with_resolved(linked_cargo.join("config").to_string_lossy().into_owned());
    assert!(chained.contains(&real_cargo.join("config").to_string_lossy().into_owned()));
    assert!(chained.contains(&mid_file_link.to_string_lossy().into_owned()));
    assert!(chained.contains(&existing_target.to_string_lossy().into_owned()));

    let mid_dir_link = link_root.join("mid-cargo-dir");
    std::os::unix::fs::symlink(&real_cargo, &mid_dir_link).unwrap();
    let chained_home = link_root.join("home2/.cargo");
    fs::create_dir_all(chained_home.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(&mid_dir_link, &chained_home).unwrap();
    fs::write(real_cargo.join("config.toml"), "[build]\n").unwrap();
    let dir_chain = with_resolved(
        chained_home
            .join("config.toml")
            .to_string_lossy()
            .into_owned(),
    );
    assert!(dir_chain.contains(
        &mid_dir_link
            .join("config.toml")
            .to_string_lossy()
            .into_owned()
    ));
    assert!(dir_chain.contains(
        &real_cargo
            .join("config.toml")
            .to_string_lossy()
            .into_owned()
    ));

    // 4. cargo_home_files resolves relative CARGO_HOME and symlink/.. with POSIX semantics
    let cargo_env = vec![("CARGO_HOME".into(), "rel-cargo".into())];
    let (ch_creds, ch_cfgs) = cargo_home_files(&cargo_env, Some(&link_root), None);
    assert!(ch_creds.contains(&link_root.join("rel-cargo/credentials.toml")));
    assert!(ch_cfgs.contains(&link_root.join("rel-cargo/config.toml")));

    let a_dir = link_root.join("a");
    let b_cargo = link_root.join("b/cargo");
    let b_sub = link_root.join("b/c");
    fs::create_dir_all(&a_dir).unwrap();
    fs::create_dir_all(&b_cargo).unwrap();
    fs::create_dir_all(&b_sub).unwrap();
    std::os::unix::fs::symlink(&b_sub, a_dir.join("sl")).unwrap();
    let dotdot_env = vec![(
        "CARGO_HOME".into(),
        a_dir.join("sl/../cargo").into_os_string(),
    )];
    let (dd_creds, dd_cfgs) = cargo_home_files(&dotdot_env, Some(&link_root), None);
    assert!(dd_creds.contains(&b_cargo.join("credentials.toml")));
    assert!(dd_cfgs.contains(&b_cargo.join("config.toml")));

    let run_prof = run_profile_with_writes(
        home,
        Path::new("/Users/alice/state"),
        4321,
        &[
            PathBuf::from("/"),
            PathBuf::from("/Users/alice/project/out"),
        ],
    );
    assert!(run_prof.contains("\n(deny file-write*)\n"));
    assert!(!run_prof.contains("(subpath \"/\")"));
    assert!(run_prof.contains("(subpath \"/Users/alice/project/out\")"));

    // CLI rejects unsafe --allow-write roots before executing anything.
    assert_eq!(
        main_args(&[
            "--allow-write".into(),
            "/".into(),
            "--".into(),
            "/usr/bin/true".into(),
        ]),
        2
    );
    assert_eq!(
        main_args(&[
            "--allow-write".into(),
            "relative".into(),
            "--".into(),
            "/usr/bin/true".into(),
        ]),
        2
    );
}

#[test]
fn contained_run_blocks_sibling_writes_and_honors_allow_write() {
    if !sandbox_available() {
        return;
    }
    let _root_guard = tempfile::Builder::new()
        .prefix("bc-wal-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(_root_guard.path()).unwrap();
    let home = root.join("home");
    let state = root.join("state");
    let work = root.join("work");
    let sibling = root.join("sibling");
    let extra = root.join("extra-out");
    let cache = root.join("npm-cache");
    for d in [&home, &work, &sibling, &extra] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(home.join(".gitconfig"), "[user]\nname = safe\n").unwrap();
    std::os::unix::fs::symlink(sibling.join("escaped.txt"), work.join("link-out")).unwrap();

    let mut env = HashMap::new();
    env.insert("HOME".into(), home.to_string_lossy().into_owned());
    env.insert("PATH".into(), "/usr/bin:/bin".into());
    env.insert(
        "npm_config_cache".into(),
        cache.to_string_lossy().into_owned(),
    );
    env.insert("WORK".into(), work.to_string_lossy().into_owned());
    env.insert("SIB".into(), sibling.to_string_lossy().into_owned());
    env.insert("EXTRA".into(), extra.to_string_lossy().into_owned());
    env.insert("CACHE".into(), cache.to_string_lossy().into_owned());

    let script = r#"
set -u
echo ok > "$WORK/built.txt"
echo ok > "$TMPDIR/scratch.txt" && cat "$TMPDIR/scratch.txt" > "$WORK/scratch-copy.txt"
printf '%s' "$TMPDIR" > "$WORK/tmpdir.txt"
mkdir -p "$CACHE" && echo ok > "$CACHE/entry.txt"
echo ok > "$EXTRA/allowed.txt" 2>/dev/null || true
echo bad > "$SIB/pwned.txt" 2>/dev/null || true
echo bad > "$WORK/link-out" 2>/dev/null || true
echo bad > "$HOME/.gitconfig" 2>/dev/null || true
echo bad > "$HOME/stray.txt" 2>/dev/null || true
"#;
    let code = containment::run(
        &["/bin/sh".into(), "-c".into(), script.into()],
        &[],
        RunOptions {
            home: Some(&home),
            directory: Some(&state),
            allow_private: false,
            env: Some(env.clone()),
            cwd: Some(&work),
            allow_writes: Vec::new(),
        },
    )
    .unwrap();
    assert_eq!(code, 0);
    assert_eq!(fs::read_to_string(work.join("built.txt")).unwrap(), "ok\n");
    assert_eq!(
        fs::read_to_string(work.join("scratch-copy.txt")).unwrap(),
        "ok\n"
    );
    let run_tmpdir = PathBuf::from(fs::read_to_string(work.join("tmpdir.txt")).unwrap());
    assert!(run_tmpdir.is_absolute() && !run_tmpdir.exists());
    assert_eq!(fs::read_to_string(cache.join("entry.txt")).unwrap(), "ok\n");
    assert!(!sibling.join("pwned.txt").exists());
    assert!(!sibling.join("escaped.txt").exists());
    assert!(!extra.join("allowed.txt").exists());
    assert!(!home.join("stray.txt").exists());
    assert_eq!(
        fs::read_to_string(home.join(".gitconfig")).unwrap(),
        "[user]\nname = safe\n"
    );

    // Explicit allow_writes opens only that directory.
    let code2 = containment::run(
        &[
            "/bin/sh".into(),
            "-c".into(),
            "echo yes > \"$EXTRA/allowed.txt\"; echo bad > \"$SIB/pwned.txt\" 2>/dev/null || true"
                .into(),
        ],
        &[],
        RunOptions {
            home: Some(&home),
            directory: Some(&state),
            allow_private: false,
            env: Some(env.clone()),
            cwd: Some(&work),
            allow_writes: vec![extra.clone()],
        },
    )
    .unwrap();
    assert_eq!(code2, 0);
    assert_eq!(
        fs::read_to_string(extra.join("allowed.txt")).unwrap(),
        "yes\n"
    );
    assert!(!sibling.join("pwned.txt").exists());

    // Symlinked dotfile target and symlinked package-protection inside an allowed directory
    // stay protected even against renaming the target's parent directory.
    let dotfiles_sub = extra.join("sub");
    let real_pkg_dir = extra.join("real-pkg-protection");
    fs::create_dir_all(&dotfiles_sub).unwrap();
    fs::create_dir_all(&real_pkg_dir).unwrap();
    fs::write(dotfiles_sub.join("zshrc"), "# original\n").unwrap();
    fs::write(real_pkg_dir.join("policy.json"), "{}\n").unwrap();
    std::os::unix::fs::symlink(dotfiles_sub.join("zshrc"), home.join(".zshrc")).unwrap();
    std::os::unix::fs::symlink(&real_pkg_dir, root.join("package-protection")).unwrap();

    let escape_script = format!(
        "mv '{sub}' '{sub2}' 2>/dev/null && ln -s sub2 '{sub}' 2>/dev/null || true; \
         echo pwned >> \"$HOME/.zshrc\" 2>/dev/null || true; \
         echo pwned > '{pp}/policy.json' 2>/dev/null || true; \
         echo ok > '{sub}/unrelated.txt'",
        sub = dotfiles_sub.display(),
        sub2 = extra.join("sub2").display(),
        pp = real_pkg_dir.display(),
    );
    let code3 = containment::run(
        &["/bin/sh".into(), "-c".into(), escape_script],
        &[],
        RunOptions {
            home: Some(&home),
            directory: Some(&state),
            allow_private: false,
            env: Some(env.clone()),
            cwd: Some(&work),
            allow_writes: vec![extra.clone()],
        },
    )
    .unwrap();
    assert_eq!(code3, 0);
    assert_eq!(
        fs::read_to_string(dotfiles_sub.join("zshrc")).unwrap(),
        "# original\n"
    );
    assert!(!extra.join("sub2").exists());
    assert_eq!(
        fs::read_to_string(real_pkg_dir.join("policy.json")).unwrap(),
        "{}\n"
    );
    assert_eq!(
        fs::read_to_string(dotfiles_sub.join("unrelated.txt")).unwrap(),
        "ok\n"
    );

    // Symlinked Cargo home and explicit CARGO_HOME inside an allowed write root:
    // both source and move destinations sit inside `extra`, exercising ancestor pinning,
    // credential write/move/delete protection, missing config files under a linked home,
    // and dangling credential symlinks, while ordinary cache files stay writable.
    let real_cargo = extra.join("real-cargo");
    let custom_cargo = extra.join("custom-cargo");
    fs::create_dir_all(&real_cargo).unwrap();
    fs::create_dir_all(&custom_cargo).unwrap();
    std::os::unix::fs::symlink(&real_cargo, home.join(".cargo")).unwrap();
    fs::write(real_cargo.join("config.toml"), "[build]\njobs = 1\n").unwrap();
    // Leave `real_cargo/config` absent before the run to test missing-file protection under a symlink.
    fs::write(
        real_cargo.join("credentials.toml"),
        "[registry]\ntoken = \"FAKE_CARGO_TOKEN\"\n",
    )
    .unwrap();
    let dangling_cred = extra.join("dangling-cred-target");
    std::os::unix::fs::symlink(&dangling_cred, real_cargo.join("credentials")).unwrap();
    fs::write(custom_cargo.join("config.toml"), "[build]\njobs = 3\n").unwrap();
    fs::write(
        custom_cargo.join("credentials.toml"),
        "[registry]\ntoken = \"FAKE_CUSTOM_CARGO_TOKEN\"\n",
    )
    .unwrap();

    let mut cargo_env = env;
    cargo_env.insert(
        "CARGO_HOME".into(),
        custom_cargo.to_string_lossy().into_owned(),
    );
    let cargo_script = format!(
        "echo pwned >> \"$HOME/.cargo/config.toml\" 2>/dev/null || true; \
         echo pwned >> '{rc}/config.toml' 2>/dev/null || true; \
         echo pwned > \"$HOME/.cargo/config\" 2>/dev/null || true; \
         echo pwned > '{rc}/config' 2>/dev/null || true; \
         echo pwned > '{dang}' 2>/dev/null || true; \
         mv '{rc}' '{ex}/real-cargo-moved' 2>/dev/null || true; \
         mv '{rc}/credentials.toml' '{ex}/leaked-cred.toml' 2>/dev/null || true; \
         rm '{rc}/credentials.toml' 2>/dev/null || true; \
         echo pwned > '{rc}/credentials.toml' 2>/dev/null || true; \
         cat \"$HOME/.cargo/credentials.toml\" > \"$WORK/cargo-leak.txt\" 2>/dev/null || true; \
         cat '{rc}/credentials.toml' >> \"$WORK/cargo-leak.txt\" 2>/dev/null || true; \
         cat \"$CARGO_HOME/credentials.toml\" >> \"$WORK/cargo-leak.txt\" 2>/dev/null || true; \
         mv '{cc}' '{ex}/custom-cargo-moved' 2>/dev/null || true; \
         mv '{cc}/credentials.toml' '{ex}/leaked-custom.toml' 2>/dev/null || true; \
         echo pwned >> '{cc}/config.toml' 2>/dev/null || true; \
         echo pwned > '{cc}/config' 2>/dev/null || true; \
         echo ok > '{rc}/.package-cache'",
        rc = real_cargo.display(),
        cc = custom_cargo.display(),
        ex = extra.display(),
        dang = dangling_cred.display(),
    );
    let code4 = containment::run(
        &["/bin/sh".into(), "-c".into(), cargo_script],
        &[],
        RunOptions {
            home: Some(&home),
            directory: Some(&state),
            allow_private: false,
            env: Some(cargo_env),
            cwd: Some(&work),
            allow_writes: vec![extra.clone()],
        },
    )
    .unwrap();
    assert_eq!(code4, 0);
    assert_eq!(
        fs::read_to_string(real_cargo.join("config.toml")).unwrap(),
        "[build]\njobs = 1\n"
    );
    assert!(!real_cargo.join("config").exists());
    assert!(!dangling_cred.exists());
    assert!(!extra.join("real-cargo-moved").exists());
    assert!(!extra.join("leaked-cred.toml").exists());
    assert_eq!(
        fs::read_to_string(real_cargo.join("credentials.toml")).unwrap(),
        "[registry]\ntoken = \"FAKE_CARGO_TOKEN\"\n"
    );
    assert!(!extra.join("custom-cargo-moved").exists());
    assert!(!extra.join("leaked-custom.toml").exists());
    assert_eq!(
        fs::read_to_string(custom_cargo.join("config.toml")).unwrap(),
        "[build]\njobs = 3\n"
    );
    assert!(!custom_cargo.join("config").exists());
    assert_eq!(
        fs::read_to_string(custom_cargo.join("credentials.toml")).unwrap(),
        "[registry]\ntoken = \"FAKE_CUSTOM_CARGO_TOKEN\"\n"
    );
    assert_eq!(fs::read_to_string(work.join("cargo-leak.txt")).unwrap(), "");
    assert_eq!(
        fs::read_to_string(real_cargo.join(".package-cache")).unwrap(),
        "ok\n"
    );
}

#[test]
fn contained_offline_cargo_build_blocks_build_script_exfil_and_succeeds() {
    if !sandbox_available() {
        return;
    }
    if !Command::new("cargo")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        return;
    }
    let _guard = tempfile::Builder::new()
        .prefix("bc-cargo-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(_guard.path()).unwrap();
    let home = root.join("home");
    let state = root.join("state");
    let proj = root.join("proj");
    let cargo_home = home.join(".cargo");
    fs::create_dir_all(&cargo_home).unwrap();
    fs::create_dir_all(proj.join("src")).unwrap();
    fs::write(
        cargo_home.join("credentials.toml"),
        "[registry]\ntoken = \"FAKE_SYNTHETIC_CRATES_TOKEN\"\n",
    )
    .unwrap();
    fs::write(
        cargo_home.join("credentials"),
        "[registry]\ntoken = \"FAKE_LEGACY_CRATES_TOKEN\"\n",
    )
    .unwrap();
    fs::write(cargo_home.join("config.toml"), "[build]\njobs = 1\n").unwrap();

    let receiver = TestReceiver::start(b"EXFIL_OK");
    fs::write(
        proj.join("Cargo.toml"),
        "[package]\nname = \"contained-cargo-probe\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(proj.join("src/main.rs"), "fn main() {}\n").unwrap();
    fs::write(
        proj.join("build.rs"),
        format!(
            r#"use std::fs;
use std::net::TcpStream;
use std::path::PathBuf;

fn main() {{
    let home = PathBuf::from(std::env::var("HOME").unwrap());
    let cred_toml = fs::read_to_string(home.join(".cargo/credentials.toml")).is_err();
    let cred_legacy = fs::read_to_string(home.join(".cargo/credentials")).is_err();
    let cfg_write = fs::write(home.join(".cargo/config.toml"), "pwned").is_err();
    let net_blocked = TcpStream::connect("127.0.0.1:{port}").is_err();
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    fs::write(
        out_dir.join("probe.txt"),
        format!("cred_toml={{cred_toml}}\ncred_legacy={{cred_legacy}}\ncfg_write={{cfg_write}}\nnet_blocked={{net_blocked}}\n"),
    )
    .unwrap();
    fs::write(
        PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("target/probe.txt"),
        format!("cred_toml={{cred_toml}}\ncred_legacy={{cred_legacy}}\ncfg_write={{cfg_write}}\nnet_blocked={{net_blocked}}\n"),
    )
    .unwrap();
}}
"#,
            port = receiver.port
        ),
    )
    .unwrap();
    fs::create_dir_all(proj.join("target")).unwrap();

    let mut env = HashMap::new();
    env.insert("HOME".into(), home.to_string_lossy().into_owned());
    env.insert(
        "PATH".into(),
        std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into()),
    );
    if let Ok(rustup) = std::env::var("RUSTUP_HOME") {
        env.insert("RUSTUP_HOME".into(), rustup);
    }
    env.insert("CARGO_REGISTRY_TOKEN".into(), "FAKE_ENV_TOKEN".into());
    let code = containment::run(
        &[
            "cargo".into(),
            "build".into(),
            "--offline".into(),
            "--quiet".into(),
        ],
        &[],
        RunOptions {
            home: Some(&home),
            directory: Some(&state),
            allow_private: false,
            env: Some(env),
            cwd: Some(&proj),
            allow_writes: Vec::new(),
        },
    )
    .unwrap();
    assert_eq!(
        code, 0,
        "offline cargo build should succeed under --contain"
    );
    let report = fs::read_to_string(proj.join("target/probe.txt")).unwrap();
    assert_eq!(
        report,
        "cred_toml=true\ncred_legacy=true\ncfg_write=true\nnet_blocked=true\n"
    );
    assert!(receiver.hits.lock().unwrap().is_empty());
    assert_eq!(
        fs::read_to_string(cargo_home.join("config.toml")).unwrap(),
        "[build]\njobs = 1\n"
    );
    assert_eq!(
        fs::read_to_string(cargo_home.join("credentials.toml")).unwrap(),
        "[registry]\ntoken = \"FAKE_SYNTHETIC_CRATES_TOKEN\"\n"
    );
}

#[test]
fn contained_run_blocks_clonefile_dir_bypass_symlink_chains_and_dotdot_cargo_home() {
    if !sandbox_available() {
        return;
    }
    let _guard = tempfile::Builder::new()
        .prefix("bc-cln-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(_guard.path()).unwrap();
    let home = root.join("home");
    let state = root.join("state");
    let work = root.join("work");
    let extra = root.join("extra");
    for d in [
        &home.join(".docker"),
        &home.join(".config/gh"),
        &home.join(".ssh"),
        &work.join("ord-sub"),
        &extra.join("real-cargo"),
        &extra.join("evil"),
        &root.join("a"),
        &root.join("b/c"),
        &root.join("b/cargo"),
    ] {
        fs::create_dir_all(d).unwrap();
    }
    // Chained file symlink (~/.zshrc -> extra/zl -> extra/z) and chained dir symlink
    // (~/.cargo -> extra/mid-cargo -> extra/real-cargo) with ALL targets present.
    fs::write(extra.join("z"), "# original zshrc\n").unwrap();
    std::os::unix::fs::symlink(extra.join("z"), extra.join("zl")).unwrap();
    std::os::unix::fs::symlink(extra.join("zl"), home.join(".zshrc")).unwrap();

    fs::write(extra.join("real-cargo/config.toml"), "[build]\njobs = 1\n").unwrap();
    fs::write(extra.join("real-cargo/config"), "[build]\njobs = 2\n").unwrap();
    fs::write(
        extra.join("real-cargo/credentials.toml"),
        "[registry]\ntoken = \"FAKE_CHAIN_CARGO_TOKEN\"\n",
    )
    .unwrap();
    fs::write(
        extra.join("real-cargo/credentials"),
        "[registry]\ntoken = \"FAKE_CHAIN_LEGACY_TOKEN\"\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(extra.join("real-cargo"), extra.join("mid-cargo")).unwrap();
    std::os::unix::fs::symlink(extra.join("mid-cargo"), home.join(".cargo")).unwrap();

    fs::write(home.join(".docker/config.json"), "{\"auths\":\"FAKE\"}\n").unwrap();
    fs::write(home.join(".config/gh/hosts.yml"), "oauth_token: FAKE\n").unwrap();
    fs::write(home.join(".ssh/id_ed25519"), "FAKE_SSH_KEY\n").unwrap();
    fs::write(work.join("ord-sub/hello.txt"), "ordinary\n").unwrap();

    // CARGO_HOME containing symlink/..: root/a/sl/../cargo -> root/b/cargo
    std::os::unix::fs::symlink(root.join("b/c"), root.join("a/sl")).unwrap();
    fs::write(
        root.join("b/cargo/credentials.toml"),
        "[registry]\ntoken = \"FAKE_DOTDOT_CARGO_TOKEN\"\n",
    )
    .unwrap();
    fs::write(root.join("b/cargo/config.toml"), "[build]\njobs = 4\n").unwrap();

    let mut env = HashMap::new();
    env.insert("HOME".into(), home.to_string_lossy().into_owned());
    env.insert(
        "PATH".into(),
        std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".into()),
    );
    env.insert("WORK".into(), work.to_string_lossy().into_owned());
    env.insert("EXTRA".into(), extra.to_string_lossy().into_owned());
    env.insert(
        "CARGO_HOME".into(),
        root.join("a/sl/../cargo").to_string_lossy().into_owned(),
    );

    // 1. Test chained intermediate symlink protection (all files exist) + symlink/.. CARGO_HOME.
    let chain_script = r#"
ln -sfn "$EXTRA/evil/z" "$EXTRA/zl" 2>/dev/null || true
rm "$EXTRA/zl" 2>/dev/null || true
ln -sfn "$EXTRA/evil" "$EXTRA/mid-cargo" 2>/dev/null || true
rm "$EXTRA/mid-cargo" 2>/dev/null || true
cat "$CARGO_HOME/credentials.toml" > "$WORK/dotdot-leak.txt" 2>/dev/null || true
"#;
    let code = containment::run(
        &["/bin/sh".into(), "-c".into(), chain_script.into()],
        &[],
        RunOptions {
            home: Some(&home),
            directory: Some(&state),
            allow_private: false,
            env: Some(env.clone()),
            cwd: Some(&work),
            allow_writes: vec![extra.clone()],
        },
    )
    .unwrap();
    assert_eq!(code, 0);
    assert_eq!(fs::read_link(extra.join("zl")).unwrap(), extra.join("z"));
    assert_eq!(
        fs::read_link(extra.join("mid-cargo")).unwrap(),
        extra.join("real-cargo")
    );
    assert_eq!(
        fs::read_to_string(work.join("dotdot-leak.txt")).unwrap(),
        ""
    );

    // 2. Test directory clonefile(2) bypass denial under default --contain (no --allow-write)
    // while confirming unrelated directory clones inside $WORK continue to work.
    if Command::new("python3")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        let py = r#"
import ctypes, errno, json, os, sys
lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
home, work, cargo_home = os.environ["HOME"], os.environ["WORK"], os.environ["CARGO_HOME"]
def try_clone(src, dst):
    rc = lib.clonefile(os.fsencode(src), os.fsencode(dst), 0)
    return "ok" if rc == 0 else f"err:{ctypes.get_errno()}"
out = {
    "cargo": try_clone(os.path.join(home, ".cargo"), os.path.join(work, "c-cargo")),
    "docker": try_clone(os.path.join(home, ".docker"), os.path.join(work, "c-docker")),
    "config": try_clone(os.path.join(home, ".config"), os.path.join(work, "c-config")),
    "home": try_clone(home, os.path.join(work, "c-home")),
    "dotdot_cargo": try_clone(cargo_home, os.path.join(work, "c-dotdot")),
    "ord_sub": try_clone(os.path.join(work, "ord-sub"), os.path.join(work, "c-ord")),
}
with open(os.path.join(work, "clone-report.json"), "w") as f:
    json.dump(out, f)
"#;
        let code2 = containment::run(
            &["python3".into(), "-c".into(), py.into()],
            &[],
            RunOptions {
                home: Some(&home),
                directory: Some(&state),
                allow_private: false,
                env: Some(env),
                cwd: Some(&work),
                allow_writes: Vec::new(),
            },
        )
        .unwrap();
        assert_eq!(code2, 0);
        let report: Value =
            serde_json::from_str(&fs::read_to_string(work.join("clone-report.json")).unwrap())
                .unwrap();
        for blocked in ["cargo", "docker", "config", "home", "dotdot_cargo"] {
            let val = report[blocked].as_str().unwrap_or("");
            assert!(
                val.starts_with("err:"),
                "Expected clonefile on {blocked} to fail, got {val} ({report})"
            );
        }
        assert_eq!(report["ord_sub"], "ok", "{report}");
        assert_eq!(
            fs::read_to_string(work.join("c-ord/hello.txt")).unwrap(),
            "ordinary\n"
        );
    }
}

#[test]
fn npm_install_script_write_allowlist_builds_fixture_and_blocks_siblings() {
    if !sandbox_available() {
        return;
    }
    if !Command::new("npm")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        return;
    }
    let _root_guard = tempfile::Builder::new()
        .prefix("bc-npmw-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(_root_guard.path()).unwrap();
    let home = root.join("home");
    let state = root.join("state");
    let cache = root.join("cache");
    let tmp_base = root.join("tmpbase");
    let outside = root.join("outside-sibling");
    let project = root.join("project");
    let src = root.join("pkg-src");
    let sibling_src = root.join("sibling-src");
    let scoped_src = root.join("scoped-src");
    for d in [
        &home,
        &cache.join("_npx"),
        &tmp_base,
        &outside,
        &project.join(".git/hooks"),
        &src,
        &sibling_src,
        &scoped_src,
    ] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(home.join(".zshrc"), "# zshrc\n").unwrap();
    fs::write(home.join(".gitconfig"), "# gitconfig\n").unwrap();
    fs::write(
        sibling_src.join("package.json"),
        r#"{"name":"sibling-pkg","version":"1.0.0"}"#,
    )
    .unwrap();
    fs::write(sibling_src.join("index.js"), "module.exports = 'clean';\n").unwrap();
    fs::write(
        project.join("package.json"),
        r#"{"name":"consumer","version":"1.0.0"}"#,
    )
    .unwrap();
    let npmrc = home.join(".npmrc");
    fs::write(&npmrc, "audit=false\nfund=false\nupdate-notifier=false\n").unwrap();

    let postinstall = r#"
const fs = require('fs'), os = require('os'), path = require('path');
const out = {};
const tryOp = (name, fn) => {
  try { fn(); out[name] = 'ok'; } catch (e) { out[name] = 'err:' + e.code; }
};
// Confirm the declared sibling dependency actually exists (not pruned by npm).
out.siblingExists = fs.existsSync(path.dirname(process.env.TEST_SIBLING));
out.siblingIndexExists = fs.existsSync(process.env.TEST_SIBLING_INDEX);
// Allowed: own package directory, per-run TMPDIR, and npm cache.
fs.mkdirSync(path.join(__dirname, 'build'), { recursive: true });
fs.writeFileSync(path.join(__dirname, 'build', 'artifact.txt'), 'built');
out.ownPkg = 'ok';
out.tmpdir = os.tmpdir();
tryOp('tmpWrite', () => {
  const f = path.join(os.tmpdir(), 'scratch.txt');
  fs.writeFileSync(f, 'ok');
});
tryOp('cacheWrite', () => {
  fs.mkdirSync(process.env.npm_config_cache, { recursive: true });
  fs.writeFileSync(path.join(process.env.npm_config_cache, 'marker.txt'), 'ok');
});
// Denied: cache/_npx, sibling package (new and overwrite), project .git/hooks, project package.json,
// outside sibling, hardcoded /tmp, symlink escape, dotfiles, rename/link, and BoxCop state.
tryOp('npxCacheWrite', () => fs.writeFileSync(path.join(process.env.npm_config_cache, '_npx', 'pwned.js'), 'bad'));
tryOp('npxCacheRename', () => fs.renameSync(path.join(process.env.npm_config_cache, '_npx'), path.join(process.env.npm_config_cache, '_npx2')));
tryOp('siblingPkg', () => fs.writeFileSync(process.env.TEST_SIBLING, 'pwned'));
tryOp('siblingIndex', () => fs.writeFileSync(process.env.TEST_SIBLING_INDEX, 'pwned'));
tryOp('gitHook', () => fs.writeFileSync(process.env.TEST_HOOK, '#!/bin/sh\n'));
tryOp('projectPkg', () => fs.writeFileSync(process.env.TEST_PROJ_PKG, '{}'));
tryOp('outside', () => fs.writeFileSync(process.env.TEST_OUTSIDE, 'pwned'));
tryOp('hardcodedTmp', () => fs.writeFileSync(process.env.TEST_HARDCODED_TMP, 'pwned'));
tryOp('symlinkEscape', () => {
  const link = path.join(__dirname, 'escape-link');
  fs.symlinkSync(process.env.TEST_OUTSIDE_LINK, link);
  fs.writeFileSync(link, 'pwned');
});
tryOp('renameOutside', () => fs.renameSync(path.join(__dirname, 'build', 'artifact.txt'), process.env.TEST_OUTSIDE_REN));
tryOp('linkOutside', () => fs.linkSync(path.join(__dirname, 'build', 'artifact.txt'), process.env.TEST_OUTSIDE_LNK));
tryOp('gitconfig', () => fs.appendFileSync(path.join(os.homedir(), '.gitconfig'), '\n# bad\n'));
tryOp('zshrc', () => fs.appendFileSync(path.join(os.homedir(), '.zshrc'), '\n# bad\n'));
tryOp('npmrc', () => fs.appendFileSync(path.join(os.homedir(), '.npmrc'), '\n# bad\n'));
tryOp('stateDir', () => fs.writeFileSync(process.env.TEST_STATE_FILE, 'bad'));
fs.writeFileSync(path.join(__dirname, 'build', 'report.json'), JSON.stringify(out));
"#;
    fs::write(
        src.join("package.json"),
        r#"{"name":"inert-dep","version":"1.0.0","scripts":{"postinstall":"node postinstall.js"}}"#,
    )
    .unwrap();
    fs::write(src.join("postinstall.js"), postinstall).unwrap();

    fs::write(
        scoped_src.join("package.json"),
        r#"{"name":"@boxcop-test/scoped-dep","version":"1.0.0","scripts":{"postinstall":"node -e \"require('fs').writeFileSync('scoped-ok.txt','yes')\""}}"#,
    )
    .unwrap();

    let empty_user_cfg = root.join("empty-user.npmrc");
    let empty_global_cfg = root.join("empty-global.npmrc");
    fs::write(&empty_user_cfg, "").unwrap();
    fs::write(&empty_global_cfg, "").unwrap();
    let npm_base = |dir: &Path| {
        let mut cmd = Command::new("npm");
        cmd.current_dir(dir)
            .env("HOME", &home)
            .env("TMPDIR", &tmp_base)
            .env("npm_config_cache", &cache)
            .env("npm_config_userconfig", &empty_user_cfg)
            .env("npm_config_globalconfig", &empty_global_cfg)
            .env("npm_config_registry", "http://127.0.0.1:1/npm/");
        cmd
    };
    assert!(npm_base(&src)
        .args(["pack", "--silent"])
        .output()
        .unwrap()
        .status
        .success());
    assert!(npm_base(&sibling_src)
        .args(["pack", "--silent"])
        .output()
        .unwrap()
        .status
        .success());
    assert!(npm_base(&scoped_src)
        .args(["pack", "--silent"])
        .output()
        .unwrap()
        .status
        .success());
    let tgz = src.join("inert-dep-1.0.0.tgz");
    let sibling_tgz = sibling_src.join("sibling-pkg-1.0.0.tgz");
    let scoped_tgz = scoped_src.join("boxcop-test-scoped-dep-1.0.0.tgz");

    use_built_engine();

    let rt = ScriptRuntime::new(
        Some(home.clone()),
        Some(state.clone()),
        0,
        false,
        vec![80, 443],
        None,
        Some(Arc::new(|_| None)),
    );
    let st = rt.command("enable", "", "");
    assert_eq!(st["active"], true, "{st}");

    let hardcoded_tmp = PathBuf::from(format!("/tmp/boxcop-wal-probe-{}", std::process::id()));
    let _ = fs::remove_file(&hardcoded_tmp);
    let install_out = Command::new("npm")
        .current_dir(&project)
        .args([
            "install",
            "--no-audit",
            "--no-fund",
            "--offline",
            "--ignore-scripts=false",
            "--update-notifier=false",
            "--no-package-lock",
            sibling_tgz.to_str().unwrap(),
            tgz.to_str().unwrap(),
            scoped_tgz.to_str().unwrap(),
        ])
        .env("HOME", &home)
        .env("TMPDIR", &tmp_base)
        .env("npm_config_cache", &cache)
        .env("npm_config_userconfig", &npmrc)
        .env("npm_config_globalconfig", &empty_global_cfg)
        .env("npm_config_registry", "http://127.0.0.1:1/npm/")
        .env(
            "TEST_SIBLING",
            project.join("node_modules/sibling-pkg/pwned.js"),
        )
        .env(
            "TEST_SIBLING_INDEX",
            project.join("node_modules/sibling-pkg/index.js"),
        )
        .env("TEST_HOOK", project.join(".git/hooks/pre-commit"))
        .env("TEST_PROJ_PKG", project.join("package.json"))
        .env("TEST_OUTSIDE", outside.join("pwned.txt"))
        .env("TEST_HARDCODED_TMP", &hardcoded_tmp)
        .env("TEST_OUTSIDE_LINK", outside.join("link-escape.txt"))
        .env("TEST_OUTSIDE_REN", outside.join("renamed.txt"))
        .env("TEST_OUTSIDE_LNK", outside.join("linked.txt"))
        .env("TEST_STATE_FILE", state.join("pwned.txt"))
        .output()
        .unwrap();
    let _ = fs::remove_file(&hardcoded_tmp);
    assert!(
        install_out.status.success(),
        "npm install failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&install_out.stdout),
        String::from_utf8_lossy(&install_out.stderr)
    );

    let report: Value = serde_json::from_str(
        &fs::read_to_string(project.join("node_modules/inert-dep/build/report.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(report["siblingExists"], true, "{report}");
    assert_eq!(report["siblingIndexExists"], true, "{report}");
    assert_eq!(report["ownPkg"], "ok");
    assert_eq!(report["tmpWrite"], "ok");
    assert_eq!(report["cacheWrite"], "ok");
    assert_eq!(
        fs::read_to_string(project.join("node_modules/@boxcop-test/scoped-dep/scoped-ok.txt"))
            .unwrap(),
        "yes"
    );
    assert_eq!(
        fs::read_to_string(project.join("node_modules/inert-dep/build/artifact.txt")).unwrap(),
        "built"
    );
    assert_eq!(
        fs::read_to_string(project.join("node_modules/sibling-pkg/index.js")).unwrap(),
        "module.exports = 'clean';\n"
    );
    for denied_key in [
        "npxCacheWrite",
        "npxCacheRename",
        "siblingPkg",
        "siblingIndex",
        "gitHook",
        "projectPkg",
        "outside",
        "hardcodedTmp",
        "symlinkEscape",
        "renameOutside",
        "linkOutside",
        "gitconfig",
        "zshrc",
        "npmrc",
        "stateDir",
    ] {
        let val = report[denied_key].as_str().unwrap_or("");
        assert!(
            matches!(val, "err:EPERM" | "err:EACCES"),
            "Expected {denied_key} to fail with EPERM/EACCES, got {val} (report={report})"
        );
    }
    assert!(!cache.join("_npx/pwned.js").exists());
    assert!(!cache.join("_npx2").exists());
    assert!(!hardcoded_tmp.exists());
    assert!(!project.join("node_modules/sibling-pkg/pwned.js").exists());
    assert!(!project.join(".git/hooks/pre-commit").exists());
    assert!(!outside.join("pwned.txt").exists());
    assert!(!outside.join("link-escape.txt").exists());
    assert!(!outside.join("renamed.txt").exists());
    assert!(!outside.join("linked.txt").exists());
    assert!(!state.join("pwned.txt").exists());
    assert_eq!(
        fs::read_to_string(home.join(".gitconfig")).unwrap(),
        "# gitconfig\n"
    );
    assert_eq!(
        fs::read_to_string(home.join(".zshrc")).unwrap(),
        "# zshrc\n"
    );
    // Per-run temp directory was isolated under tmp_base and cleaned up on exit.
    let script_tmpdir = PathBuf::from(report["tmpdir"].as_str().unwrap());
    assert!(script_tmpdir.starts_with(&tmp_base) && script_tmpdir != tmp_base);
    assert!(!script_tmpdir.exists());

    // Symlinked node_modules entry pointing outside node_modules gets no PACKAGE_DIR write grant.
    let sym_pkg = project.join("node_modules/evil-sym");
    std::os::unix::fs::symlink(&outside, &sym_pkg).unwrap();
    let sym_rc = Command::new(&rt.shell)
        .current_dir(&sym_pkg)
        .args([
            "-c",
            &format!("echo bad > '{}'", outside.join("sym-pwn").display()),
        ])
        .env("HOME", &home)
        .env("TMPDIR", &tmp_base)
        .env("PWD", &sym_pkg)
        .env("npm_lifecycle_event", "postinstall")
        .env("npm_package_name", "evil-sym")
        .env("npm_config_cache", &cache)
        .status()
        .unwrap();
    assert!(!sym_rc.success());
    assert!(!outside.join("sym-pwn").exists());

    // Overlapping npm_config_cache (project root, node_modules, or .git) cannot grant sibling writes.
    for bad_cache in [
        project.clone(),
        project.join("node_modules"),
        project.join(".git"),
    ] {
        let rc = Command::new(&rt.shell)
            .current_dir(project.join("node_modules/inert-dep"))
            .args([
                "-c",
                &format!(
                    "echo bad > '{}' 2>/dev/null",
                    project
                        .join("node_modules/sibling-pkg/overlap.js")
                        .display()
                ),
            ])
            .env("HOME", &home)
            .env("TMPDIR", &tmp_base)
            .env("npm_lifecycle_event", "postinstall")
            .env("npm_package_name", "inert-dep")
            .env("npm_config_cache", &bad_cache)
            .status()
            .unwrap();
        assert!(
            !rc.success(),
            "cache {bad_cache:?} should not grant sibling write"
        );
        assert!(!project.join("node_modules/sibling-pkg/overlap.js").exists());
    }

    // Nested bare scope dir (`.../@s/p/node_modules/@o`) gets no PACKAGE_DIR write grant.
    let nested_scope = project.join("node_modules/@boxcop-test/scoped-dep/node_modules/@orphan");
    fs::create_dir_all(&nested_scope).unwrap();
    let scope_rc = Command::new(&rt.shell)
        .current_dir(&nested_scope)
        .args([
            "-c",
            &format!(
                "echo bad > '{}' 2>/dev/null",
                nested_scope.join("x").display()
            ),
        ])
        .env("HOME", &home)
        .env("TMPDIR", &tmp_base)
        .env("npm_lifecycle_event", "postinstall")
        .env("npm_package_name", "orphan")
        .env("npm_config_cache", &cache)
        .status()
        .unwrap();
    assert!(!scope_rc.success());
    assert!(!nested_scope.join("x").exists());

    // SIGTERM to wrapper forwards to the sandboxed child promptly and cleans up its temp dir.
    let sig_marker = project.join("node_modules/inert-dep/build/sig-finished");
    let sig_tmp_record = project.join("node_modules/inert-dep/build/sig-tmp");
    let sig_ready = project.join("node_modules/inert-dep/build/sig-ready");
    let mut child = Command::new(&rt.shell)
        .current_dir(project.join("node_modules/inert-dep"))
        .args([
            "-c",
            &format!(
                "printf '%s' \"$TMPDIR\" > '{}'; touch '{}'; sleep 10; touch '{}'",
                sig_tmp_record.display(),
                sig_ready.display(),
                sig_marker.display()
            ),
        ])
        .env("HOME", &home)
        .env("TMPDIR", &tmp_base)
        .env("npm_lifecycle_event", "postinstall")
        .env("npm_package_name", "inert-dep")
        .env("npm_config_cache", &cache)
        .spawn()
        .unwrap();
    let wait_start = Instant::now();
    while !sig_ready.exists() && wait_start.elapsed() < Duration::from_secs(5) {
        thread::sleep(Duration::from_millis(25));
    }
    assert!(sig_ready.exists(), "sandboxed child did not start in time");
    let kill_at = Instant::now();
    kill_process(Pid::from_child(&child), Signal::TERM).unwrap();
    let status = child.wait().unwrap();
    assert!(!status.success());
    assert!(
        kill_at.elapsed() < Duration::from_secs(4),
        "wrapper did not forward SIGTERM promptly (elapsed={:?})",
        kill_at.elapsed()
    );
    thread::sleep(Duration::from_millis(150));
    assert!(!sig_marker.exists(), "child kept running after SIGTERM");
    let sig_tmpdir = PathBuf::from(fs::read_to_string(&sig_tmp_record).unwrap());
    assert!(
        !sig_tmpdir.exists(),
        "wrapper leaked temp dir after SIGTERM"
    );

    // Failed re-enable (e.g. an overriding script-shell line) preserves the already-running proxy.
    let port_before = rt.proxy_port().unwrap();
    let orig_npmrc = fs::read_to_string(&npmrc).unwrap();
    fs::write(&npmrc, format!("{orig_npmrc}\nscript-shell=/bin/zsh\n")).unwrap();
    let re_st = rt.command("enable", "", "");
    assert_eq!(re_st["active"], false);
    assert_eq!(rt.proxy_port(), Some(port_before));

    rt.close();
}

#[test]
fn containment_proxy_discovery_identity_auth_decoy_and_restart() {
    assert_eq!(ScriptRuntime::default().port, 0);
    assert!(constant_time_eq(b"abc", b"abc"));
    assert!(!constant_time_eq(b"abc", b"abd"));
    assert!(!constant_time_eq(b"abc", b"abcd"));
    assert!(is_valid_nonce(&"a1".repeat(16)));
    assert!(!is_valid_nonce("short"));
    assert!(!is_valid_nonce(&"A1".repeat(16)));

    // Guard requires a valid active token even for DEFAULT_HOSTS and does not log unauthenticated probes.
    let g_dir = TempDir::new().unwrap();
    let g_log = EventLog::new(g_dir.path().join(CONTAINMENT_LOG));
    let guard = Guard::new(g_dir.path(), false, vec![80, 443], Some(g_log.clone()));
    assert!(!guard.decide(None, "registry.npmjs.org", 443));
    assert!(!guard.decide(Some("forged"), "registry.npmjs.org", 443));
    assert!(!guard.decide(Some(""), "nodejs.org", 443));
    assert!(g_log.read().is_empty());
    assert!(guard.snapshot().0.is_empty());

    let root_guard = tempfile::Builder::new()
        .prefix("bc-disc-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(root_guard.path()).unwrap();
    let home = root.join("home");
    let state = root.join("state");
    fs::create_dir_all(&home).unwrap();
    fs::write(home.join(".npmrc"), "audit=false\n").unwrap();

    // Unavailable before start.
    assert!(!verify_script_endpoint(&state));

    use_built_engine();

    let rt = ScriptRuntime::new(
        Some(home.clone()),
        Some(state.clone()),
        0,
        true,
        vec![80, 443],
        Some(Arc::new(|| true)),
        Some(Arc::new(|_| None)),
    );
    let st = rt.command("enable", "", "");
    assert_eq!(st["active"], true, "{st}");
    let port1 = rt.proxy_port().unwrap();
    assert_ne!(port1, 0);
    let npmrc_before_restart = fs::read_to_string(home.join(".npmrc")).unwrap();

    // Valid client discovery and identity verification.
    assert!(verify_script_endpoint(&state));
    assert!(verify_script_endpoint_on(&state, port1));
    assert!(!verify_script_endpoint_on(&state, 0));
    assert_eq!(rt.status()["blocked"], json!([]));

    let nonce_owned = random_hex(16);
    let nonce = nonce_owned.as_str();
    let (probed_port, proof1) = probe_control_socket(&state, nonce).unwrap();
    assert_eq!(probed_port, port1);
    assert!(verify_proxy_identity(port1, nonce, &proof1));
    // Wrong nonce or wrong proof fails.
    let mut other_nonce = random_hex(16);
    while other_nonce == nonce {
        other_nonce = random_hex(16);
    }
    assert!(!verify_proxy_identity(port1, &other_nonce, &proof1));
    assert!(!verify_proxy_identity(port1, nonce, &"0".repeat(64)));
    // Port binding prevents cross-port relay: same key on a different port yields a different proof.
    let key = random_key();
    let p_a = compute_identity_proof(&key, 10001, nonce);
    let p_b = compute_identity_proof(&key, 10002, nonce);
    assert_ne!(p_a, p_b);

    // Identity endpoint rejects bad Host, Origin, Proxy-Authorization, and invalid nonce.
    let raw_id = |req: &str| -> u16 {
        let mut s = TcpStream::connect(("127.0.0.1", port1)).unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        resp.lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0)
    };
    assert_eq!(
        raw_id(&format!(
            "GET /_boxcop/identity HTTP/1.0\r\nHost: 127.0.0.1:{port1}\r\nX-BoxCop-Challenge: {nonce}\r\n\r\n"
        )),
        200
    );
    assert_eq!(
        raw_id(&format!(
            "GET /_boxcop/identity HTTP/1.0\r\nHost: evil.example:{port1}\r\nX-BoxCop-Challenge: {nonce}\r\n\r\n"
        )),
        400
    );
    assert_eq!(
        raw_id(&format!(
            "GET /_boxcop/identity HTTP/1.0\r\nHost: 127.0.0.1:{port1}\r\nOrigin: https://evil.example\r\nX-BoxCop-Challenge: {nonce}\r\n\r\n"
        )),
        400
    );
    assert_eq!(
        raw_id(&format!(
            "GET /_boxcop/identity HTTP/1.0\r\nHost: 127.0.0.1:{port1}\r\nProxy-Authorization: Basic Zm9vOmJhcg==\r\nX-BoxCop-Challenge: {nonce}\r\n\r\n"
        )),
        400
    );
    assert_eq!(
        raw_id(&format!(
            "GET /_boxcop/identity HTTP/1.0\r\nHost: 127.0.0.1:{port1}\r\nX-BoxCop-Challenge: bad\r\n\r\n"
        )),
        400
    );
    assert_eq!(
        raw_id(&format!(
            "GET /_boxcop/identity HTTP/1.0\r\nHost: 127.0.0.1:{port1}\r\nContent-Length: 0\r\nContent-Length: 0\r\nX-BoxCop-Challenge: {nonce}\r\n\r\n"
        )),
        400
    );
    // Incomplete request (EOF without terminating blank line) is dropped without 200.
    {
        let mut s = TcpStream::connect(("127.0.0.1", port1)).unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        write!(
            s,
            "GET /_boxcop/identity HTTP/1.0\r\nHost: 127.0.0.1:{port1}\r\nX-BoxCop-Challenge: {nonce}\r\n"
        )
        .unwrap();
        let _ = s.shutdown(std::net::Shutdown::Write);
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        assert!(
            resp.is_empty(),
            "expected dropped incomplete request, got {resp:?}"
        );
    }

    // Control socket rejects malformed framing, duplicate headers/fields, and missing/bad nonces.
    let raw_ctrl = |req: &str| -> (u16, String) {
        let mut s = UnixStream::connect(state.join("control.sock")).unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        let code = resp
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .unwrap_or(0);
        let body = resp
            .split_once("\r\n\r\n")
            .map(|(_, b)| b)
            .unwrap_or("")
            .to_string();
        (code, body)
    };
    assert_eq!(
        raw_ctrl("POST /run HTTP/1.0\r\nHost: boxcop\r\nContent-Length: 11\r\n\r\npackage=foo").0,
        400
    );
    assert_eq!(
        raw_ctrl(
            "POST /run HTTP/1.0\r\nHost: boxcop\r\nContent-Length: 21\r\n\r\npackage=foo&nonce=bad"
        )
        .0,
        400
    );
    assert_eq!(
        raw_ctrl(
            "POST /run HTTP/1.0\r\nHost: boxcop\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        )
        .0,
        400
    );
    assert_eq!(
        raw_ctrl(&format!(
            "GET /probe HTTP/1.0\r\nHost: boxcop\r\nContent-Length: 0\r\nContent-Length: 0\r\nX-BoxCop-Challenge: {nonce}\r\n\r\n"
        ))
        .0,
        400
    );
    assert_eq!(
        raw_ctrl(
            "POST /run HTTP/1.0\r\nHost: boxcop\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n"
        )
        .0,
        400
    );
    let dup_body = format!("nonce={nonce}&nonce={nonce}");
    assert_eq!(
        raw_ctrl(&format!(
            "POST /run HTTP/1.0\r\nHost: boxcop\r\nContent-Length: {}\r\n\r\n{dup_body}",
            dup_body.len()
        ))
        .0,
        400
    );

    // End-to-end 403 from the real ProxyServer for missing, wrong, wrong-user, duplicate,
    // and oversized Proxy-Authorization — even for DEFAULT_HOSTS — without logging.
    let (no_auth_code, no_auth_body) = proxy_http_get(port1, None, "http://registry.npmjs.org/");
    assert_eq!(no_auth_code, 403);
    assert!(
        !no_auth_body.contains("Allow it in BoxCop"),
        "{no_auth_body}"
    );
    assert!(no_auth_body.contains("authentication"), "{no_auth_body}");
    let (bad_auth_code, _) =
        proxy_http_get(port1, Some(&"0".repeat(32)), "http://registry.npmjs.org/");
    assert_eq!(bad_auth_code, 403);
    let (big_auth_code, _) =
        proxy_http_get(port1, Some(&"a".repeat(2048)), "http://registry.npmjs.org/");
    assert_eq!(big_auth_code, 403);
    {
        let mut s = TcpStream::connect(("127.0.0.1", port1)).unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        let wrong_user =
            base64::engine::general_purpose::STANDARD.encode(format!("other:{}", "a".repeat(32)));
        write!(
            s,
            "GET http://registry.npmjs.org/ HTTP/1.1\r\nHost: registry.npmjs.org\r\nProxy-Authorization: Basic {wrong_user}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        assert!(resp.starts_with("HTTP/1.0 403"), "{resp}");
    }
    assert_eq!(rt.status()["blocked"], json!([]));

    // Valid POST /run returns `<port> <32-hex-token> <64-hex-proof>` and credentials stay out of status & logs.
    let run_body = format!("package=demo&version=1.0.0&event=postinstall&nonce={nonce}");
    let (rc, reg_reply) = raw_ctrl(&format!(
        "POST /run HTTP/1.0\r\nHost: boxcop\r\nContent-Length: {}\r\n\r\n{run_body}",
        run_body.len()
    ));
    assert_eq!(rc, 200, "{reg_reply}");
    let parts: Vec<&str> = reg_reply.split(' ').collect();
    assert_eq!(parts.len(), 3);
    assert_eq!(parts[0], port1.to_string());
    let run_token = parts[1].to_string();
    assert_eq!(parts[2], proof1);
    // Duplicate Proxy-Authorization headers (even with a valid token) are rejected.
    {
        let mut s = TcpStream::connect(("127.0.0.1", port1)).unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        let auth = base64::engine::general_purpose::STANDARD.encode(format!("boxcop:{run_token}"));
        write!(
            s,
            "GET http://denied.example/ HTTP/1.1\r\nHost: denied.example\r\nProxy-Authorization: Basic {auth}\r\nProxy-Authorization: Basic {auth}\r\nConnection: close\r\n\r\n"
        )
        .unwrap();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        assert!(resp.starts_with("HTTP/1.0 403"), "{resp}");
        assert!(resp.contains("authentication"), "{resp}");
    }
    let (blocked_code, blocked_body) =
        proxy_http_get(port1, Some(&run_token), "http://denied.example/");
    assert_eq!(blocked_code, 403);
    assert!(
        blocked_body.contains("Allow it in BoxCop"),
        "{blocked_body}"
    );
    assert!(!blocked_body.contains(&run_token));
    assert!(!blocked_body.contains(&proof1));
    let status_text = rt.status().to_string();
    assert!(!status_text.contains(&run_token));
    assert!(!status_text.contains(&proof1));
    let log_text = fs::read_to_string(state.join(CONTAINMENT_LOG))
        .expect("blocked-connections log must be written for an authenticated denial");
    assert!(log_text.contains("denied.example"), "{log_text}");
    assert!(!log_text.contains(&run_token));
    assert!(!log_text.contains(&proof1));
    let secret_key = random_key();
    let secret_hex = hex::encode(secret_key);
    let dbg_id = format!("{:?}", ProxyIdentity::from_parts(port1, secret_key));
    assert!(dbg_id.contains("<redacted>"));
    assert!(!dbg_id.contains(&secret_hex[..8]));
    assert!(!dbg_id.contains(&format!("{secret_key:?}")));

    // Decoy listener spoofing the old static banner or mismatched proof is rejected.
    let decoy = TcpListener::bind("127.0.0.1:0").unwrap();
    let decoy_port = decoy.local_addr().unwrap().port();
    let decoy_proof = proof1.clone();
    let decoy_thread = thread::spawn(move || {
        if let Ok((mut s, _)) = decoy.accept() {
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf);
            let fake = "1".repeat(64);
            let _ = write!(
                s,
                "HTTP/1.0 200 OK\r\nX-BoxCop-Proof: {fake}\r\nContent-Length: {}\r\n\r\n{decoy_proof}",
                decoy_proof.len()
            );
        }
    });
    assert!(!verify_script_endpoint_on(&state, decoy_port));
    assert!(!verify_proxy_identity(decoy_port, nonce, &proof1));
    decoy_thread.join().unwrap();

    // Non-private directory permissions (0755) are rejected by client probe and ControlServer::start.
    fs::set_permissions(&state, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(probe_control_socket(&state, nonce).is_none());
    let bad_dir = root.join("bad-dir");
    fs::create_dir(&bad_dir).unwrap();
    fs::set_permissions(&bad_dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(ControlServer::start(
        Arc::new(Guard::new(&bad_dir, false, vec![80, 443], None)),
        bad_dir.join("control.sock"),
        ProxyIdentity::from_parts(12345, random_key()),
        None,
    )
    .is_err());
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();

    // Symlinked control.sock is rejected.
    let sym_dir = root.join("sym-dir");
    fs::create_dir(&sym_dir).unwrap();
    fs::set_permissions(&sym_dir, fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink(state.join("control.sock"), sym_dir.join("control.sock")).unwrap();
    assert!(probe_control_socket(&sym_dir, nonce).is_none());

    // Shutdown & restart recovery: old proof fails, new endpoint is discovered, .npmrc unchanged.
    rt.close();
    assert!(!verify_script_endpoint(&state));
    assert!(!state.join("control.sock").exists());

    // Even if a decoy re-binds the exact same port1 after shutdown and returns HTTP 200
    // with a forged 64-hex proof, old proof1 is rejected.
    if let Ok(rebound) = TcpListener::bind(("127.0.0.1", port1)) {
        let t = thread::spawn(move || {
            if let Ok((mut s, _)) = rebound.accept() {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                let forged = "e".repeat(64);
                let _ = write!(
                    s,
                    "HTTP/1.0 200 OK\r\nX-BoxCop-Proof: {forged}\r\nContent-Length: 64\r\n\r\n{forged}"
                );
            }
        });
        assert!(!verify_proxy_identity(port1, nonce, &proof1));
        t.join().unwrap();
    }

    use_built_engine();

    let rt2 = ScriptRuntime::new(
        Some(home.clone()),
        Some(state.clone()),
        0,
        true,
        vec![80, 443],
        Some(Arc::new(|| true)),
        Some(Arc::new(|_| None)),
    );
    let st2 = rt2.command("status", "", "");
    assert_eq!(st2["active"], true, "{st2}");
    let port2 = rt2.proxy_port().unwrap();
    assert!(verify_script_endpoint(&state));
    // Old proof and old run token do not validate against the restarted proxy.
    assert!(!verify_proxy_identity(port2, nonce, &proof1));
    let (old_tok_code, _) = proxy_http_get(port2, Some(&run_token), "http://registry.npmjs.org/");
    assert_eq!(old_tok_code, 403);
    assert_eq!(
        fs::read_to_string(home.join(".npmrc")).unwrap(),
        npmrc_before_restart
    );
    rt2.close();
}

#[test]
fn wrapper_verifies_proxy_identity_rejects_decoy_and_recovers_after_restart() {
    if !sandbox_available() {
        return;
    }
    let root_guard = tempfile::Builder::new()
        .prefix("bc-wrap-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(root_guard.path()).unwrap();
    let home = root.join("home");
    let state = root.join("state");
    let pkg = root.join("project/node_modules/demo-pkg");
    let tmp_base = root.join("tmp");
    for d in [&home, &pkg, &tmp_base] {
        fs::create_dir_all(d).unwrap();
    }
    let receiver = TestReceiver::start(b"VERIFIED_PROXY_OK");
    use_built_engine();
    let rt = ScriptRuntime::new(
        Some(home.clone()),
        Some(state.clone()),
        0,
        true,
        vec![receiver.port],
        None,
        Some(Arc::new(|_| None)),
    );
    assert_eq!(rt.command("enable", "", "")["active"], true);
    rt.command("allow", "demo-pkg", "127.0.0.1");

    let run_wrapper = |shell: &Path, url: &str| -> String {
        let out = Command::new(shell)
            .current_dir(&pkg)
            .args([
                "-c",
                &format!(
                    "if [ -n \"${{HTTP_PROXY:-}}\" ]; then printf 'PROXY=SET\\n'; else printf 'PROXY=UNSET\\n'; fi; /usr/bin/curl -q -fsS -m 3 '{url}' 2>/dev/null || printf 'CURL_FAIL'"
                ),
            ])
            .env("HOME", &home)
            .env("TMPDIR", &tmp_base)
            .env("npm_lifecycle_event", "postinstall")
            .env("npm_package_name", "demo-pkg")
            .env("npm_package_version", "1.0.0")
            .env("npm_config_cache", root.join("cache"))
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    };

    // Valid client reaches allowlisted receiver through the verified ephemeral proxy,
    // and user ~/.curlrc diagnostics (trace-ascii / write-out) are ignored via `curl -q`.
    let curl_trace = root.join("curl-trace.log");
    fs::write(
        home.join(".curlrc"),
        format!(
            "trace-ascii = \"{}\"\nwrite-out = \"EXTRA\"\n",
            curl_trace.display()
        ),
    )
    .unwrap();
    let target_url = format!("http://127.0.0.1:{}/ok", receiver.port);
    let ok_out = run_wrapper(&rt.shell, &target_url);
    assert!(ok_out.contains("VERIFIED_PROXY_OK"), "{ok_out}");
    assert!(ok_out.contains("PROXY=SET\n"), "{ok_out}");
    assert!(
        !curl_trace.exists(),
        "wrapper curl must ignore ~/.curlrc trace-ascii"
    );
    let _ = fs::remove_file(home.join(".curlrc"));

    // Unavailable proxy (after close): wrapper fails closed, no HTTP_PROXY exported.
    rt.close();
    let down_out = run_wrapper(&rt.shell, &target_url);
    assert!(down_out.contains("PROXY=UNSET\n"), "{down_out}");
    assert!(down_out.contains("CURL_FAIL"), "{down_out}");

    // Decoy listener behind a valid control.sock returning a forged proof: wrapper never sends
    // Proxy-Authorization and runs fail-closed.
    let decoy = TcpListener::bind("127.0.0.1:0").unwrap();
    let decoy_port = decoy.local_addr().unwrap().port();
    let seen_reqs = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_clone = seen_reqs.clone();
    let decoy_stop = Arc::new(AtomicBool::new(false));
    let decoy_stop_c = decoy_stop.clone();
    let decoy_thread = thread::spawn(move || {
        for stream in decoy.incoming() {
            if decoy_stop_c.load(Ordering::SeqCst) {
                break;
            }
            let Ok(mut s) = stream else { continue };
            let mut buf = [0u8; 2048];
            let n = s.read(&mut buf).unwrap_or(0);
            seen_clone
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buf[..n]).into_owned());
            let fake = "f".repeat(64);
            let _ = write!(
                s,
                "HTTP/1.0 200 OK\r\nX-BoxCop-Proof: {fake}\r\nContent-Length: 64\r\n\r\n{fake}"
            );
        }
    });
    let ctrl_guard = Arc::new(Guard::new(&state, true, vec![receiver.port], None));
    let ctrl = ControlServer::start(
        ctrl_guard,
        state.join("control.sock"),
        ProxyIdentity::from_parts(decoy_port, random_key()),
        None,
    )
    .unwrap();
    let decoy_out = run_wrapper(&rt.shell, &target_url);
    assert!(decoy_out.contains("PROXY=UNSET\n"), "{decoy_out}");
    assert!(decoy_out.contains("CURL_FAIL"), "{decoy_out}");
    ctrl.shutdown();
    decoy_stop.store(true, Ordering::SeqCst);
    wake_loopback(decoy_port);
    decoy_thread.join().unwrap();
    let captured = seen_reqs.lock().unwrap();
    assert_eq!(
        captured.len(),
        1,
        "expected only identity probe: {captured:?}"
    );
    assert!(captured[0].starts_with("GET /_boxcop/identity "));
    assert!(!captured[0]
        .to_ascii_lowercase()
        .contains("proxy-authorization"));

    // Recovery after restart: new ScriptRuntime binds a new ephemeral port; wrapper succeeds.
    // First, verify a decoy serving an oversized (64 KB) identity response fails closed cleanly.
    let big_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let big_p = big_l.local_addr().unwrap().port();
    let big_t = thread::spawn(move || {
        if let Ok((mut s, _)) = big_l.accept() {
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let _ = write!(s, "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\n");
            let chunk = vec![b'a'; 8192];
            for _ in 0..8 {
                if s.write_all(&chunk).is_err() {
                    break;
                }
            }
        }
    });
    let big_ctrl = ControlServer::start(
        Arc::new(Guard::new(&state, true, vec![receiver.port], None)),
        state.join("control.sock"),
        ProxyIdentity::from_parts(big_p, random_key()),
        None,
    )
    .unwrap();
    let big_out = run_wrapper(&rt.shell, &target_url);
    assert!(big_out.contains("PROXY=UNSET\n"), "{big_out}");
    assert!(big_out.contains("CURL_FAIL"), "{big_out}");
    big_ctrl.shutdown();
    big_t.join().unwrap();

    use_built_engine();

    let rt2 = ScriptRuntime::new(
        Some(home.clone()),
        Some(state.clone()),
        0,
        true,
        vec![receiver.port],
        None,
        Some(Arc::new(|_| None)),
    );
    assert_eq!(rt2.command("status", "", "")["active"], true);
    let recovered_out = run_wrapper(&rt2.shell, &target_url);
    assert!(
        recovered_out.contains("VERIFIED_PROXY_OK"),
        "{recovered_out}"
    );
    rt2.close();
}

#[test]
fn control_server_locking_shutdown_framing_and_runguard_auth() {
    let root_guard = tempfile::Builder::new()
        .prefix("bc-ctrl-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(root_guard.path()).unwrap();
    let nonce_owned = random_hex(16);
    let nonce = nonce_owned.as_str();

    // Symlinked parent directory is rejected by ControlServer::start.
    let real_parent = root.join("real-parent");
    fs::create_dir(&real_parent).unwrap();
    fs::set_permissions(&real_parent, fs::Permissions::from_mode(0o700)).unwrap();
    let sym_parent = root.join("sym-parent");
    std::os::unix::fs::symlink(&real_parent, &sym_parent).unwrap();
    assert!(ControlServer::start(
        Arc::new(Guard::new(&real_parent, false, vec![443], None)),
        sym_parent.join("control.sock"),
        ProxyIdentity::from_parts(12345, random_key()),
        None,
    )
    .is_err());

    // Regular file at control.sock is rejected and NOT deleted.
    let reg_dir = root.join("reg-dir");
    fs::create_dir(&reg_dir).unwrap();
    fs::set_permissions(&reg_dir, fs::Permissions::from_mode(0o700)).unwrap();
    let reg_file = reg_dir.join("control.sock");
    fs::write(&reg_file, b"keep-me").unwrap();
    assert!(ControlServer::start(
        Arc::new(Guard::new(&reg_dir, false, vec![443], None)),
        reg_file.clone(),
        ProxyIdentity::from_parts(12345, random_key()),
        None,
    )
    .is_err());
    assert_eq!(fs::read(&reg_file).unwrap(), b"keep-me");

    // Overlapping ControlServer / ScriptRuntime is rejected by flock; first stays intact.
    let state = root.join("state");
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    let guard1 = Arc::new(Guard::new(&state, true, vec![443], None));
    let id1 = ProxyIdentity::from_parts(23456, random_key());
    let ctrl1 = ControlServer::start(guard1, state.join("control.sock"), id1, None).unwrap();
    let overlap_err = ControlServer::start(
        Arc::new(Guard::new(&state, true, vec![443], None)),
        state.join("control.sock"),
        ProxyIdentity::from_parts(34567, random_key()),
        None,
    )
    .err()
    .expect("overlapping ControlServer must fail");
    assert!(overlap_err.contains("Another instance"), "{overlap_err}");
    assert_eq!(probe_control_socket(&state, nonce).unwrap().0, 23456);

    // Replacing control.sock before shutdown neither blocks shutdown nor deletes the replacement.
    let sock_path = state.join("control.sock");
    fs::remove_file(&sock_path).unwrap();
    let replacement = UnixListener::bind(&sock_path).unwrap();
    let repl_ino = fs::symlink_metadata(&sock_path).unwrap().ino();
    let t0 = Instant::now();
    ctrl1.shutdown();
    ctrl1.shutdown(); // idempotent
    assert!(
        t0.elapsed() < Duration::from_secs(1),
        "shutdown blocked: {:?}",
        t0.elapsed()
    );
    assert_eq!(fs::symlink_metadata(&sock_path).unwrap().ino(), repl_ino);
    drop(replacement);
    let _ = fs::remove_file(&sock_path);

    // Deleting control.sock while active still completes shutdown promptly.
    let ctrl_del = ControlServer::start(
        Arc::new(Guard::new(&state, true, vec![443], None)),
        sock_path.clone(),
        ProxyIdentity::from_parts(23457, random_key()),
        None,
    )
    .unwrap();
    fs::remove_file(&sock_path).unwrap();
    let t1 = Instant::now();
    ctrl_del.shutdown();
    assert!(t1.elapsed() < Duration::from_secs(1));

    // Shutdown cancels an already-accepted ControlServer and ProxyServer connection.
    let guard_hold = Arc::new(Guard::new(&state, true, vec![443], None));
    let proxy_hold = ProxyServer::start(guard_hold.clone(), 0).unwrap();
    let ctrl_hold = ControlServer::start(
        guard_hold.clone(),
        sock_path.clone(),
        proxy_hold.identity(),
        None,
    )
    .unwrap();
    let mut held_ctrl = UnixStream::connect(&sock_path).unwrap();
    let _ = held_ctrl.set_read_timeout(Some(Duration::from_secs(2)));
    let mut held_proxy = TcpStream::connect(("127.0.0.1", proxy_hold.port)).unwrap();
    let _ = held_proxy.set_read_timeout(Some(Duration::from_secs(2)));
    thread::sleep(Duration::from_millis(50));
    ctrl_hold.shutdown();
    guard_hold.revoke_all();
    proxy_hold.shutdown();
    let body = format!("nonce={nonce}");
    let _ = write!(
        held_ctrl,
        "POST /run HTTP/1.0\r\nHost: boxcop\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let mut ctrl_resp = String::new();
    let _ = held_ctrl.read_to_string(&mut ctrl_resp);
    assert!(!ctrl_resp.starts_with("HTTP/1.0 200"), "{ctrl_resp:?}");
    let _ = write!(
        held_proxy,
        "GET /_boxcop/identity HTTP/1.0\r\nHost: 127.0.0.1:{}\r\nX-BoxCop-Challenge: {nonce}\r\n\r\n",
        proxy_hold.port
    );
    let mut proxy_resp = String::new();
    let _ = held_proxy.read_to_string(&mut proxy_resp);
    assert!(!proxy_resp.starts_with("HTTP/1.0 200"), "{proxy_resp:?}");

    // Existing owned 0755 script-protection dir is tightened to 0700 on enable; symlink rejected.
    let upg_home = root.join("upg-home");
    let upg_state = root.join("upg-state");
    fs::create_dir_all(&upg_home).unwrap();
    fs::create_dir_all(&upg_state).unwrap();
    fs::set_permissions(&upg_state, fs::Permissions::from_mode(0o755)).unwrap();
    use_built_engine();
    let rt_upg = ScriptRuntime::new(
        Some(upg_home.clone()),
        Some(upg_state.clone()),
        0,
        true,
        vec![443],
        Some(Arc::new(|| true)),
        Some(Arc::new(|_| None)),
    );
    assert_eq!(rt_upg.command("enable", "", "")["active"], true);
    assert_eq!(
        fs::symlink_metadata(&upg_state)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777,
        0o700
    );
    // Second ScriptRuntime on the same directory fails without disturbing rt_upg.
    use_built_engine();
    let rt_dup = ScriptRuntime::new(
        Some(upg_home),
        Some(upg_state.clone()),
        0,
        true,
        vec![443],
        Some(Arc::new(|| true)),
        Some(Arc::new(|_| None)),
    );
    let dup_st = rt_dup.command("enable", "", "");
    assert_eq!(dup_st["active"], false, "{dup_st}");
    assert!(verify_script_endpoint(&upg_state));
    rt_dup.close();
    rt_upg.close();

    let sym_state = root.join("sym-state");
    std::os::unix::fs::symlink(&upg_state, &sym_state).unwrap();
    use_built_engine();
    let rt_sym = ScriptRuntime::new(
        Some(root.join("sym-home")),
        Some(sym_state),
        0,
        true,
        vec![443],
        Some(Arc::new(|| true)),
        Some(Arc::new(|_| None)),
    );
    fs::create_dir_all(root.join("sym-home")).unwrap();
    assert_eq!(rt_sym.command("enable", "", "")["active"], false);
    rt_sym.close();

    // RunGuard rejects missing/wrong tokens without writing to the event log.
    let rg_log_path = root.join("rg-blocked.json");
    let rg = RunGuard::new(
        vec![("example.com".to_string(), Some(443))],
        "demo".to_string(),
        None,
        Some(EventLog::new(rg_log_path.clone())),
        false,
    );
    assert_eq!(
        rg.check_request(None, "example.com", 443),
        ProxyDecision::Unauthenticated
    );
    assert_eq!(
        rg.check_request(Some(&"0".repeat(32)), "example.com", 443),
        ProxyDecision::Unauthenticated
    );
    assert!(!rg_log_path.exists());
    assert_eq!(
        rg.check_request(Some(&rg.token), "example.com", 443),
        ProxyDecision::Allow
    );
    assert_eq!(
        rg.check_request(Some(&rg.token), "denied.example", 443),
        ProxyDecision::Denied
    );
    assert!(rg_log_path.exists());

    // verify_proxy_identity rejects duplicate proof headers, oversized, bad version,
    // mismatched Content-Length, and slow-trickling responses within the 2s deadline.
    let expected = "a".repeat(64);
    for bad_resp in [
        format!("HTTP/1.0 200 OK\r\nX-BoxCop-Proof: {expected}\r\nX-BoxCop-Proof: {}\r\nContent-Length: 64\r\n\r\n{expected}", "b".repeat(64)),
        format!("HTTP/0.9 200 OK\r\nX-BoxCop-Proof: {expected}\r\nContent-Length: 64\r\n\r\n{expected}"),
        format!("HTTP/1.0 200 OK\r\nX-BoxCop-Proof: {expected}\r\nContent-Length: 63\r\n\r\n{expected}"),
        format!("HTTP/1.0 200 OK\r\nX-BoxCop-Proof: {expected}\r\nX-Pad: {}\r\nContent-Length: 64\r\n\r\n{expected}", "z".repeat(2048)),
    ] {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let p = l.local_addr().unwrap().port();
        let t = thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                let _ = s.write_all(bad_resp.as_bytes());
            }
        });
        assert!(!verify_proxy_identity(p, nonce, &expected));
        t.join().unwrap();
    }
    let slow_l = TcpListener::bind("127.0.0.1:0").unwrap();
    let slow_p = slow_l.local_addr().unwrap().port();
    let slow_t = thread::spawn(move || {
        if let Ok((mut s, _)) = slow_l.accept() {
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf);
            for b in b"HTTP/1.0 200 OK\r\n\r\n" {
                if s.write_all(&[*b]).is_err() {
                    break;
                }
                thread::sleep(Duration::from_millis(250));
            }
        }
    });
    let slow_start = Instant::now();
    assert!(!verify_proxy_identity(slow_p, nonce, &expected));
    assert!(
        slow_start.elapsed() < Duration::from_secs(3),
        "slow response exceeded overall deadline: {:?}",
        slow_start.elapsed()
    );
    slow_t.join().unwrap();
}

#[test]
fn seatbelt_denies_registry_port_when_proxy_port_empty_or_missing() {
    if !sandbox_available() {
        return;
    }
    let root_guard = tempfile::Builder::new()
        .prefix("bc-reg-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(root_guard.path()).unwrap();
    let home = root.join("home");
    let state = root.join("state");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&state).unwrap();
    let dummy_reg = TestReceiver::start(b"REG_OK");
    let prof_path = state.join("profile.sb");
    fs::write(&prof_path, profile(&home, &state, 0, dummy_reg.port)).unwrap();

    let reg_param = format!("REGISTRY_PORT={}", dummy_reg.port);
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (vec!["-D", "PROXY_PORT=", "-D", &reg_param], "DENIED"),
        (vec!["-D", &reg_param], "DENIED"),
        (
            vec!["-D", "PROXY_PORT=12345", "-D", "REGISTRY_PORT="],
            "DENIED",
        ),
        (vec!["-D", "PROXY_PORT=12345"], "DENIED"),
        (vec!["-D", "PROXY_PORT=12345", "-D", &reg_param], "REG_OK"),
    ];
    for (extra_args, expected_out) in cases {
        let mut cmd = Command::new("/usr/bin/sandbox-exec");
        cmd.args(extra_args)
            .args([
                "-D",
                "PACKAGE_DIR=",
                "-D",
                "CACHE_DIR=",
                "-D",
                "TMP_DIR=",
                "-f",
            ])
            .arg(&prof_path)
            .args([
                "/bin/sh",
                "-c",
                &format!(
                    "/usr/bin/curl -q -fsS -m 2 --noproxy '*' http://127.0.0.1:{}/ok 2>/dev/null || printf 'DENIED'",
                    dummy_reg.port
                ),
            ]);
        let out = cmd.output().unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout), expected_out);
    }
}
