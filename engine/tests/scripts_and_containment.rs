//! Install-script containment and `--contain` sandboxed execution tests.

use base64::Engine as _;
use boxcop_engine::containment::{
    self, main_args, parse_host, run_profile, run_profile_with_writes, RunOptions,
};
use boxcop_engine::event_log::EventLog;
use boxcop_engine::http_util::{read_http_request, wake_loopback, write_http_response};
use boxcop_engine::package_routing;
use boxcop_engine::package_scripts::{
    disable_routing, enable_routing, is_safe_write_root, profile, resolve_existing_or_ancestor,
    routing_status, sandbox_available, wrapper, Guard, ProxyGuard, ProxyServer, ScriptRuntime,
    BEGIN, PORT, REGISTRY_PORT,
};
use boxcop_engine::security_events::containment_events;
use rustix::process::{kill_process, Pid, Signal};
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::fs;
use std::io::{BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tempfile::TempDir;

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
    assert!(prof[trailing_deny..].contains(".npmrc"));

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
            env: Some(env),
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
