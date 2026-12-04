//! Install-script containment and `--contain` sandboxed execution tests.
//! Covers test_package_scripts and test_containment.

use base64::Engine as _;
use boxcop_engine::containment::{self, parse_host, run_profile, RunOptions};
use boxcop_engine::event_log::EventLog;
use boxcop_engine::http_util::{read_http_request, wake_loopback, write_http_response};
use boxcop_engine::package_routing;
use boxcop_engine::package_scripts::{
    disable_routing, enable_routing, profile, routing_status, sandbox_available, wrapper, Guard,
    ProxyGuard, ProxyServer, ScriptRuntime, BEGIN, PORT, REGISTRY_PORT,
};
use boxcop_engine::security_events::containment_events;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::fs;
use std::io::{BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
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
    let _ = Instant::now();
}
