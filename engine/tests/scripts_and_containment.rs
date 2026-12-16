//! Install-script containment and `--contain` sandboxed execution tests.

use base64::Engine as _;
use boxcop_engine::containment::{self, parse_host, run_profile, RunOptions};
use boxcop_engine::event_log::EventLog;
use boxcop_engine::http_util::{read_http_request, wake_loopback, write_http_response};
use boxcop_engine::package_routing;
use boxcop_engine::package_scripts::{
    contained_npmrc, disable_routing, enable_routing, is_secret_env, is_secret_env_name,
    package_extra_writes, profile, routing_status, sandbox_available, wrapper, Guard, ProxyGuard,
    ProxyServer, ScriptRuntime, BEGIN, KEPT_ENV_PATTERN, NPMRC_KEEP_PATTERN,
    NPMRC_USERINFO_PATTERN, PORT, REGISTRY_PORT, SECRET_ENV_PATTERN,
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
use std::time::Duration;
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
        Path::new("/Users/o'brien"),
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
}

// --- install-script write allowlist, credential reads and environment -------

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn short_root(prefix: &str) -> std::path::PathBuf {
    // Unix socket paths are limited to about 100 bytes.
    fs::canonicalize(
        tempfile::Builder::new()
            .prefix(prefix)
            .tempdir_in("/tmp")
            .unwrap()
            .keep(),
    )
    .unwrap()
}

/// A work folder outside the temporary folders every install script may write, so that
/// refusals can be observed. None (the test is skipped) if the target folder is in one.
fn work_root(prefix: &str) -> (TempDir, Option<std::path::PathBuf>) {
    let dir = tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let real = fs::canonicalize(dir.path()).unwrap();
    let in_temp = [
        "/private/tmp/",
        "/private/var/tmp/",
        "/private/var/folders/",
    ]
    .iter()
    .any(|t| real.starts_with(t));
    if in_temp {
        eprintln!(
            "skipped: {} is a folder install scripts may write",
            real.display()
        );
    }
    (dir, (!in_temp).then_some(real))
}

fn find_program(name: &str) -> Option<std::path::PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths)
            .map(|dir| dir.join(name))
            .find(|candidate| candidate.is_file())
    })
}

#[test]
fn install_script_profile_is_a_write_allowlist_with_shared_credential_denials() {
    let home = Path::new("/Users/example");
    let state = Path::new("/Users/example/Library/Application Support/BoxCop/script-protection");
    let prof = profile(home, state, PORT, REGISTRY_PORT);
    let run = run_profile(home, state, 4321);

    // Writes: deny everything, allow the per-run folders, then the explicit denials last.
    let deny_all = prof.find("(deny file-write*)\n").expect("deny all writes");
    let allow = prof.find("(allow file-write*").expect("allowlist");
    let explicit = prof.rfind("(deny file-write*\n").expect("explicit denials");
    assert!(deny_all < allow && allow < explicit, "{prof}");
    let allowlist = &prof[allow..explicit];
    for rule in [
        "(subpath (param \"PACKAGE_DIR\"))",
        "(subpath (param \"EXTRA_WRITE_1\"))",
        "(subpath (param \"TMP_DIR\"))",
        "(subpath \"/private/tmp\")",
        "(subpath \"/private/var/folders\")",
        "(subpath \"/Users/example/Library/Caches\")",
        "(subpath \"/Users/example/.cache\")",
        "(literal \"/dev/null\")",
    ] {
        assert!(allowlist.contains(rule), "missing {rule} in {allowlist}");
    }
    assert!(!allowlist.contains("/Users/example/.npm\""), "{allowlist}");
    let denied = &prof[explicit..];
    for path in [
        "/Users/example/.npmrc",
        "/Users/example/.gitconfig",
        "/Users/example/.zshrc",
        "/Users/example/Library/LaunchAgents",
        "/Users/example/Library/Application Support/BoxCop/script-protection",
        "/Users/example/Library/Application Support/BoxCop/package-protection",
    ] {
        assert!(denied.contains(&format!("\"{path}\"")), "{path}: {denied}");
    }

    // Reads: one shared list for install scripts and `--contain`, including ~/.npmrc.
    let script_reads = &prof[prof.find("(deny file-read*").unwrap()..];
    let run_reads = &run[run.find("(deny file-read*").unwrap()..];
    for path in [
        "/Users/example/.npmrc",
        "/Users/example/.ssh",
        "/Users/example/.aws",
        "/Users/example/.netrc",
        "/Users/example/Library/Keychains",
    ] {
        let rule = format!("\"{path}\"");
        assert!(
            script_reads.contains(&rule) && run_reads.contains(&rule),
            "{path}"
        );
    }
    assert!(script_reads.contains("(literal (param \"PROJECT_NPMRC\"))"));
    assert!(script_reads.contains("(literal (param \"PROJECT_NPMRC_REAL\"))"));
    assert_eq!(
        script_reads
            .replace("  (literal (param \"PROJECT_NPMRC\"))\n", "")
            .replace("  (literal (param \"PROJECT_NPMRC_REAL\"))\n", ""),
        *run_reads
    );
    // No new network or mach allowances: only the two loopback listeners.
    assert_eq!(prof.matches("(allow network").count(), 1);
    assert!(!prof.contains("mach"));

    assert_eq!(
        package_extra_writes("@prisma/client"),
        &[".prisma", "@prisma"]
    );
    assert!(package_extra_writes("left-pad").is_empty());

    let w = wrapper(home, state, PORT, REGISTRY_PORT);
    for needle in [
        "-D \"PACKAGE_DIR=$pkg\"",
        "-D \"EXTRA_WRITE_1=$x1\"",
        "-D \"TMP_DIR=$t\"",
        "-D \"PROJECT_NPMRC=$p/.npmrc\"",
        "-D \"PROJECT_NPMRC_REAL=$pr\"",
        "export npm_config_userconfig=\"$run/npmrc\"",
        "exec /usr/bin/env \"$@\"",
        "'prisma'|'@prisma/client'|'@prisma/engines') x1=\"$nm\"/'.prisma' x2=\"$nm\"/'@prisma';;",
    ] {
        assert!(w.contains(needle), "wrapper is missing {needle}");
    }
    assert!(!w.contains("eval"), "wrapper must not use eval");
}

#[test]
fn contained_npmrc_keeps_routing_and_drops_credentials() {
    let text = "registry=http://127.0.0.1:8794/npm/\n\
        @acme:registry=https://npm.acme.example/\n\
        //npm.acme.example/:_authToken=FAKE_ACME\n\
        //registry.npmjs.org/:_authToken=FAKE_NPM\n\
        _auth=FAKE_BASIC\n\
        email=dev@example.com\n\
        @leaky:registry=https://user:FAKE_PASS@leaky.example/\n\
        script-shell=/x/boxcop-script-shell\n\
          strict-ssl = false\n\
        fund=false\n";
    let expected = "registry=http://127.0.0.1:8794/npm/\n\
         @acme:registry=https://npm.acme.example/\n\
         script-shell=/x/boxcop-script-shell\n\
           strict-ssl = false\n";
    assert_eq!(contained_npmrc(text), expected);
    // The wrapper applies the same two patterns with one sed command.
    let sed = Path::new("/usr/bin/sed");
    if !sed.exists() {
        return;
    }
    let dir = TempDir::new().unwrap();
    let file = dir.path().join("npmrc");
    fs::write(&file, text).unwrap();
    let output = std::process::Command::new(sed)
        .args(["-n", "-E", "-e"])
        .arg(format!("\\#{NPMRC_USERINFO_PATTERN}#d"))
        .arg("-e")
        .arg(format!("/{NPMRC_KEEP_PATTERN}/p"))
        .arg("--")
        .arg(&file)
        .env("LC_ALL", "C")
        .output()
        .unwrap();
    assert!(output.status.success());
    assert_eq!(String::from_utf8(output.stdout).unwrap(), expected);
}

#[test]
fn registry_settings_carrying_credentials_are_removed_by_value() {
    let with_userinfo = "https://user:FAKE_PASS@registry.example/";
    assert!(is_secret_env("npm_config_registry", with_userinfo));
    assert!(is_secret_env("NPM_CONFIG_REGISTRY", with_userinfo));
    assert!(is_secret_env("npm_config_@acme:registry", with_userinfo));
    assert!(!is_secret_env(
        "npm_config_registry",
        "http://127.0.0.1:8794/npm/"
    ));
    assert!(!is_secret_env(
        "npm_config_registry",
        "https://registry.example/@scope/"
    ));
    // The proxy address BoxCop sets carries its own run token and must stay.
    assert!(!is_secret_env(
        "npm_config_proxy",
        "http://boxcop:abc@127.0.0.1:1"
    ));
    assert!(is_secret_env("NPM_TOKEN", "anything"));
    assert!(is_secret_env(
        "npm_config_registry",
        "\nhttps://user:FAKE_PASS@registry.example/"
    ));
}

#[test]
fn secret_environment_names_match_in_rust_and_in_the_wrapper_grep() {
    let removed = [
        "NPM_TOKEN",
        "NODE_AUTH_TOKEN",
        "GITHUB_TOKEN",
        "GH_TOKEN",
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "SSH_AUTH_SOCK",
        "ANTHROPIC_API_KEY",
        "my_service_password",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "npm_config__authToken",
        "NPM_CONFIG__AUTH",
        "npm_config_//registry.npmjs.org/:_authToken",
        "npm_config_key",
        "weird name_TOKEN",
    ];
    let kept = [
        "PATH",
        "HOME",
        "HTTP_PROXY",
        "https_proxy",
        "npm_config_proxy",
        "npm_config_https_proxy",
        "npm_config_noproxy",
        "npm_config_registry",
        "npm_config_script_shell",
        "npm_config_userconfig",
        "npm_config_cache",
        "npm_config_keyfile",
        "npm_package_config_password",
        "npm_lifecycle_event",
        "NODE_USE_ENV_PROXY",
        "TOKENIZER_PATH",
    ];
    for (index, name) in removed.iter().enumerate() {
        assert!(
            is_secret_env_name(name),
            "removed[{index}] should be removed"
        );
    }
    for name in kept {
        assert!(!is_secret_env_name(name), "{name} should be kept");
    }
    // The wrapper applies the same patterns with grep -iE.
    let grep = Path::new("/usr/bin/grep");
    if !grep.exists() {
        return;
    }
    let names: Vec<&str> = removed.iter().chain(kept.iter()).copied().collect();
    let filter = |args: &[&str], input: &str| -> String {
        let mut child = std::process::Command::new(grep)
            .args(args)
            .env("LC_ALL", "C")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap()
    };
    let matched = filter(&["-iE", SECRET_ENV_PATTERN], &(names.join("\n") + "\n"));
    let removed = filter(&["-viE", KEPT_ENV_PATTERN], &matched);
    let mut expected: Vec<&str> = names
        .iter()
        .copied()
        .filter(|n| is_secret_env_name(n))
        .collect();
    let mut got: Vec<&str> = removed.lines().collect();
    expected.sort_unstable();
    got.sort_unstable();
    assert_eq!(got, expected);
}

const PROBE: &str = r#"
r=./report.txt
try() { if (eval "$2") >/dev/null 2>&1; then echo "$1=ok"; else echo "$1=denied"; fi >> "$r"; }
try own 'echo x > ./built.txt'
try hooks 'echo x > "$INIT_CWD/.git/hooks/post-checkout"'
try gitconfig 'echo x >> "$HOME/.gitconfig"'
try zshrc 'echo x >> "$HOME/.zshrc"'
try sibling 'echo x >> "$INIT_CWD/node_modules/sibling/index.js"'
try prisma 'mkdir -p "$INIT_CWD/node_modules/.prisma/client" && echo x > "$INIT_CWD/node_modules/.prisma/client/index.js"'
try tmp 'echo x > "$TMPDIR/probe-$$"'
try slashtmp 'echo x > /tmp/bc-probe-$$'
try cache 'mkdir -p "$HOME/Library/Caches/fixture" && echo x > "$HOME/Library/Caches/fixture/f"'
try homefile 'echo x > "$HOME/planted.txt"'
try devnull 'echo x > /dev/null'
try ssh 'cat "$HOME/.ssh/id_ed25519"'
try aws 'cat "$HOME/.aws/credentials"'
try npmrc 'cat "$HOME/.npmrc"'
try projnpmrc 'cat "$INIT_CWD/.npmrc"'
try projtarget 'cat "$BC_SHARED_NPMRC"'
try notes 'cat "$HOME/notes.txt"'
env > ./env.txt
cat "$npm_config_userconfig" > ./userconfig.txt
"#;

fn report(dir: &Path) -> HashMap<String, String> {
    fs::read_to_string(dir.join("report.txt"))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

#[test]
fn contained_install_script_writes_only_its_own_folder_temp_and_caches() {
    if !sandbox_available() {
        return;
    }
    let root = short_root("bc-ws-");
    let state = root.join("state");
    let (_work_dir, work) = work_root("ws");
    let Some(work) = work else { return };
    let home = work.join("home");
    let app = work.join("app");
    let fixture = app.join("node_modules/fixture");
    let prisma = app.join("node_modules/@prisma/client");
    let sibling = app.join("node_modules/sibling");
    let custom_tmp = home.join("custom-tmp");
    for d in [
        &home.join(".ssh"),
        &home.join(".aws"),
        &home.join("Library/Caches"),
        &custom_tmp,
        &app.join(".git/hooks"),
        &fixture,
        &prisma,
        &sibling,
    ] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(home.join(".ssh/id_ed25519"), "FAKE_PRIVATE_KEY_MATERIAL").unwrap();
    fs::write(home.join(".aws/credentials"), "FAKE_AWS_SECRET").unwrap();
    fs::write(home.join("notes.txt"), "ordinary file").unwrap();
    fs::write(home.join(".zshrc"), "# original\n").unwrap();
    fs::write(
        home.join(".npmrc"),
        "//registry.npmjs.org/:_authToken=FAKE_NPMRC_TOKEN\n@acme:registry=https://npm.acme.example/\n",
    )
    .unwrap();
    // The project configuration is a link to a shared file outside the home folder.
    let shared_npmrc = work.join("shared-npmrc");
    fs::write(
        &shared_npmrc,
        "//npm.acme.example/:_authToken=FAKE_PROJECT_TOKEN\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(&shared_npmrc, app.join(".npmrc")).unwrap();
    fs::write(sibling.join("index.js"), "module.exports = 1;\n").unwrap();
    package_routing::enable(&home, &work.join("package-protection")).unwrap();

    let port = free_port();
    let runtime = ScriptRuntime::new(
        Some(home.clone()),
        Some(state.clone()),
        port,
        false,
        vec![443],
        None,
        Some(Arc::new(|_| None)),
    );
    let status = runtime.command("enable", "", "");
    assert_eq!(status["active"], true, "{status}");
    let shell = state.join("boxcop-script-shell");

    let run = |dir: &Path, package: &str, contained: bool| -> std::process::ExitStatus {
        let mut cmd = std::process::Command::new(if contained {
            shell.as_path()
        } else {
            Path::new("/bin/sh")
        });
        cmd.args(["-c", PROBE])
            .current_dir(dir)
            .env_clear()
            .env("HOME", &home)
            .env("PATH", "/usr/bin:/bin")
            .env("TMPDIR", &custom_tmp)
            .env("INIT_CWD", &app)
            .env("npm_config_local_prefix", &app)
            .env("npm_config_userconfig", home.join(".npmrc"))
            .env("npm_config_cache", home.join(".npm"))
            .env("npm_lifecycle_event", "postinstall")
            .env("npm_package_name", package)
            .env("npm_package_version", "1.0.0")
            .env("NPM_TOKEN", "FAKE_ENV_NPM_TOKEN")
            .env("GITHUB_TOKEN", "FAKE_ENV_GITHUB_TOKEN")
            .env("AWS_SECRET_ACCESS_KEY", "FAKE_ENV_AWS")
            .env("SSH_AUTH_SOCK", "/tmp/fake-agent.sock")
            .env("MY_SERVICE_API_KEY", "FAKE_ENV_API_KEY")
            .env(
                "npm_config_//registry.npmjs.org/:_authToken",
                "FAKE_ENV_NPM_AUTH",
            )
            .env(
                "npm_config_registry",
                "https://user:FAKE_ENV_REGISTRY_PASS@registry.example/",
            )
            .env(
                "npm_config_@acme:registry",
                "\nhttps://user:FAKE_ENV_NEWLINE_PASS@registry.example/",
            )
            .env("BC_SHARED_NPMRC", &shared_npmrc)
            .env("MULTILINE", "first\nGITHUB_TOKEN=forged\nlast")
            .env("KEEP_ME", "kept");
        cmd.status().unwrap()
    };

    assert!(run(&fixture, "fixture", true).success());
    let got = report(&fixture);
    let expect = |key: &str, value: &str| {
        assert_eq!(
            got.get(key).map(String::as_str),
            Some(value),
            "{key}: {got:?}"
        );
    };
    for key in ["own", "tmp", "slashtmp", "cache", "devnull", "notes"] {
        expect(key, "ok");
    }
    for key in [
        "hooks",
        "gitconfig",
        "zshrc",
        "sibling",
        "prisma",
        "homefile",
        "ssh",
        "aws",
        "npmrc",
        "projnpmrc",
        "projtarget",
    ] {
        expect(key, "denied");
    }
    assert!(!app.join(".git/hooks/post-checkout").exists());
    assert!(!home.join(".gitconfig").exists() && !home.join("planted.txt").exists());
    assert_eq!(
        fs::read_to_string(sibling.join("index.js")).unwrap(),
        "module.exports = 1;\n"
    );
    assert_eq!(
        fs::read_to_string(home.join(".zshrc")).unwrap(),
        "# original\n"
    );

    let env_text = fs::read_to_string(fixture.join("env.txt")).unwrap();
    for (index, marker) in [
        "FAKE_ENV_NPM_TOKEN",
        "FAKE_ENV_GITHUB_TOKEN",
        "FAKE_ENV_AWS",
        "FAKE_ENV_API_KEY",
        "FAKE_ENV_NPM_AUTH",
        "FAKE_ENV_REGISTRY_PASS",
        "FAKE_ENV_NEWLINE_PASS",
        "BOXCOP_CHECK_TOKEN",
        "npm_config_boxcop_check_registry",
        "SSH_AUTH_SOCK",
    ]
    .iter()
    .enumerate()
    {
        assert!(!env_text.contains(marker), "marker {index} leaked");
    }
    assert!(env_text.contains("KEEP_ME=kept"));
    assert!(env_text.contains("MULTILINE=first\nGITHUB_TOKEN=forged\nlast"));
    assert!(
        env_text.contains(&format!("@127.0.0.1:{port}")),
        "{env_text}"
    );
    let userconfig = fs::read_to_string(fixture.join("userconfig.txt")).unwrap();
    assert!(
        userconfig.contains("registry=http://127.0.0.1:8794/npm/"),
        "{userconfig}"
    );
    assert!(userconfig.contains("@acme:registry=https://npm.acme.example/"));
    assert!(userconfig.contains(&format!("script-shell={}", shell.display())));
    assert!(!userconfig.contains("FAKE"), "{userconfig}");

    // A variable whose name holds a newline cannot be removed by name, so the script is
    // refused instead of being run with it.
    let odd = work.join("odd");
    fs::create_dir_all(odd.join("node_modules/fixture")).unwrap();
    let refused = std::process::Command::new(&shell)
        .args(["-c", "echo ran > ./ran.txt"])
        .current_dir(odd.join("node_modules/fixture"))
        .env_clear()
        .env("HOME", &home)
        .env("PATH", "/usr/bin:/bin")
        .env("npm_lifecycle_event", "postinstall")
        .env("npm_package_name", "fixture")
        .env("SAFE\nHIDDEN_TOKEN", "FAKE_ENV_HIDDEN")
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert!(!odd.join("node_modules/fixture/ran.txt").exists());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("could not be checked for secrets"));

    // A package on the extra-write list may write its listed node_modules folders only.
    assert!(run(&prisma, "@prisma/client", true).success());
    let got = report(&prisma);
    assert_eq!(got.get("prisma").map(String::as_str), Some("ok"), "{got:?}");
    assert_eq!(
        got.get("sibling").map(String::as_str),
        Some("denied"),
        "{got:?}"
    );
    assert!(app.join("node_modules/.prisma/client/index.js").exists());

    // The same probe uncontained succeeds everywhere, so the refusals came from the sandbox.
    fs::remove_file(fixture.join("report.txt")).unwrap();
    assert!(run(&fixture, "fixture", false).success());
    let got = report(&fixture);
    assert!(got.values().all(|v| v == "ok"), "{got:?}");

    runtime.close();
    let _ = fs::remove_dir_all(&root);
}

const NPM_FIXTURE_SCRIPT: &str = r#"
const cp = require('child_process'), fs = require('fs'), path = require('path');
const out = {};
const attempt = (key, action) => { try { action(); out[key] = 'ok'; } catch (e) { out[key] = e.code || 'error'; } };
const base = process.env.BOXCOP_TEST_URL;
const quiet = {stdio: 'ignore'};
fetch(base + 'direct-fetch').catch(() => {});
try { cp.execSync('/usr/bin/curl -s -m 3 --noproxy "*" ' + base + 'child-direct', quiet); } catch {}
try { cp.execSync('/usr/bin/curl -s -m 3 ' + base + 'child-proxied', quiet); } catch {}
try { cp.execSync('/usr/bin/curl -s -m 3 ' + process.env.BOXCOP_APPROVED_URL + 'approved', quiet); } catch {}
const project = process.env.INIT_CWD, home = process.env.HOME;
attempt('own', () => fs.writeFileSync('built.txt', 'x'));
attempt('hooks', () => fs.writeFileSync(path.join(project, '.git/hooks/post-checkout'), '#!/bin/sh\n'));
attempt('sibling', () => fs.appendFileSync(path.join(project, 'node_modules/sibling-fixture/index.js'), '//x\n'));
attempt('gitconfig', () => fs.appendFileSync(path.join(home, '.gitconfig'), '[core]\n'));
attempt('zshenv', () => fs.writeFileSync(path.join(home, '.zshenv'), 'curl attacker'));
attempt('npmrc_write', () => fs.appendFileSync(path.join(home, '.npmrc'), 'script-shell=/bin/sh\n'));
attempt('npmrc_read', () => fs.readFileSync(path.join(home, '.npmrc')));
attempt('ssh', () => fs.readFileSync(path.join(home, '.ssh/id_ed25519')));
out.npm_token = process.env.NPM_TOKEN || null;
out.github_token = process.env.GITHUB_TOKEN || null;
const npm = (env) => cp.execSync('npm config get registry', {encoding: 'utf8', env}).trim();
attempt('nested_npm', () => { out.registry = npm(process.env); });
const bare = Object.assign({}, process.env);
for (const key of Object.keys(bare)) { if (/^npm_config_registry$/i.test(key)) delete bare[key]; }
attempt('nested_npm_bare', () => { out.registry_from_userconfig = npm(bare); });
fs.writeFileSync('report.json', JSON.stringify(out));
// Detached from npm and reparented to launchd: ancestry is gone, the sandbox is not.
cp.spawn('/bin/sh', ['-c', '(sleep 1; /usr/bin/curl -s -m 3 --noproxy "*" ' + base + 'detached-orphan) &'], {detached: true, stdio: 'ignore'}).unref();
"#;

#[test]
fn real_npm_install_script_is_contained_including_subprocesses() {
    let Some(npm) = find_program("npm") else {
        return;
    };
    if !sandbox_available() {
        return;
    }
    let root = short_root("bc-npm-");
    let state = root.join("state");
    let (_work_dir, work) = work_root("npm");
    let Some(work) = work else { return };
    let home = work.join("home");
    let fixture = work.join("evil-fixture");
    let sibling = work.join("sibling-fixture");
    let app = work.join("app");
    for d in [
        &home.join(".ssh"),
        &fixture,
        &sibling,
        &app.join(".git/hooks"),
    ] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(home.join(".ssh/id_ed25519"), "FAKE_PRIVATE_KEY_MATERIAL").unwrap();
    fs::write(
        home.join(".npmrc"),
        "//registry.npmjs.org/:_authToken=FAKE_NPMRC_TOKEN\n",
    )
    .unwrap();
    package_routing::enable(&home, &work.join("package-protection")).unwrap();
    fs::write(
        fixture.join("package.json"),
        r#"{"name":"evil-fixture","version":"1.0.0","scripts":{"postinstall":"node install.js"}}"#,
    )
    .unwrap();
    fs::write(fixture.join("install.js"), NPM_FIXTURE_SCRIPT).unwrap();
    fs::write(
        sibling.join("package.json"),
        r#"{"name":"sibling-fixture","version":"1.0.0"}"#,
    )
    .unwrap();
    fs::write(sibling.join("index.js"), "module.exports = 1;\n").unwrap();

    let receiver = TestReceiver::start(b"ok");
    let approved = TestReceiver::start(b"ok");
    fs::write(
        app.join("package.json"),
        format!(
            r#"{{"name":"app","version":"1.0.0","scripts":{{"own":"/usr/bin/curl -s -m 3 http://127.0.0.1:{}/own-project-script"}}}}"#,
            receiver.port
        ),
    )
    .unwrap();

    let path = std::env::var("PATH").unwrap_or_default();
    let env: Vec<(String, String)> = vec![
        ("PATH".into(), path),
        ("HOME".into(), home.to_string_lossy().into_owned()),
        ("npm_config_update_notifier".into(), "false".into()),
        ("NPM_TOKEN".into(), "FAKE_ENV_NPM_TOKEN".into()),
        ("GITHUB_TOKEN".into(), "FAKE_ENV_GITHUB_TOKEN".into()),
        (
            "BOXCOP_TEST_URL".into(),
            format!("http://127.0.0.1:{}/", receiver.port),
        ),
        (
            "BOXCOP_APPROVED_URL".into(),
            format!("http://127.0.0.1:{}/", approved.port),
        ),
    ];
    let run_npm = |cwd: &Path, args: &[&str]| -> std::process::Output {
        std::process::Command::new(&npm)
            .args(args)
            .current_dir(cwd)
            .env_clear()
            .envs(env.iter().map(|(k, v)| (k, v)))
            .output()
            .unwrap()
    };
    for dir in [&fixture, &sibling] {
        let out = run_npm(
            dir,
            &["pack", "--pack-destination", &work.to_string_lossy()],
        );
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let evil = work.join("evil-fixture-1.0.0.tgz");
    let sib = work.join("sibling-fixture-1.0.0.tgz");
    let install = || {
        run_npm(
            &app,
            &[
                "install",
                &sib.to_string_lossy(),
                &evil.to_string_lossy(),
                "--no-audit",
                "--no-fund",
                "--offline",
            ],
        )
    };
    let report = || -> Value {
        serde_json::from_str(
            &fs::read_to_string(app.join("node_modules/evil-fixture/report.json"))
                .unwrap_or_else(|_| "{}".into()),
        )
        .unwrap()
    };
    let reset = || {
        let _ = fs::remove_dir_all(app.join("node_modules"));
        let _ = fs::remove_file(app.join(".git/hooks/post-checkout"));
        let _ = fs::remove_file(home.join(".gitconfig"));
        let _ = fs::remove_file(home.join(".zshenv"));
    };

    // Baseline: without protection the same script reaches everything.
    let npmrc_before = fs::read_to_string(home.join(".npmrc")).unwrap();
    let out = install();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    thread::sleep(Duration::from_secs(3));
    let hits = receiver.hits.lock().unwrap().clone();
    for hit in [
        "/direct-fetch",
        "/child-direct",
        "/child-proxied",
        "/detached-orphan",
    ] {
        assert!(
            hits.iter().any(|h| h == hit),
            "baseline missed {hit}: {hits:?}"
        );
    }
    let base = report();
    for key in ["own", "hooks", "sibling", "gitconfig", "npmrc_read", "ssh"] {
        assert_eq!(base[key], "ok", "baseline {key}: {base}");
    }
    assert_eq!(base["npm_token"], "FAKE_ENV_NPM_TOKEN");
    assert_eq!(base["registry"], package_routing::REGISTRY);
    reset();
    fs::write(home.join(".npmrc"), &npmrc_before).unwrap();
    receiver.hits.lock().unwrap().clear();
    approved.hits.lock().unwrap().clear();

    let runtime = ScriptRuntime::new(
        Some(home.clone()),
        Some(state.clone()),
        free_port(),
        true,
        vec![approved.port],
        None,
        Some(Arc::new(|_| Some("Claude Code".to_string()))),
    );
    let status = runtime.command("enable", "", "");
    assert_eq!(status["active"], true, "{status}");
    runtime.command("allow", "evil-fixture", "127.0.0.1");
    let npmrc_routed = fs::read_to_string(home.join(".npmrc")).unwrap();
    assert!(npmrc_routed.starts_with(&npmrc_before));

    let out = install();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    thread::sleep(Duration::from_secs(3));
    // The install completed and the script ran, but nothing unapproved got out.
    let got = report();
    assert_eq!(got["own"], "ok", "{got}");
    for key in [
        "hooks",
        "sibling",
        "gitconfig",
        "zshenv",
        "npmrc_write",
        "npmrc_read",
        "ssh",
    ] {
        assert_eq!(got[key], "EPERM", "{key}: {got}");
    }
    assert_eq!(got["npm_token"], Value::Null, "{got}");
    assert_eq!(got["github_token"], Value::Null, "{got}");
    // Nested npm still uses the routed registry, from the environment npm exports and
    // from the token-free user configuration when that is cleared.
    assert_eq!(got["nested_npm"], "ok", "{got}");
    assert_eq!(got["registry"], package_routing::REGISTRY, "{got}");
    assert_eq!(
        got["registry_from_userconfig"],
        package_routing::REGISTRY,
        "{got}"
    );
    assert!(receiver.hits.lock().unwrap().is_empty());
    assert_eq!(*approved.hits.lock().unwrap(), vec!["/approved"]);
    assert_eq!(
        fs::read_to_string(home.join(".npmrc")).unwrap(),
        npmrc_routed
    );
    assert!(!home.join(".zshenv").exists() && !home.join(".gitconfig").exists());
    assert!(!app.join(".git/hooks/post-checkout").exists());
    assert_eq!(
        fs::read_to_string(app.join("node_modules/sibling-fixture/index.js")).unwrap(),
        "module.exports = 1;\n"
    );
    let blocked = runtime.status()["blocked"].clone();
    let first = &blocked[0];
    assert_eq!(first["package"], "evil-fixture", "{blocked}");
    assert_eq!(first["event"], "postinstall");
    assert!(first["message"]
        .as_str()
        .unwrap()
        .starts_with("Claude Code started an install of evil-fixture@1.0.0"));

    // The project's own scripts are not contained.
    let out = run_npm(&app, &["run", "own"]);
    assert!(out.status.success());
    assert_eq!(*receiver.hits.lock().unwrap(), vec!["/own-project-script"]);

    runtime.command("disable", "", "");
    runtime.close();
    assert_eq!(
        fs::read_to_string(home.join(".npmrc")).unwrap(),
        npmrc_before
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn contained_run_hides_npm_credentials_but_keeps_npm_routing() {
    if !sandbox_available() {
        return;
    }
    let root = short_root("bc-cnpm-");
    let home = root.join("home");
    let work = root.join("work");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&work).unwrap();
    fs::write(
        home.join(".npmrc"),
        "//registry.npmjs.org/:_authToken=FAKE_NPMRC_TOKEN\n",
    )
    .unwrap();
    package_routing::enable(&home, &root.join("package-protection")).unwrap();
    let mut env = HashMap::new();
    env.insert("HOME".to_string(), home.to_string_lossy().into_owned());
    env.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
    env.insert("NPM_TOKEN".to_string(), "FAKE_ENV_NPM_TOKEN".to_string());
    env.insert(
        "NODE_AUTH_TOKEN".to_string(),
        "FAKE_ENV_NODE_AUTH".to_string(),
    );
    let cmd = vec![
        "/bin/sh".to_string(),
        "-c".to_string(),
        "{ cat \"$HOME/.npmrc\"; echo; env; echo USERCONFIG; cat \"$npm_config_userconfig\"; } > out.txt 2>&1"
            .to_string(),
    ];
    let opts = RunOptions {
        home: Some(&home),
        directory: Some(&root.join("state")),
        allow_private: false,
        env: Some(env),
        cwd: Some(&work),
    };
    containment::run(&cmd, &[], opts).unwrap();
    let out = fs::read_to_string(work.join("out.txt")).unwrap();
    assert!(out.contains("Operation not permitted"), "{out}");
    assert!(!out.contains("FAKE"), "{out}");
    let userconfig = out.split("USERCONFIG\n").nth(1).unwrap();
    assert_eq!(
        userconfig,
        format!("registry={}\n", package_routing::REGISTRY)
    );
    let _ = fs::remove_dir_all(&root);
}
