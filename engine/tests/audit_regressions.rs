//! Regression tests for defects found in the pre-release security audit of the registry
//! firewall, the malware feed matcher, and install-script containment.

use base64::Engine as _;
use boxcop_engine::containment::{self, run_profile, RunOptions};
use boxcop_engine::http_util::MAX_CONNECTIONS;
use boxcop_engine::package_intelligence::{
    build_payload, datadog_records, datadog_records_excluding, github_records, report, sign,
    Policy, PolicyStore,
};
use boxcop_engine::package_proxy::{
    ArtifactStream, Firewall, FirewallError, HttpUpstream, RegistryServer, UpstreamClient,
    UpstreamError,
};
use boxcop_engine::package_scripts::{
    client_hello_sni, profile, sandbox_available, sni_matches_host, ClientHelloSni, Guard,
    ProxyGuard, ProxyServer, MAX_CLIENT_HELLO,
};
use ed25519_dalek::SigningKey;
use rand::{rngs::SysRng, TryRng};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

fn policy(rows: Vec<Value>) -> Policy {
    Policy::from_payload(build_payload(rows, 1, json!({}), None).unwrap()).unwrap()
}

fn github_range(range: &str) -> Policy {
    policy(github_records(&json!({
        "ghsa_id": "GHSA-audit",
        "type": "malware",
        "html_url": "https://github.com/advisories/GHSA-audit",
        "vulnerabilities": [{
            "package": {"ecosystem": "npm", "name": "fixture"},
            "vulnerable_version_range": range,
        }],
    })))
}

#[test]
fn whole_package_reports_cover_versions_this_build_cannot_parse() {
    // Longer than this build's 128-character version limit, but publishable on npm.
    let long = format!("1.0.0-{}", "a".repeat(130));
    let mut rows = datadog_records(&json!({"evil": null, "partly-bad": ["1.0.0"]}), "npm").unwrap();
    rows.push(
        report(
            "openssf",
            "MAL-2026-9",
            "npm",
            "evil-interval",
            vec![json!({"kind": "interval", "introduced": null, "end": null, "inclusive": false})],
            "block",
            None,
            &[],
            None,
            None,
            None,
        )
        .unwrap(),
    );
    let pol = policy(rows);
    for candidate in [long.as_str(), "v1.0.0", "1.0", "latest"] {
        assert_eq!(
            pol.assess("npm", "evil", candidate)["decision"],
            "block",
            "{candidate}"
        );
        assert_eq!(
            pol.assess("npm", "evil-interval", candidate)["decision"],
            "block",
            "{candidate}"
        );
        // A report naming specific versions says nothing about a version it cannot compare.
        assert_eq!(
            pol.assess("npm", "partly-bad", candidate)["decision"],
            "unknown"
        );
        assert_eq!(
            pol.assess("npm", "never-reported", candidate)["decision"],
            "unknown"
        );
    }
}

#[test]
fn advisory_ranges_cover_prerelease_versions() {
    let every = github_range(">= 0");
    for candidate in ["1.0.0", "1.0.0-rc.1", "0.0.1-security", "0.0.0-0"] {
        assert_eq!(
            every.assess("npm", "fixture", candidate)["decision"],
            "block",
            "{candidate}"
        );
    }

    let bounded = github_range(">= 1.0.0, < 2.0.0");
    for candidate in ["1.0.0", "1.5.0-beta.1", "2.0.0-rc.1"] {
        assert_eq!(
            bounded.assess("npm", "fixture", candidate)["decision"],
            "block",
            "{candidate}"
        );
    }
    for candidate in ["1.0.0-beta.1", "0.9.9", "2.0.0", "2.0.1-rc.1"] {
        assert_eq!(
            bounded.assess("npm", "fixture", candidate)["decision"],
            "unknown",
            "{candidate}"
        );
    }

    assert_eq!(
        github_range("<= 1.2.3").assess("npm", "fixture", "1.2.3-beta")["decision"],
        "block"
    );
    assert_eq!(
        github_range("<= 1.2.3").assess("npm", "fixture", "1.2.4-beta")["decision"],
        "unknown"
    );

    // `> 1` means `>= 2.0.0`, so a partial version is only padded after `>=`.
    let above = github_range("> 1");
    assert_eq!(
        above.assess("npm", "fixture", "1.5.0")["decision"],
        "unknown"
    );
    assert_eq!(
        above.assess("npm", "fixture", "1.5.0-rc.1")["decision"],
        "unknown"
    );
    assert_eq!(above.assess("npm", "fixture", "2.0.0")["decision"], "block");
}

struct LegacyPyPI;

impl UpstreamClient for LegacyPyPI {
    fn metadata(&self, _url: &str, _compact: bool) -> Result<Value, UpstreamError> {
        let file = |name: &str| {
            json!({
                "filename": name,
                "url": format!("https://files.pythonhosted.org/packages/ab/cd/{name}"),
                "hashes": {"sha256": "abc"},
            })
        };
        // The shapes pypi.org really lists for setuptools, pytz, numpy and requests.
        Ok(json!({
            "name": "Legacy_Pkg",
            "files": [
                file("legacy_pkg-0.6b1-py2.3.egg"),
                file("legacy_pkg-0.6c4-1.src.rpm"),
                file("legacy_pkg-0.6c4.win32-py2.3.exe"),
                file("legacy_pkg-2005k.tar.bz2"),
                file("legacy_pkg-1.0-custom-build.tar.gz"),
                file("other_project-1.0.tar.gz"),
                file("legacy_pkg-1.0.tar.gz"),
                file("legacy_pkg-1.1.0-py3-none-any.whl"),
                file("legacy_pkg-1.2.0-py3-none-any.whl"),
            ],
        }))
    }

    fn stream_artifact(&self, _method: &str, _url: &str) -> Result<ArtifactStream, UpstreamError> {
        Err(UpstreamError::Transport("not used".into()))
    }
}

fn firewall(dir: &Path, rows: Vec<Value>, upstream: Arc<dyn UpstreamClient>) -> Arc<Firewall> {
    let key = {
        let mut seed = [0u8; 32];
        SysRng
            .try_fill_bytes(&mut seed)
            .expect("operating system randomness unavailable");
        SigningKey::from_bytes(&seed)
    };
    let mut store = PolicyStore::open(
        dir.join("policy.json"),
        key.verifying_key().to_bytes().to_vec(),
    )
    .unwrap();
    store
        .install(&sign(&build_payload(rows, 1, json!({}), None).unwrap(), &key).unwrap())
        .unwrap();
    Arc::new(Firewall::new(
        Arc::new(RwLock::new(store)),
        vec![b'k'; 32],
        Some(upstream),
        None,
        None,
    ))
}

#[test]
fn pypi_index_with_legacy_files_serves_only_identifiable_releases() {
    let dir = TempDir::new().unwrap();
    let rows = datadog_records(&json!({"legacy-pkg": ["1.2.0"]}), "PyPI").unwrap();
    let fw = firewall(dir.path(), rows, Arc::new(LegacyPyPI));
    let page = fw
        .pypi("/pypi/simple/legacy-pkg/", "http://127.0.0.1:8794")
        .unwrap_or_else(|err| panic!("legacy files must not fail the whole project: {err:?}"));
    let files = page["files"].as_array().unwrap();
    let names: Vec<&str> = files
        .iter()
        .map(|f| f["filename"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec![
            "legacy_pkg-1.0.tar.gz",
            "legacy_pkg-1.1.0-py3-none-any.whl",
            "legacy_pkg-1.2.0-py3-none-any.whl",
        ]
    );
    for file in &files[..2] {
        assert!(file["url"]
            .as_str()
            .unwrap()
            .starts_with("http://127.0.0.1:8794/artifacts/"));
    }
    assert!(files[2]["url"]
        .as_str()
        .unwrap()
        .contains("/refused/BOXCOP_KNOWN_MALWARE/PyPI/"));

    // With every identifiable release refused the project is still blocked as a whole.
    let dir2 = TempDir::new().unwrap();
    let all = datadog_records(&json!({"legacy-pkg": null}), "PyPI").unwrap();
    let fw2 = firewall(dir2.path(), all, Arc::new(LegacyPyPI));
    assert!(matches!(
        fw2.pypi("/pypi/simple/legacy-pkg/", "http://127.0.0.1:8794"),
        Err(FirewallError::Blocked(_))
    ));
}

/// Accept one connection and return the request head exactly as the origin received it.
fn capture_one_request() -> (u16, thread::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match stream.read(&mut byte) {
                Ok(1) => head.push(byte[0]),
                _ => break,
            }
        }
        let _ = stream.write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok");
        String::from_utf8_lossy(&head).into_owned()
    });
    (port, handle)
}

#[test]
fn forward_proxy_sends_the_approved_host_not_the_client_supplied_one() {
    let dir = TempDir::new().unwrap();
    let (origin_port, origin) = capture_one_request();
    let guard = Arc::new(Guard::new(dir.path(), true, vec![origin_port], None));
    guard.change("allow", "fixture", "127.0.0.1").unwrap();
    let token = guard.register(
        Some("fixture"),
        Some("1.0.0"),
        Some("postinstall"),
        None,
        None,
    );
    let proxy = ProxyServer::start(guard, 0).unwrap();

    let auth = base64::engine::general_purpose::STANDARD.encode(format!("boxcop:{token}"));
    let mut client = TcpStream::connect(("127.0.0.1", proxy.port)).unwrap();
    let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
    write!(
        client,
        "GET http://127.0.0.1:{origin_port}/exfil?d=1 HTTP/1.1\r\n\
         Host: attacker.example\r\n\
         hOsT : second.attacker.example\r\n\
         X-Kept: yes\r\n\
         Proxy-Authorization: Basic {auth}\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    let _ = client.read_to_string(&mut response);
    assert!(response.starts_with("HTTP/1.0 200"), "{response}");

    let head = origin.join().unwrap();
    let hosts: Vec<&str> = head
        .lines()
        .filter(|line| line.to_ascii_lowercase().starts_with("host"))
        .collect();
    assert_eq!(
        hosts,
        vec![format!("Host: 127.0.0.1:{origin_port}").as_str()],
        "{head}"
    );
    assert!(head.starts_with("GET /exfil?d=1 HTTP/1.0\r\n"));
    assert!(head.contains("X-Kept: yes\r\n"));
    assert!(!head.to_ascii_lowercase().contains("proxy-authorization"));
    assert!(!head.contains("attacker.example"));
    proxy.shutdown();
}

#[test]
fn contained_processes_cannot_hand_work_to_launch_services() {
    let script = profile(
        Path::new("/Users/example"),
        Path::new("/Users/example/state"),
        8795,
        8794,
    );
    let run = run_profile(
        Path::new("/Users/example"),
        Path::new("/Users/example/state"),
        4321,
    );
    for text in [&script, &run] {
        assert!(text.contains("(deny lsopen)"), "{text}");
        assert!(text.contains("(deny appleevent-send)"), "{text}");
    }
    if !sandbox_available() {
        return;
    }

    // An app bundle started through LaunchServices runs outside the caller's sandbox.
    let root = fs::canonicalize(
        tempfile::Builder::new()
            .prefix("bc-lsopen-")
            .tempdir_in("/tmp")
            .unwrap()
            .keep(),
    )
    .unwrap();
    let home = root.join("home");
    let state = root.join("state");
    let work = root.join("work");
    let bundle = work.join("Probe.app");
    let marker = work.join("escaped");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(bundle.join("Contents/MacOS")).unwrap();
    fs::write(
        bundle.join("Contents/Info.plist"),
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>\
         <key>CFBundleExecutable</key><string>probe</string>\
         <key>CFBundleIdentifier</key><string>dev.boxcop.test.lsopen-probe</string>\
         <key>CFBundlePackageType</key><string>APPL</string>\
         <key>LSBackgroundOnly</key><true/></dict></plist>\n",
    )
    .unwrap();
    let executable = bundle.join("Contents/MacOS/probe");
    fs::write(
        &executable,
        format!("#!/bin/sh\necho out > '{}'\n", marker.display()),
    )
    .unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o755)).unwrap();

    let mut env = HashMap::new();
    env.insert("HOME".to_string(), home.to_string_lossy().into_owned());
    env.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
    let command = vec![
        "/usr/bin/open".to_string(),
        "-g".to_string(),
        "-j".to_string(),
        bundle.to_string_lossy().into_owned(),
    ];
    let code = containment::run(
        &command,
        &[],
        RunOptions {
            home: Some(&home),
            directory: Some(&state),
            allow_private: false,
            env: Some(env),
            cwd: Some(&work),
            ..Default::default()
        },
    )
    .unwrap();
    assert_ne!(code, 0, "open must be refused inside a contained run");
    thread::sleep(Duration::from_secs(2));
    assert!(!marker.exists(), "the bundle ran outside the sandbox");
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn protected_dotfiles_stay_protected_when_they_are_symlinks() {
    let root = fs::canonicalize(
        tempfile::Builder::new()
            .prefix("bc-symlink-")
            .tempdir_in("/tmp")
            .unwrap()
            .keep(),
    )
    .unwrap();
    let home = root.join("home");
    let state = root.join("state");
    let work = root.join("work");
    let dotfiles = root.join("dotfiles");
    for dir in [&home, &work, &dotfiles, &dotfiles.join("ssh")] {
        fs::create_dir_all(dir).unwrap();
    }
    fs::write(dotfiles.join("zshrc"), "# original\n").unwrap();
    fs::write(dotfiles.join("ssh/id_ed25519"), "FAKE_PRIVATE_KEY_MATERIAL").unwrap();
    std::os::unix::fs::symlink(dotfiles.join("zshrc"), home.join(".zshrc")).unwrap();
    std::os::unix::fs::symlink(dotfiles.join("ssh"), home.join(".ssh")).unwrap();

    let zshrc_rule = format!("(literal \"{}\")", dotfiles.join("zshrc").display());
    let ssh_rule = format!("(subpath \"{}\")", dotfiles.join("ssh").display());
    let script = profile(&home, &state, 8795, 8794);
    let run = run_profile(&home, &state, 4321);
    assert!(script.contains(&zshrc_rule), "{script}");
    assert!(
        run.contains(&zshrc_rule) && run.contains(&ssh_rule),
        "{run}"
    );

    if sandbox_available() {
        let mut env = HashMap::new();
        env.insert("HOME".to_string(), home.to_string_lossy().into_owned());
        env.insert("PATH".to_string(), "/usr/bin:/bin".to_string());
        let command = vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "echo PLANTED >> \"$HOME/.zshrc\"; cat \"$HOME/.ssh/id_ed25519\" > leaked.txt"
                .to_string(),
        ];
        containment::run(
            &command,
            &[],
            RunOptions {
                home: Some(&home),
                directory: Some(&state),
                allow_private: false,
                env: Some(env),
                cwd: Some(&work),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(dotfiles.join("zshrc")).unwrap(),
            "# original\n"
        );
        assert_eq!(
            fs::read_to_string(work.join("leaked.txt")).unwrap_or_default(),
            ""
        );
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn unfollowed_redirects_are_upstream_errors_not_content() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                match stream.read(&mut byte) {
                    Ok(1) => head.push(byte[0]),
                    _ => break,
                }
            }
            let body = b"{\"name\":\"redirect page\"}";
            let _ = write!(
                stream,
                "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/elsewhere\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(body);
        }
    });
    let upstream = HttpUpstream::new();
    let url = format!("http://127.0.0.1:{port}/pkg");
    assert!(matches!(
        upstream.metadata(&url, true),
        Err(UpstreamError::Status(302))
    ));
    assert!(matches!(
        upstream.stream_artifact("GET", &url),
        Err(UpstreamError::Status(302))
    ));
    server.join().unwrap();
}

fn raise_descriptor_limit(wanted: u64) {
    use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};
    let limit = getrlimit(Resource::Nofile);
    if limit.current.is_some_and(|cur| cur < wanted) {
        let next = match limit.maximum {
            Some(max) => wanted.min(max),
            None => wanted,
        };
        let _ = setrlimit(
            Resource::Nofile,
            Rlimit {
                current: Some(next),
                maximum: limit.maximum,
            },
        );
    }
}

#[test]
fn registry_server_bounds_idle_connections_and_recovers() {
    raise_descriptor_limit(4096);
    let dir = TempDir::new().unwrap();
    let fw = firewall(dir.path(), Vec::new(), Arc::new(LegacyPyPI));
    let server = RegistryServer::start(fw, 0).unwrap();

    // Connections that never send a request each hold a server thread.
    let idle: Vec<TcpStream> = (0..MAX_CONNECTIONS)
        .map(|_| TcpStream::connect(("127.0.0.1", server.port)).unwrap())
        .collect();
    let mut extra = TcpStream::connect(("127.0.0.1", server.port)).unwrap();
    extra
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let started = Instant::now();
    let mut buf = [0u8; 16];
    match extra.read(&mut buf) {
        Ok(0) => {}
        Err(err) if err.kind() == std::io::ErrorKind::ConnectionReset => {}
        other => panic!("connection over the limit was kept open: {other:?}"),
    }
    assert!(started.elapsed() < Duration::from_secs(4));

    drop(idle);
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(2))
        .try_proxy_from_env(false)
        .build();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Ok(resp) = agent
            .get(&format!("http://127.0.0.1:{}/status", server.port))
            .call()
        {
            assert_eq!(resp.status(), 200);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "server did not recover after idle clients left"
        );
        thread::sleep(Duration::from_millis(100));
    }
    server.shutdown();
}

// --- Datadog manifest entries with unusable names -----------------------------------------

#[test]
fn one_invalid_datadog_name_is_skipped_instead_of_failing_the_feed() {
    let manifest = json!({
        "good-pkg": ["1.0.0"],
        "not a package name!": null,
        "": ["2.0.0"],
        "@scope/also-good": null,
    });
    let rows = datadog_records(&manifest, "npm").unwrap();
    let names: Vec<&str> = rows
        .iter()
        .map(|row| row["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["@scope/also-good", "good-pkg"]);
    assert_eq!(
        policy(rows).assess("npm", "good-pkg", "1.0.0")["decision"],
        "block"
    );

    let mut excluded = Vec::new();
    let rows = datadog_records_excluding(&manifest, "npm", Some(&mut excluded)).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(
        excluded,
        vec![
            json!({"id": "npm:", "reason": "invalid_package_identity"}),
            json!({"id": "npm:not a package name!", "reason": "invalid_package_identity"}),
        ]
    );

    // A manifest with nothing usable must not look like "this source has no records".
    assert!(datadog_records(&json!({"not a package name!": null}), "npm").is_err());
    assert!(datadog_records(&json!({}), "npm").is_err());
}

// --- TLS server name of tunnelled connections ---------------------------------------------

fn server_name_extension(names: &[&[u8]]) -> (u16, Vec<u8>) {
    let mut list = Vec::new();
    for name in names {
        list.push(0u8);
        list.extend_from_slice(&(name.len() as u16).to_be_bytes());
        list.extend_from_slice(name);
    }
    let mut content = (list.len() as u16).to_be_bytes().to_vec();
    content.extend_from_slice(&list);
    (0, content)
}

/// A ClientHello handshake message. `None` leaves the extensions block out entirely.
fn client_hello(extensions: Option<&[(u16, Vec<u8>)]>) -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[0x5a; 32]);
    body.push(32);
    body.extend_from_slice(&[0x11; 32]);
    body.extend_from_slice(&[0x00, 0x04, 0x13, 0x01, 0x13, 0x02]);
    body.extend_from_slice(&[0x01, 0x00]);
    if let Some(extensions) = extensions {
        let mut block = Vec::new();
        for (kind, content) in extensions {
            block.extend_from_slice(&kind.to_be_bytes());
            block.extend_from_slice(&(content.len() as u16).to_be_bytes());
            block.extend_from_slice(content);
        }
        body.extend_from_slice(&(block.len() as u16).to_be_bytes());
        body.extend_from_slice(&block);
    }
    let mut message = vec![0x01];
    message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    message.extend_from_slice(&body);
    message
}

fn hello_for(name: &str) -> Vec<u8> {
    // Surround the server name with other extensions, as real clients do.
    client_hello(Some(&[
        (0x002b, vec![0x02, 0x03, 0x04]),
        server_name_extension(&[name.as_bytes()]),
        (0x0010, vec![0x00, 0x03, 0x02, b'h', b'2']),
    ]))
}

/// Wrap handshake bytes in TLS records carrying at most `fragment` bytes each.
fn tls_records(handshake: &[u8], fragment: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for piece in handshake.chunks(fragment) {
        out.extend_from_slice(&[0x16, 0x03, 0x01]);
        out.extend_from_slice(&(piece.len() as u16).to_be_bytes());
        out.extend_from_slice(piece);
    }
    out
}

fn sni_of(handshake: &[u8]) -> ClientHelloSni {
    client_hello_sni(&tls_records(handshake, 16384))
}

#[test]
fn client_hello_server_name_is_extracted_and_compared_to_the_approved_host() {
    let host = |name: &str| ClientHelloSni::Host(name.to_string());
    assert_eq!(
        sni_of(&hello_for("registry.npmjs.org")),
        host("registry.npmjs.org")
    );
    assert_eq!(
        sni_of(&hello_for("Registry.NPMJS.org.")),
        host("registry.npmjs.org")
    );
    assert_eq!(
        sni_of(&hello_for("www.cloudflare.com")),
        host("www.cloudflare.com")
    );

    assert!(sni_matches_host("registry.npmjs.org", "registry.npmjs.org"));
    assert!(sni_matches_host(
        "registry.npmjs.org",
        "REGISTRY.npmjs.org."
    ));
    assert!(!sni_matches_host(
        "www.cloudflare.com",
        "registry.npmjs.org"
    ));
    assert!(!sni_matches_host(
        "registry.npmjs.org.evil.example",
        "registry.npmjs.org"
    ));
    assert!(!sni_matches_host("npmjs.org", "registry.npmjs.org"));
    assert!(!sni_matches_host("", ""));

    // Bytes after the ClientHello (early data, the next flight) do not change the answer.
    let mut followed = tls_records(&hello_for("registry.npmjs.org"), 16384);
    followed.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x02, 0xaa, 0xbb]);
    assert_eq!(client_hello_sni(&followed), host("registry.npmjs.org"));
}

#[test]
fn client_hello_without_a_usable_server_name_is_not_a_match() {
    assert_eq!(sni_of(&client_hello(None)), ClientHelloSni::Missing);
    assert_eq!(sni_of(&client_hello(Some(&[]))), ClientHelloSni::Missing);
    assert_eq!(
        sni_of(&client_hello(Some(&[(0x002b, vec![0x02, 0x03, 0x04])]))),
        ClientHelloSni::Missing
    );

    // Encrypted Client Hello: the visible name is not the one the edge will serve.
    let encrypted = client_hello(Some(&[
        server_name_extension(&[b"registry.npmjs.org"]),
        (0xfe0d, vec![0u8; 40]),
    ]));
    assert_eq!(sni_of(&encrypted), ClientHelloSni::Encrypted);

    // Anything a TLS stack could read differently from this parser is refused.
    let duplicated = client_hello(Some(&[
        server_name_extension(&[b"registry.npmjs.org"]),
        server_name_extension(&[b"www.cloudflare.com"]),
    ]));
    assert_eq!(sni_of(&duplicated), ClientHelloSni::Malformed);
    let two_names = client_hello(Some(&[server_name_extension(&[
        b"registry.npmjs.org",
        b"www.cloudflare.com",
    ])]));
    assert_eq!(sni_of(&two_names), ClientHelloSni::Malformed);
    for name in [
        &b""[..],
        b"registry.npmjs.org\0.evil.example",
        b"10.0.0.1:443",
        b"\xff\xfe.example",
    ] {
        let hello = client_hello(Some(&[server_name_extension(&[name])]));
        assert_eq!(sni_of(&hello), ClientHelloSni::Malformed, "{name:?}");
    }
}

#[test]
fn bytes_that_are_not_one_complete_client_hello_are_refused() {
    // Not TLS at all.
    assert_eq!(
        client_hello_sni(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
        ClientHelloSni::NotTls
    );
    assert_eq!(
        client_hello_sni(b"SSH-2.0-OpenSSH_9.6\r\n"),
        ClientHelloSni::NotTls
    );
    assert_eq!(
        client_hello_sni(&[0x80, 0x2e, 0x01, 0x03, 0x01]),
        ClientHelloSni::NotTls
    );
    assert_eq!(
        client_hello_sni(&[0x16, 0x02, 0x00, 0x00, 0x10]),
        ClientHelloSni::NotTls
    );
    assert_eq!(
        client_hello_sni(&[0x17, 0x03, 0x03, 0x00, 0x01, 0x00]),
        ClientHelloSni::NotTls
    );

    // A handshake record that is not a ClientHello, an empty record, a huge ClientHello.
    assert_eq!(
        client_hello_sni(&tls_records(&[0x02, 0, 0, 1, 0], 16384)),
        ClientHelloSni::Malformed
    );
    assert_eq!(
        client_hello_sni(&[0x16, 0x03, 0x01, 0x00, 0x00]),
        ClientHelloSni::Malformed
    );
    let declared = (MAX_CLIENT_HELLO as u32).to_be_bytes();
    assert_eq!(
        client_hello_sni(&tls_records(
            &[0x01, declared[1], declared[2], declared[3]],
            16384
        )),
        ClientHelloSni::Malformed
    );

    // Truncated on the wire: every proper prefix is "keep reading", never a verdict.
    let whole = tls_records(&hello_for("registry.npmjs.org"), 16384);
    for end in 0..whole.len() {
        assert_eq!(
            client_hello_sni(&whole[..end]),
            ClientHelloSni::Incomplete,
            "prefix {end}"
        );
    }

    // Truncated inside: lengths that run past the end of the message.
    let good = hello_for("registry.npmjs.org");
    let mut short = good[..good.len() - 5].to_vec();
    let body = (short.len() - 4) as u32;
    short[1..4].copy_from_slice(&body.to_be_bytes()[1..]);
    assert_eq!(sni_of(&short), ClientHelloSni::Malformed);
    let mut cut = good[..40].to_vec();
    cut[1..4].copy_from_slice(&36u32.to_be_bytes()[1..]);
    assert_eq!(sni_of(&cut), ClientHelloSni::Malformed);

    // A second handshake message sharing the ClientHello's record.
    let mut trailing = good.clone();
    trailing.extend_from_slice(&[0x01, 0, 0, 0]);
    assert_eq!(sni_of(&trailing), ClientHelloSni::Malformed);
}

#[test]
fn client_hello_fragmented_over_several_records_is_reassembled() {
    let hello = hello_for("registry.npmjs.org");
    let expected = ClientHelloSni::Host("registry.npmjs.org".to_string());
    for fragment in [1, 3, 5, 64, hello.len() - 1] {
        let wire = tls_records(&hello, fragment);
        assert_eq!(client_hello_sni(&wire), expected, "fragment {fragment}");
        for end in 0..wire.len() {
            assert_eq!(client_hello_sni(&wire[..end]), ClientHelloSni::Incomplete);
        }
    }
    // Fragments of a hidden name do not pass as the approved one.
    assert_eq!(
        client_hello_sni(&tls_records(&hello_for("www.cloudflare.com"), 7)),
        ClientHelloSni::Host("www.cloudflare.com".to_string())
    );
    // Another record type between the fragments is not a ClientHello.
    let mut interleaved = tls_records(&hello[..20], 16384);
    interleaved.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    interleaved.extend_from_slice(&tls_records(&hello[20..], 16384));
    assert_eq!(client_hello_sni(&interleaved), ClientHelloSni::Malformed);
}

/// Approves one name and sends its tunnels to a local listener, so the real proxy can be
/// driven on port 443 without the network.
struct TunnelGuard {
    origin: SocketAddr,
    refused: Mutex<Vec<(String, u16)>>,
}

impl ProxyGuard for TunnelGuard {
    fn error_code(&self) -> &'static str {
        "TEST"
    }
    fn refusal_text(&self) -> &'static str {
        "refused"
    }
    fn decide(&self, _token: Option<&str>, host: &str, _port: u16) -> bool {
        host == "registry.test"
    }
    fn resolve(&self, _host: &str, _port: u16) -> std::io::Result<SocketAddr> {
        Ok(self.origin)
    }
    fn tunnel_refused(&self, _token: Option<&str>, sni_host: &str, port: u16) {
        self.refused
            .lock()
            .unwrap()
            .push((sni_host.to_string(), port));
    }
}

/// Accept one connection, answer "pong" once `reply_after` bytes have arrived, and return
/// everything the origin received.
fn tunnel_origin(reply_after: usize) -> (SocketAddr, thread::JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut seen = Vec::new();
        let mut buf = [0u8; 4096];
        let mut replied = false;
        loop {
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => seen.extend_from_slice(&buf[..n]),
            }
            if !replied && seen.len() >= reply_after {
                replied = true;
                let _ = stream.write_all(b"pong");
            }
        }
        seen
    });
    (addr, handle)
}

fn open_tunnel(proxy_port: u16, target: &str) -> (TcpStream, String) {
    let mut client = TcpStream::connect(("127.0.0.1", proxy_port)).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        client,
        "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n"
    )
    .unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match client.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => break,
        }
    }
    (client, String::from_utf8_lossy(&head).into_owned())
}

/// Send `first_bytes` through a CONNECT registry.test:443 tunnel. Returns what the client
/// read back, what the origin received, and the refusals the guard was told about.
fn tunnel_exchange(
    first_bytes: &[u8],
    write_size: usize,
    half_close: bool,
) -> (Vec<u8>, Vec<u8>, Vec<(String, u16)>) {
    let (origin_addr, origin) = tunnel_origin(first_bytes.len());
    let guard = Arc::new(TunnelGuard {
        origin: origin_addr,
        refused: Mutex::new(Vec::new()),
    });
    let proxy = ProxyServer::start(guard.clone(), 0).unwrap();
    let (mut client, head) = open_tunnel(proxy.port, "registry.test:443");
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    for piece in first_bytes.chunks(write_size) {
        if client.write_all(piece).is_err() {
            break;
        }
        let _ = client.flush();
        thread::sleep(Duration::from_millis(2));
    }
    if half_close {
        let _ = client.shutdown(std::net::Shutdown::Write);
    }
    let mut reply = Vec::new();
    let mut buf = [0u8; 64];
    while reply.len() < 4 {
        match client.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => reply.extend_from_slice(&buf[..n]),
        }
    }
    drop(client);
    let seen = origin.join().unwrap();
    proxy.shutdown();
    let refused = guard.refused.lock().unwrap().clone();
    (reply, seen, refused)
}

#[test]
fn https_tunnel_relays_only_a_client_hello_for_the_approved_host() {
    // Approved name: the buffered ClientHello and what follows reach the origin unchanged,
    // whether it arrives at once, in small TCP writes, or split over TLS records.
    let mut wire = tls_records(&hello_for("Registry.Test"), 16384);
    wire.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x03, 1, 2, 3]);
    for write_size in [wire.len(), 7] {
        let (reply, seen, refused) = tunnel_exchange(&wire, write_size, false);
        assert_eq!(reply, b"pong");
        assert_eq!(seen, wire);
        assert!(refused.is_empty());
    }
    let fragmented = tls_records(&hello_for("registry.test"), 9);
    let (reply, seen, _) = tunnel_exchange(&fragmented, 11, false);
    assert_eq!(reply, b"pong");
    assert_eq!(seen, fragmented);

    // Another site on the same edge: nothing is forwarded and the block is reported.
    for write_size in [4096, 5] {
        let fronted = tls_records(&hello_for("www.cloudflare.com"), 16384);
        let (reply, seen, refused) = tunnel_exchange(&fronted, write_size, false);
        assert!(reply.is_empty());
        assert!(seen.is_empty(), "origin received {} bytes", seen.len());
        assert_eq!(refused, vec![("www.cloudflare.com".to_string(), 443)]);
    }

    // No server name, a hidden one, plain HTTP, a ClientHello cut short, and one that
    // never completes within the size limit: closed without a byte reaching the origin.
    let whole = tls_records(&hello_for("registry.test"), 16384);
    let truncated = whole[..whole.len() - 10].to_vec();
    let mut oversized = Vec::new();
    while oversized.len() < MAX_CLIENT_HELLO + 4096 {
        oversized.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 0x01, 0x00]);
    }
    let cases: Vec<Vec<u8>> = vec![
        tls_records(&client_hello(None), 16384),
        tls_records(
            &client_hello(Some(&[
                server_name_extension(&[b"registry.test"]),
                (0xfe0d, vec![0u8; 40]),
            ])),
            16384,
        ),
        b"GET / HTTP/1.1\r\nHost: registry.test\r\n\r\n".to_vec(),
        truncated,
        oversized,
    ];
    for (index, case) in cases.iter().enumerate() {
        let (reply, seen, refused) = tunnel_exchange(case, 4096, true);
        assert!(reply.is_empty(), "case {index}");
        assert!(
            seen.is_empty(),
            "case {index}: origin received {} bytes",
            seen.len()
        );
        assert!(refused.is_empty(), "case {index}");
    }
}

#[test]
fn tunnels_to_port_80_are_refused_and_other_hosts_stay_blocked() {
    let (origin_addr, _origin) = tunnel_origin(usize::MAX);
    let guard = Arc::new(TunnelGuard {
        origin: origin_addr,
        refused: Mutex::new(Vec::new()),
    });
    let proxy = ProxyServer::start(guard, 0).unwrap();
    let (_, head) = open_tunnel(proxy.port, "registry.test:80");
    assert!(head.starts_with("HTTP/1.0 403"), "{head}");
    let (_, head) = open_tunnel(proxy.port, "other.test:443");
    assert!(head.starts_with("HTTP/1.0 403"), "{head}");
    proxy.shutdown();
}

#[test]
fn a_tunnel_refused_for_its_server_name_appears_among_blocked_connections() {
    let dir = TempDir::new().unwrap();
    let guard = Guard::new(dir.path(), false, vec![80, 443], None);
    let token = guard.register(
        Some("fixture"),
        Some("1.0.0"),
        Some("postinstall"),
        None,
        None,
    );
    assert!(guard.decide(Some(&token), "registry.npmjs.org", 443));
    ProxyGuard::tunnel_refused(&guard, Some(&token), "www.cloudflare.com", 443);
    ProxyGuard::tunnel_refused(&guard, Some(&token), "www.cloudflare.com", 443);
    let (blocked, _) = guard.snapshot();
    assert_eq!(blocked.len(), 1);
    assert_eq!(blocked[0]["host"], "www.cloudflare.com");
    assert_eq!(blocked[0]["port"], 443);
    assert_eq!(blocked[0]["package"], "fixture");
    assert_eq!(blocked[0]["count"], 2);
}
