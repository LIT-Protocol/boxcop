//! Software remediation planner, preview, fingerprint approval, apply/rescan, and console snapshot tests.

use boxcop_engine::exposure_advisories::findings;
use boxcop_engine::remediation_console::ConsoleLog;
use boxcop_engine::software_remediation::{
    apply_with, checked_executable, digest, items_for_home, load_results_in, prepare_with, redact,
    run, save_result_in, RemediationOps, UpdateError,
};
use serde_json::{json, Value};
use std::collections::VecDeque;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use tempfile::TempDir;

fn make_record(name: &str, version: &str, path: &str, kind: &str) -> Value {
    json!({
        "id": &digest(&Value::String(path.to_string()))[..24],
        "name": name,
        "version": version,
        "path": path,
        "kind": kind,
        "advisories": findings(name, version, "unknown", "unknown"),
        "metadata_sha256": "original",
        "identity": {"inode": 1},
    })
}

fn make_report(records: Vec<Value>, incomplete: bool) -> Value {
    json!({"records": records, "incomplete": incomplete})
}

fn brew_info_json(
    target: &str,
    pinned: bool,
    tap: &str,
    linked_keg: Option<&str>,
    installed: &[&str],
) -> String {
    let inst: Vec<Value> = installed.iter().map(|v| json!({"version": v})).collect();
    json!({
        "formulae": [{
            "name": "node",
            "tap": tap,
            "pinned": pinned,
            "linked_keg": linked_keg,
            "versions": {"stable": target},
            "installed": inst,
        }]
    })
    .to_string()
}

type CmdHandler = Box<dyn Fn(&[String]) -> Result<String, UpdateError> + Send + Sync>;

struct MockOps {
    home: PathBuf,
    exe: String,
    calls: Mutex<Vec<Vec<String>>>,
    handler: CmdHandler,
}

impl RemediationOps for MockOps {
    fn home(&self) -> PathBuf {
        self.home.clone()
    }
    fn run_cmd(&self, argv: &[String], _timeout: Option<f64>) -> Result<String, UpdateError> {
        self.calls.lock().unwrap().push(argv.to_vec());
        (self.handler)(argv)
    }
    fn check_executable(&self, _path: &Path, _root: &Path) -> Result<String, UpdateError> {
        Ok(self.exe.clone())
    }
}

#[test]
fn only_active_advisories_determine_whether_a_repair_needs_manual_review() {
    let home = Path::new("/Users/fixture");
    let mut receipt = make_record(
        "node",
        "26.0.0",
        "/opt/homebrew/Cellar/node/26.0.0/INSTALL_RECEIPT.json",
        "package_metadata",
    );
    for (state, adapter) in [
        ("fix_reported", "homebrew"),
        ("unresolved", "review"),
        ("unknown", "review"),
    ] {
        receipt["advisories"] = json!([
            {"id": "affected", "state": "affected_version"},
            {"id": "other", "state": state}
        ]);
        let actions = items_for_home(&make_report(vec![receipt.clone()], false), home);
        assert_eq!(actions[0]["adapter"], adapter);
    }
}

#[test]
fn remediation_grouping_homebrew_preview_fingerprint_apply_and_cleanup() {
    let home = PathBuf::from("/Users/fixture");
    let receipt = make_record(
        "node",
        "26.0.0",
        "/opt/homebrew/Cellar/node/26.0.0/INSTALL_RECEIPT.json",
        "package_metadata",
    );
    let dir_hint = make_record(
        "node",
        "26.0.0",
        "/opt/homebrew/Cellar/node/26.0.0",
        "version_directory_hint",
    );
    let nvm = make_record(
        "node",
        "24.1.0",
        "/Users/fixture/.nvm/versions/node/v24.1.0",
        "version_directory_hint",
    );

    let grouped = items_for_home(
        &make_report(vec![receipt.clone(), dir_hint.clone(), nvm], false),
        &home,
    );
    assert_eq!(grouped.len(), 2);
    let brew = grouped.iter().find(|i| i["adapter"] == "homebrew").unwrap();
    assert_eq!(brew["observation_ids"].as_array().unwrap().len(), 2);
    let rev = grouped.iter().find(|i| i["adapter"] == "review").unwrap();
    assert!(rev["detail"]
        .as_str()
        .unwrap()
        .starts_with("Migration needed"));

    // Arbitrary paths & command-injection names stay review-only
    let mut evil = make_record(
        "node; touch /tmp/pwned",
        "26.0.0",
        "/tmp/Cellar/node/26.0.0/INSTALL_RECEIPT.json",
        "package_metadata",
    );
    evil["advisories"] = json!([{"id": "TEST-1", "state": "affected_version"}]);
    assert_eq!(
        items_for_home(&make_report(vec![evil], false), &home)[0]["adapter"],
        "review"
    );

    // Preview, fingerprint stability, and metadata change invalidation
    let ops = MockOps {
        home: home.clone(),
        exe: "/opt/homebrew/bin/brew".to_string(),
        calls: Mutex::new(Vec::new()),
        handler: Box::new(|argv| {
            if argv.iter().any(|a| a == "info") {
                Ok(brew_info_json(
                    "26.12.1",
                    false,
                    "homebrew/core",
                    Some("26.0.0"),
                    &["26.0.0"],
                ))
            } else {
                Ok("Would upgrade node and dependency example".to_string())
            }
        }),
    };
    let mut source = make_report(vec![receipt.clone()], false);
    let item = items_for_home(&source, &home).remove(0);
    let plan = prepare_with(&ops, &item, &source);
    assert_eq!(plan["ready"], true);
    assert_eq!(plan["target"], "26.12.1");
    assert_eq!(
        plan["fingerprint"],
        prepare_with(&ops, &item, &source)["fingerprint"]
    );
    source["records"][0]["metadata_sha256"] = json!("changed");
    assert_ne!(
        plan["fingerprint"],
        prepare_with(&ops, &item, &source)["fingerprint"]
    );

    // Incomplete scan refuses prepare without executing brew
    let incomplete_ops = MockOps {
        home: home.clone(),
        exe: "/opt/homebrew/bin/brew".to_string(),
        calls: Mutex::new(Vec::new()),
        handler: Box::new(|_| panic!("must not run on incomplete scan")),
    };
    let inc_report = make_report(vec![receipt.clone()], true);
    assert_eq!(
        prepare_with(&incomplete_ops, &item, &inc_report)["ready"],
        false
    );
    assert!(incomplete_ops.calls.lock().unwrap().is_empty());

    // Major runtime version upgrade (24 -> 26) blocked as migration_needed
    let old_major = make_record(
        "node",
        "24.1.0",
        "/opt/homebrew/Cellar/node/24.1.0/INSTALL_RECEIPT.json",
        "package_metadata",
    );
    let old_major_report = make_report(vec![old_major], false);
    let old_major_item = items_for_home(&old_major_report, &home).remove(0);
    let major_ops = MockOps {
        home: home.clone(),
        exe: "/opt/homebrew/bin/brew".to_string(),
        calls: Mutex::new(Vec::new()),
        handler: Box::new(|_| {
            Ok(brew_info_json(
                "26.12.1",
                false,
                "homebrew/core",
                Some("24.1.0"),
                &["24.1.0"],
            ))
        }),
    };
    let major_plan = prepare_with(&major_ops, &old_major_item, &old_major_report);
    assert_eq!(major_plan["ready"], false);
    assert_eq!(major_plan["blocked_status"], "migration_needed");

    // Stale fingerprint refuses apply without mutating
    let clean_source = make_report(vec![receipt.clone()], false);
    let stale_res = apply_with(&ops, item["id"].as_str().unwrap(), &"0".repeat(64), || {
        clean_source.clone()
    });
    assert_eq!(stale_res["status"], "needs_review");

    // Apply requires positive complete rescan
    let fixed_rec = make_record(
        "node",
        "26.12.1",
        "/opt/homebrew/Cellar/node/26.12.1/INSTALL_RECEIPT.json",
        "package_metadata",
    );
    let before = make_report(vec![receipt.clone()], false);
    let good_plan = prepare_with(&ops, &item, &before);
    let fp = good_plan["fingerprint"].as_str().unwrap();

    for (after, expected) in [
        (
            make_report(vec![fixed_rec.clone()], false),
            "restart_needed",
        ),
        (make_report(vec![receipt.clone()], false), "unverified"),
        (make_report(vec![], false), "unverified"),
        (make_report(vec![fixed_rec.clone()], true), "unverified"),
        (
            make_report(vec![receipt.clone(), fixed_rec.clone()], false),
            "cleanup_needed",
        ),
    ] {
        let mut queue = VecDeque::from([before.clone(), after]);
        let res = apply_with(&ops, item["id"].as_str().unwrap(), fp, || {
            queue.pop_front().unwrap()
        });
        assert_eq!(res["status"], expected);
    }

    // Automatic cleanup runs when fixed + old both exist and succeeds when final rescan is clean
    let cleanup_ops = MockOps {
        home: home.clone(),
        exe: "/opt/homebrew/bin/brew".to_string(),
        calls: Mutex::new(Vec::new()),
        handler: Box::new(|argv| {
            if argv.iter().any(|a| a == "info") {
                Ok(brew_info_json(
                    "26.12.1",
                    false,
                    "homebrew/core",
                    Some("26.12.1"),
                    &["26.0.0", "26.12.1"],
                ))
            } else {
                Ok("Would clean old versions".to_string())
            }
        }),
    };
    let clean_plan = prepare_with(&cleanup_ops, &item, &before);
    let mut scans = VecDeque::from([
        before.clone(),
        make_report(vec![receipt.clone(), fixed_rec.clone()], false),
        make_report(vec![fixed_rec], false),
    ]);
    let auto_clean_res = apply_with(
        &cleanup_ops,
        item["id"].as_str().unwrap(),
        clean_plan["fingerprint"].as_str().unwrap(),
        || scans.pop_front().unwrap(),
    );
    assert_eq!(auto_clean_res["status"], "restart_needed");
}

#[test]
fn pillow_adapter_redaction_executable_check_timeout_and_console() {
    let dir = TempDir::new().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    let home = root.join("home");
    let app_dir = home.join("Library/Application Support/BoxCop");
    fs::create_dir_all(&app_dir).unwrap();
    fs::set_permissions(&app_dir, fs::Permissions::from_mode(0o700)).unwrap();

    // Pillow adapter resolves hash-pinned wheel & rejects reverse dependency conflicts
    let p_path = home.join(
        ".pyenv/versions/3.12.4/lib/python3.12/site-packages/pillow-12.2.0.dist-info/METADATA",
    );
    let p_rec = make_record(
        "pillow",
        "12.2.0",
        p_path.to_str().unwrap(),
        "package_metadata",
    );
    let p_rep = make_report(vec![p_rec.clone()], false);
    let p_item = items_for_home(&p_rep, &home).remove(0);
    assert_eq!(p_item["adapter"], "pillow");

    let pillow_ops = MockOps {
        home: home.clone(),
        exe: "/trusted/python3".to_string(),
        calls: Mutex::new(Vec::new()),
        handler: Box::new(|argv| {
            if let Some(pos) = argv.iter().position(|a| a == "--report") {
                let report_file = &argv[pos + 1];
                let payload = json!({
                    "install": [{
                        "metadata": {"name": "Pillow", "version": "13.0.0"},
                        "download_info": {
                            "url": "https://files.pythonhosted.org/packages/pillow.whl",
                            "archive_info": {"hashes": {"sha256": "a".repeat(64)}}
                        }
                    }]
                });
                fs::write(report_file, payload.to_string()).unwrap();
            }
            if argv.iter().any(|a| a == "-c") {
                Ok("[]".to_string())
            } else {
                Ok(String::new())
            }
        }),
    };
    let p_plan = prepare_with(&pillow_ops, &p_item, &p_rep);
    assert_eq!(p_plan["ready"], true);
    assert_eq!(p_plan["target"], "13.0.0");

    let after_p = make_record(
        "pillow",
        "13.0.0",
        &p_path.to_string_lossy().replace("12.2.0", "13.0.0"),
        "package_metadata",
    );
    let mut scans = VecDeque::from([p_rep.clone(), make_report(vec![after_p], false)]);
    let p_res = apply_with(
        &pillow_ops,
        p_item["id"].as_str().unwrap(),
        p_plan["fingerprint"].as_str().unwrap(),
        || scans.pop_front().unwrap(),
    );
    assert_eq!(p_res["status"], "restart_needed");
    assert!(pillow_ops.calls.lock().unwrap().iter().any(|c| c
        .iter()
        .any(|a| a.ends_with(&format!("#sha256={}", "a".repeat(64))))));

    // Symlink executable escaping root is rejected
    let link = root.join("python3");
    symlink("/bin/sh", &link).unwrap();
    assert!(checked_executable(&link, &root).is_err());

    // Runner timeout kills process group promptly
    let timeout_err = run(&["/bin/sleep".to_string(), "10".to_string()], Some(0.15)).unwrap_err();
    assert!(timeout_err.message.contains("time or output limit"));

    // Save/load results atomic persistence
    let saved = save_result_in(
        &app_dir,
        &json!({"id": "a".repeat(24), "status": "failed", "detail": "test failure"}),
    )
    .unwrap();
    assert_eq!(saved["status"], "failed");
    assert_eq!(load_results_in(&app_dir).len(), 1);

    // ConsoleLog bounds, redacts across chunks, resets on new attempt, refuses symlinked console dir & invalid id
    assert!(ConsoleLog::new_in(app_dir.clone(), "../outside", redact).is_err());
    let mut log = ConsoleLog::new_in(app_dir.clone(), &"b".repeat(24), redact).unwrap();
    log.append(&"line\n".repeat(40_000));
    log.feed("stdout", b"https://user:pass");
    log.feed("stdout", b"word@example.com/?token=secret\n");
    log.finish("failed", "command failed");
    let console_file = app_dir
        .join("software-console")
        .join(format!("{}.json", "b".repeat(24)));
    let snap: Value = serde_json::from_slice(&fs::read(&console_file).unwrap()).unwrap();
    assert_eq!(snap["truncated"], true);
    let text = snap["text"].as_str().unwrap();
    assert!(!text.contains("password") && !text.contains("secret") && text.contains("[redacted]"));
    assert_eq!(
        fs::metadata(&console_file).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // Symlinked software-console directory is refused
    let app_dir2 = root.join("boxcop2");
    fs::create_dir(&app_dir2).unwrap();
    fs::set_permissions(&app_dir2, fs::Permissions::from_mode(0o700)).unwrap();
    let victim = root.join("victim-console");
    fs::create_dir(&victim).unwrap();
    symlink(&victim, app_dir2.join("software-console")).unwrap();
    let mut log2 = ConsoleLog::new_in(app_dir2, &"d".repeat(24), redact).unwrap();
    log2.finish("failed", "test");
    assert_eq!(fs::read_dir(&victim).unwrap().count(), 0);
}

#[test]
fn wheel_url_cannot_carry_a_competing_hash_fragment() {
    use boxcop_engine::software_remediation::official_wheel_url;
    let good = "https://files.pythonhosted.org/packages/ab/cd/0123abcd/pillow-13.0.0-cp312-cp312-macosx_11_0_arm64.whl";
    assert!(official_wheel_url(good));
    let other = "b".repeat(64);
    for bad in [
        format!("{good}#sha256={other}&x=.whl"),
        format!("{good}?x=.whl"),
        "https://files.pythonhosted.org/packages/a.whl#egg=b.whl".to_string(),
        "https://files.pythonhosted.org/packages/a b.whl".to_string(),
        "https://files.pythonhosted.org/packages/../../evil/a.whl".to_string(),
        "https://files.pythonhosted.org/packages/%23sha256=a.whl".to_string(),
        "https://files.pythonhosted.org.evil.example/packages/a.whl".to_string(),
        "http://files.pythonhosted.org/packages/a.whl".to_string(),
        "https://files.pythonhosted.org/packages/a.tar.gz".to_string(),
    ] {
        assert!(!official_wheel_url(&bad), "{bad}");
    }
}
