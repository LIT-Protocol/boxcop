//! Package feed ingestion, delta sync, publisher staging/promotion/serving, and GitHub feed tests.
//! Covers test_package_publisher and feed sync tests from test_package_intelligence.

use boxcop_engine::fs_util::now_iso_utc;
use boxcop_engine::json_util::canonical;
use boxcop_engine::package_intelligence::{datadog_records, osv_records, verify};
use boxcop_engine::package_transport::DownloadResponse;
use boxcop_tools::github_package_feed::update as github_feed_update;
use boxcop_tools::package_feed::{
    github_sync, modification_key, openssf_export, openssf_export_bounded, openssf_sync,
    FeedFetcher,
};
use boxcop_tools::package_publisher::{CollectorFn, Publisher, PublisherServer, REQUIRED_SOURCES};
use ed25519_dalek::SigningKey;
use rand::{rngs::SysRng, TryRng};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{Cursor, Write};
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use tempfile::TempDir;
use zip::write::SimpleFileOptions;
use zip::ZipWriter;

fn make_collector(manifest: Value) -> Box<CollectorFn> {
    Box::new(
        move |_state_dir: &Path, _token: Option<&str>, _full: bool, _cp: &Path| {
            let rows = datadog_records(&manifest, "npm")?;
            let mut sources = serde_json::Map::new();
            for name in REQUIRED_SOURCES {
                sources.insert((*name).to_string(), json!({"fetched_at": now_iso_utc()}));
            }
            Ok((
                rows,
                Value::Object(sources),
                json!({"cursor": now_iso_utc(), "documents": {}}),
            ))
        },
    )
}

fn gh_doc(id: &str, withdrawn: Option<&str>) -> Value {
    let mut v = json!({
        "ghsa_id": id,
        "type": "malware",
        "html_url": format!("https://github.com/advisories/{id}"),
        "vulnerabilities": [{
            "package": {"ecosystem": "npm", "name": "fixture"},
            "vulnerable_version_range": ">= 1.0.0, < 2.0.0"
        }]
    });
    if let Some(w) = withdrawn {
        v["withdrawn_at"] = json!(w);
    }
    v
}

fn osv_doc(modified: &str, withdrawn: Option<&str>) -> Value {
    let mut v = json!({
        "id": "MAL-2026-1",
        "modified": modified,
        "affected": [{
            "package": {"ecosystem": "npm", "name": "fixture"},
            "versions": ["1.0.0"],
        }]
    });
    if let Some(w) = withdrawn {
        v["withdrawn"] = json!(w);
    }
    v
}

#[test]
fn modification_key_nanoseconds_and_osv_zip_safety() {
    assert_eq!(
        modification_key("2026-11-04T17:26:32.930560830Z").unwrap(),
        modification_key("2026-11-04T17:26:32.93056083Z").unwrap()
    );
    assert!(
        modification_key("2026-11-04T17:26:32.930560830Z").unwrap()
            < modification_key("2026-11-04T17:26:32.930560831Z").unwrap()
    );

    // OSV zip reads only MAL-*.json without touching path-traversal entries
    let mut zip_bytes = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut zip_bytes);
        let opts = SimpleFileOptions::default();
        zw.start_file("MAL-2026-1.json", opts).unwrap();
        zw.write_all(&canonical(&osv_doc("2026-01-01T00:00:00Z", None)).unwrap())
            .unwrap();
        zw.start_file("../../payload.py", opts).unwrap();
        zw.write_all(b"raise RuntimeError()").unwrap();
        zw.start_file("GHSA-example.json", opts).unwrap();
        zw.write_all(b"{}").unwrap();
        zw.finish().unwrap();
    }
    let body = zip_bytes.into_inner();
    struct ZipFetcher(Vec<u8>);
    impl FeedFetcher for ZipFetcher {
        fn fetch(
            &self,
            _u: &str,
            _t: Option<&str>,
            _l: usize,
            _p: &[(&str, &str)],
        ) -> Result<DownloadResponse, String> {
            Ok(DownloadResponse {
                body: self.0.clone(),
                headers: HashMap::new(),
            })
        }
    }
    let docs = openssf_export("npm", &ZipFetcher(body)).unwrap();
    assert_eq!(docs.len(), 1);
    assert_eq!(docs[0]["id"], "MAL-2026-1");
}

#[test]
fn github_sync_pagination_withdrawals_checkpoints_and_osv_deltas() {
    let calls: Arc<Mutex<Vec<HashMap<String, String>>>> = Arc::new(Mutex::new(Vec::new()));
    struct GhFetcher(Arc<Mutex<Vec<HashMap<String, String>>>>);
    impl FeedFetcher for GhFetcher {
        fn fetch(
            &self,
            _u: &str,
            _t: Option<&str>,
            _l: usize,
            params: &[(&str, &str)],
        ) -> Result<DownloadResponse, String> {
            let map: HashMap<String, String> = params
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect();
            self.0.lock().unwrap().push(map.clone());
            if map.get("ecosystem").map(|s| s.as_str()) == Some("npm")
                && map.get("is_withdrawn").map(|s| s.as_str()) == Some("false")
                && !map.contains_key("after")
            {
                let mut hdrs = HashMap::new();
                hdrs.insert(
                    "link".to_string(),
                    r#"<https://api.github.com/advisories?after=opaque-cursor>; rel="next""#
                        .to_string(),
                );
                return Ok(DownloadResponse {
                    body: canonical(&json!([gh_doc("GHSA-1", None)])).unwrap(),
                    headers: hdrs,
                });
            }
            if map.get("ecosystem").map(|s| s.as_str()) == Some("npm")
                && map.get("is_withdrawn").map(|s| s.as_str()) == Some("true")
            {
                return Ok(DownloadResponse {
                    body: canonical(&json!([gh_doc("GHSA-old", Some("2026-01-02T00:00:00Z"))]))
                        .unwrap(),
                    headers: HashMap::new(),
                });
            }
            Ok(DownloadResponse {
                body: b"[]".to_vec(),
                headers: HashMap::new(),
            })
        }
    }

    let previous = json!({
        "cursor": "2026-01-01T00:00:00Z",
        "documents": {"GHSA-old": gh_doc("GHSA-old", None)}
    });
    let res = github_sync(Some(&previous), &GhFetcher(calls.clone()), None, None).unwrap();
    let seen = calls.lock().unwrap();
    assert_eq!(seen.len(), 5);
    assert_eq!(
        seen[1].get("after").map(|s| s.as_str()),
        Some("opaque-cursor")
    );
    assert!(res["documents"]["GHSA-old"]["withdrawn_at"].is_string());

    // Interrupted sync resumes from saved checkpoint page
    let cp_dir = TempDir::new().unwrap();
    struct InterruptedFetcher;
    impl FeedFetcher for InterruptedFetcher {
        fn fetch(
            &self,
            _u: &str,
            _t: Option<&str>,
            _l: usize,
            params: &[(&str, &str)],
        ) -> Result<DownloadResponse, String> {
            if params.iter().any(|(k, _)| *k == "after") {
                return Err("interrupted".into());
            }
            let mut hdrs = HashMap::new();
            hdrs.insert(
                "link".to_string(),
                r#"<https://api.github.com/advisories?after=resume>; rel="next""#.to_string(),
            );
            Ok(DownloadResponse {
                body: canonical(&json!([gh_doc("GHSA-p1", None)])).unwrap(),
                headers: hdrs,
            })
        }
    }
    assert!(github_sync(
        None,
        &InterruptedFetcher,
        None,
        Some(&cp_dir.path().join("cp"))
    )
    .is_err());

    let resumed_calls = Arc::new(Mutex::new(Vec::new()));
    struct ResumedFetcher(Arc<Mutex<Vec<HashMap<String, String>>>>);
    impl FeedFetcher for ResumedFetcher {
        fn fetch(
            &self,
            _u: &str,
            _t: Option<&str>,
            _l: usize,
            params: &[(&str, &str)],
        ) -> Result<DownloadResponse, String> {
            let map: HashMap<String, String> = params
                .iter()
                .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
                .collect();
            self.0.lock().unwrap().push(map);
            Ok(DownloadResponse {
                body: b"[]".to_vec(),
                headers: HashMap::new(),
            })
        }
    }
    let _ = github_sync(
        None,
        &ResumedFetcher(resumed_calls.clone()),
        None,
        Some(&cp_dir.path().join("cp")),
    )
    .unwrap();
    assert_eq!(
        resumed_calls.lock().unwrap()[0]
            .get("after")
            .map(|s| s.as_str()),
        Some("resume")
    );

    // OSV modification_id delta sync without bulk zip download
    let modified = "2026-01-01T00:00:00Z";
    let doc = osv_doc(modified, None);
    let cached = json!({
        "_reviewed_ids": [],
        "npm": {"MAL-2026-1": {"modified": modified, "rows": osv_records(&doc, &HashSet::new(), None), "excluded": []}},
        "PyPI": {"MAL-2026-2": {"modified": modified, "rows": [], "excluded": []}},
    });
    let osv_calls = Arc::new(Mutex::new(Vec::new()));
    struct OsvDeltaFetcher(Arc<Mutex<Vec<String>>>);
    impl FeedFetcher for OsvDeltaFetcher {
        fn fetch(
            &self,
            url: &str,
            _t: Option<&str>,
            _l: usize,
            _p: &[(&str, &str)],
        ) -> Result<DownloadResponse, String> {
            self.0.lock().unwrap().push(url.to_string());
            let body = if url.ends_with("npm/modified_id.csv") {
                b"2026-01-02T00:00:00Z,MAL-2026-1\n".to_vec()
            } else if url.ends_with("PyPI/modified_id.csv") {
                b"2026-01-01T00:00:00Z,MAL-2026-2\n".to_vec()
            } else {
                canonical(&osv_doc(
                    "2026-01-02T00:00:00Z",
                    Some("2026-01-02T00:00:00Z"),
                ))
                .unwrap()
            };
            Ok(DownloadResponse {
                body,
                headers: HashMap::new(),
            })
        }
    }
    let delta = openssf_sync(
        Some(&cached),
        &OsvDeltaFetcher(osv_calls.clone()),
        &HashSet::new(),
        None,
    )
    .unwrap();
    assert_eq!(osv_calls.lock().unwrap().len(), 3);
    assert!(!osv_calls
        .lock()
        .unwrap()
        .iter()
        .any(|u| u.ends_with(".zip")));
    assert!(delta["npm"]["MAL-2026-1"]["rows"][0]["withdrawn"].is_string());

    osv_calls.lock().unwrap().clear();
    let rev_set: HashSet<String> = ["MAL-2026-1".to_string()].into_iter().collect();
    let _ = openssf_sync(
        Some(&delta),
        &OsvDeltaFetcher(osv_calls.clone()),
        &rev_set,
        None,
    )
    .unwrap();
    assert_eq!(osv_calls.lock().unwrap().len(), 3);
}

#[test]
fn publisher_staging_review_promotion_serving_concurrency_and_github_feed() {
    let dir = TempDir::new().unwrap();
    let key = {
        let mut seed = [0u8; 32];
        SysRng
            .try_fill_bytes(&mut seed)
            .expect("operating system randomness unavailable");
        SigningKey::from_bytes(&seed)
    };
    let pub_key = key.verifying_key().to_bytes();
    let publisher = Arc::new(Publisher::open(dir.path(), key.clone()).unwrap());
    let base_col = make_collector(json!({"fixture": ["1.0.0"]}));

    // HTTP server serves 503 until baseline promoted, 501 on POST, 404 on unknown
    let server = PublisherServer::start(publisher.clone(), "127.0.0.1", 0).unwrap();
    let base = format!("http://127.0.0.1:{}", server.port);
    let agent = ureq::AgentBuilder::new().try_proxy_from_env(false).build();

    assert!(matches!(
        agent.get(&format!("{base}/readyz")).call(),
        Err(ureq::Error::Status(503, _))
    ));
    assert_eq!(
        agent
            .get(&format!("{base}/healthz"))
            .call()
            .unwrap()
            .status(),
        200
    );

    // Baseline requires explicit approval
    let cand1 = publisher.stage(base_col.as_ref(), None, false).unwrap();
    assert_eq!(cand1["requires_review"], true);
    let sha1 = cand1["sha256"].as_str().unwrap();
    assert!(publisher
        .promote(sha1, false)
        .unwrap_err()
        .contains("approval"));
    assert!(matches!(
        agent.get(&format!("{base}/v1/policy.json")).call(),
        Err(ureq::Error::Status(503, _))
    ));

    publisher.promote(sha1, true).unwrap();
    let mut pol_bytes = Vec::new();
    agent
        .get(&format!("{base}/v1/policy.json"))
        .call()
        .unwrap()
        .into_reader()
        .read_to_end(&mut pol_bytes)
        .unwrap();
    let verified = verify(&pol_bytes, &pub_key).unwrap();
    assert_eq!(verified.sequence(), 1);
    assert_eq!(
        agent
            .get(&format!("{base}/readyz"))
            .call()
            .unwrap()
            .status(),
        200
    );
    assert!(matches!(
        agent.get(&format!("{base}/private.key")).call(),
        Err(ureq::Error::Status(404, _))
    ));
    assert!(matches!(
        agent.post(&format!("{base}/promote")).send_bytes(b""),
        Err(ureq::Error::Status(501, _))
    ));

    // Re-promoting sequence 1 fails
    assert!(publisher
        .promote(sha1, true)
        .unwrap_err()
        .contains("immediately follow"));

    // Large spike is held for review; small correction auto-promotes to sequence 2
    let mut spike_map = serde_json::Map::new();
    for i in 0..101 {
        spike_map.insert(format!("fixture-{i}"), Value::Null);
    }
    let spike_col = make_collector(Value::Object(spike_map));
    let spike = publisher.stage(spike_col.as_ref(), None, false).unwrap();
    assert_eq!(spike["requires_review"], true);
    assert_eq!(spike["new_package_wide"], 101);
    assert!(publisher
        .promote(spike["sha256"].as_str().unwrap(), false)
        .is_err());
    assert_eq!(publisher.status().unwrap()["sequence"], 1);

    let corr_col = make_collector(json!({"fixture": ["2.0.0"]}));
    let corr = publisher.stage(corr_col.as_ref(), None, false).unwrap();
    assert_eq!(corr["requires_review"], false);
    publisher
        .promote(corr["sha256"].as_str().unwrap(), false)
        .unwrap();
    assert_eq!(publisher.status().unwrap()["sequence"], 2);
    assert_eq!(
        publisher
            .current()
            .unwrap()
            .unwrap()
            .policy
            .assess("npm", "fixture", "1.0.0")["decision"],
        "unknown"
    );

    // Missing or stale sources abort stage
    let bad_col: Box<CollectorFn> = Box::new(|_, _, _, _| Ok((vec![], json!({}), json!({}))));
    assert!(publisher.stage(bad_col.as_ref(), None, false).is_err());

    // Slow refresh does not block serving current approved policy
    let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let gate_w = gate.clone();
    let pub_w = publisher.clone();
    let worker = thread::spawn(move || {
        let slow: Box<CollectorFn> = Box::new(move |sd, tok, full, cp| {
            let (lock, cv) = &*gate_w;
            let mut g = lock.lock().unwrap();
            g.0 = true;
            cv.notify_all();
            while !g.1 {
                g = cv.wait(g).unwrap();
            }
            make_collector(json!({"fixture": ["2.0.0"]}))(sd, tok, full, cp)
        });
        let _ = pub_w.stage(slow.as_ref(), None, false);
    });
    {
        let (lock, cv) = &*gate;
        let mut g = lock.lock().unwrap();
        while !g.0 {
            g = cv.wait(g).unwrap();
        }
    }
    let ready: Value = serde_json::from_str(
        &agent
            .get(&format!("{base}/readyz"))
            .call()
            .unwrap()
            .into_string()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(ready["sequence"], 2);
    assert_eq!(
        agent
            .get(&format!("{base}/v1/policy.json"))
            .call()
            .unwrap()
            .status(),
        200
    );
    {
        let (lock, cv) = &*gate;
        let mut g = lock.lock().unwrap();
        g.1 = true;
        cv.notify_all();
    }
    worker.join().unwrap();
    server.shutdown();

    // GitHub feed branch update splits/reassembles cursor-*.gz and honors pending digest approval
    let gh_dir = TempDir::new().unwrap();
    let seen_cursors: Arc<Mutex<Vec<Option<Value>>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_ref = seen_cursors.clone();
    let gh_col: Box<CollectorFn> = Box::new(move |sd, tok, full, cp| {
        let p = sd.join("github.json");
        let existing = if p.exists() {
            Some(serde_json::from_slice(&fs::read(&p).unwrap()).unwrap())
        } else {
            None
        };
        seen_ref.lock().unwrap().push(existing);
        make_collector(json!({"fixture": ["1.0.0"]}))(sd, tok, full, cp)
    });
    github_feed_update(gh_dir.path(), key.clone(), None, gh_col.as_ref()).unwrap();
    let pending: Value =
        serde_json::from_slice(&fs::read(gh_dir.path().join("pending.json")).unwrap()).unwrap();
    let digest = pending["sha256"].as_str().unwrap();
    assert!(!gh_dir.path().join("policy.json").exists());
    // Even the first package candidate waiting for approval must not hold
    // the independently reviewed skill list or churn it on each retry.
    let first_skills = fs::read(gh_dir.path().join("skills.json")).unwrap();
    let snapshot =
        boxcop_engine::skill_feed::verify(&first_skills, &key.verifying_key().to_bytes()).unwrap();
    assert!(snapshot.issued_at >= chrono::Utc::now().timestamp() - 60);
    github_feed_update(gh_dir.path(), key.clone(), None, gh_col.as_ref()).unwrap();
    assert_eq!(
        fs::read(gh_dir.path().join("skills.json")).unwrap(),
        first_skills
    );
    assert!(github_feed_update(
        gh_dir.path(),
        key.clone(),
        Some(&"0".repeat(64)),
        gh_col.as_ref()
    )
    .is_err());
    github_feed_update(gh_dir.path(), key.clone(), Some(digest), gh_col.as_ref()).unwrap();
    assert_eq!(
        verify(
            &fs::read(gh_dir.path().join("policy.json")).unwrap(),
            &pub_key
        )
        .unwrap()
        .sequence(),
        1
    );
    github_feed_update(gh_dir.path(), key.clone(), None, gh_col.as_ref()).unwrap();
    assert_eq!(
        verify(
            &fs::read(gh_dir.path().join("policy.json")).unwrap(),
            &pub_key
        )
        .unwrap()
        .sequence(),
        2
    );
    let skills = fs::read(gh_dir.path().join("skills.json")).unwrap();
    assert!(boxcop_engine::skill_feed::verify(&skills, &key.verifying_key().to_bytes()).is_ok());
    assert!(verify(&skills, &pub_key).is_err());
    let cursors = seen_cursors.lock().unwrap();
    assert!(cursors[0].is_none());
    assert!(cursors[1].as_ref().unwrap()["cursor"].is_string());
    assert!(!gh_dir.path().join("publisher.lock").exists());
}

#[test]
fn osv_export_bounds_decompressed_bytes_not_declared_sizes() {
    struct ZipFetcher(Vec<u8>);
    impl FeedFetcher for ZipFetcher {
        fn fetch(
            &self,
            _u: &str,
            _t: Option<&str>,
            _l: usize,
            _p: &[(&str, &str)],
        ) -> Result<DownloadResponse, String> {
            Ok(DownloadResponse {
                body: self.0.clone(),
                headers: HashMap::new(),
            })
        }
    }

    let mut doc = osv_doc("2026-01-01T00:00:00Z", None);
    doc["details"] = json!("x".repeat(6000));
    let content = canonical(&doc).unwrap();
    let mut zip_bytes = Cursor::new(Vec::new());
    {
        let mut zw = ZipWriter::new(&mut zip_bytes);
        let opts = SimpleFileOptions::default();
        for name in ["MAL-2026-1.json", "MAL-2026-2.json"] {
            zw.start_file(name, opts).unwrap();
            zw.write_all(&content).unwrap();
        }
        zw.finish().unwrap();
    }
    let honest = zip_bytes.into_inner();

    // Per-entry and cumulative limits count the bytes that were actually read.
    let fetcher = ZipFetcher(honest.clone());
    assert_eq!(
        openssf_export_bounded("npm", &fetcher, 1 << 20, 1 << 20)
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        openssf_export_bounded("npm", &fetcher, 1 << 20, 8000).unwrap_err(),
        "OSV expansion limit reached"
    );
    assert_eq!(
        openssf_export_bounded("npm", &fetcher, 4000, 1 << 20).unwrap_err(),
        "OSV expansion limit reached"
    );

    // Headers that each claim 1 byte for a ~6 KiB document cannot slip past the limits.
    let mut lying = honest;
    let real = (content.len() as u32).to_le_bytes();
    let mut patched = 0;
    for (signature, offset) in [(&b"PK\x01\x02"[..], 24usize), (&b"PK\x03\x04"[..], 22usize)] {
        let mut at = 0;
        while let Some(found) = lying[at..].windows(4).position(|w| w == signature) {
            let field = at + found + offset;
            assert_eq!(&lying[field..field + 4], &real);
            lying[field..field + 4].copy_from_slice(&1u32.to_le_bytes());
            patched += 1;
            at = field + 4;
        }
    }
    assert_eq!(patched, 4);
    assert!(openssf_export_bounded("npm", &ZipFetcher(lying), 1 << 20, 8000).is_err());
}

#[test]
fn reported_tier_spikes_and_collapses_are_held_for_review() {
    let dir = TempDir::new().unwrap();
    let publisher = Publisher::open(dir.path(), {
        let mut seed = [0u8; 32];
        SysRng
            .try_fill_bytes(&mut seed)
            .expect("operating system randomness unavailable");
        SigningKey::from_bytes(&seed)
    })
    .unwrap();
    // An unparseable version list yields a reported-tier (`review`) record with no selectors.
    let reported = |count: usize| {
        let mut map = serde_json::Map::new();
        map.insert("fixture".into(), json!(["1.0.0"]));
        for i in 0..count {
            map.insert(format!("reported-{i}"), json!(["not a version"]));
        }
        make_collector(Value::Object(map))
    };

    let base = publisher.stage(reported(0).as_ref(), None, false).unwrap();
    publisher
        .promote(base["sha256"].as_str().unwrap(), true)
        .unwrap();

    let small = publisher
        .stage(reported(100).as_ref(), None, false)
        .unwrap();
    assert_eq!(small["reported_added"], 100);
    assert_eq!(small["added"], 0);
    assert_eq!(small["requires_review"], false);

    let spike = publisher
        .stage(reported(101).as_ref(), None, false)
        .unwrap();
    assert_eq!(spike["reported_added"], 101);
    assert_eq!(spike["added"], 0);
    assert_eq!(spike["requires_review"], true);
    assert_eq!(
        spike["reasons"],
        json!(["Large increase or change in reported records"])
    );
    let spike_sha = spike["sha256"].as_str().unwrap();
    assert!(publisher
        .promote(spike_sha, false)
        .unwrap_err()
        .contains("approval"));
    publisher.promote(spike_sha, true).unwrap();

    // Growth below the threshold still promotes without approval.
    let growth = publisher
        .stage(reported(200).as_ref(), None, false)
        .unwrap();
    assert_eq!(growth["requires_review"], false);
    publisher
        .promote(growth["sha256"].as_str().unwrap(), false)
        .unwrap();

    let collapse = publisher
        .stage(reported(174).as_ref(), None, false)
        .unwrap();
    assert_eq!(collapse["reported_removed"], 26);
    assert_eq!(collapse["requires_review"], true);
    assert_eq!(
        collapse["reasons"],
        json!(["Large removal of reported records"])
    );
    assert!(publisher
        .promote(collapse["sha256"].as_str().unwrap(), false)
        .is_err());
}

#[test]
fn github_feed_rejects_unsafe_pending_digest_and_oversized_cursor_parts() {
    use boxcop_tools::github_package_feed::CURSOR_PART_BYTES;
    use flate2::{write::GzEncoder, Compression};

    let key = {
        let mut seed = [0u8; 32];
        SysRng
            .try_fill_bytes(&mut seed)
            .expect("operating system randomness unavailable");
        SigningKey::from_bytes(&seed)
    };
    let dir = TempDir::new().unwrap();
    let col = make_collector(json!({"fixture": ["1.0.0"]}));
    github_feed_update(dir.path(), key.clone(), None, col.as_ref()).unwrap();
    let pending_path = dir.path().join("pending.json");
    let pending: Value = serde_json::from_slice(&fs::read(&pending_path).unwrap()).unwrap();
    let digest = pending["sha256"].as_str().unwrap().to_string();

    // A pending digest is a path component: anything but a SHA-256 is refused.
    let outside = dir.path().join("outside");
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("review.json"), b"secret").unwrap();
    fs::write(&pending_path, br#"{"sha256":"../outside"}"#).unwrap();
    assert!(github_feed_update(dir.path(), key.clone(), None, col.as_ref()).is_err());
    assert!(github_feed_update(dir.path(), key.clone(), Some("../outside"), col.as_ref()).is_err());
    assert!(outside.join("review.json").exists());
    fs::write(
        &pending_path,
        canonical(&json!({"sha256": digest})).unwrap(),
    )
    .unwrap();
    github_feed_update(dir.path(), key.clone(), Some(&digest), col.as_ref()).unwrap();

    // A planted cursor part that expands past one chunk stops the run instead of filling the disk.
    let part = dir
        .path()
        .join("candidates")
        .join(&digest)
        .join("cursor-99999.gz");
    let mut enc = GzEncoder::new(fs::File::create(&part).unwrap(), Compression::fast());
    let zeros = vec![0u8; 1 << 20];
    for _ in 0..(CURSOR_PART_BYTES >> 20) + 1 {
        enc.write_all(&zeros).unwrap();
    }
    enc.finish().unwrap();
    let err = github_feed_update(dir.path(), key.clone(), None, col.as_ref()).unwrap_err();
    assert!(err.contains("limit"), "{err}");
    let restored = fs::metadata(
        dir.path()
            .join("candidates")
            .join(&digest)
            .join("github.json"),
    )
    .unwrap()
    .len();
    assert!(restored <= (2 * CURSOR_PART_BYTES) as u64);
}
