//! Package intelligence, signing, rollback protection, registry firewall, and npm routing tests.

use base64::Engine as _;
use boxcop_engine::event_log::EventLog;
use boxcop_engine::fs_util::now_iso_utc;
use boxcop_engine::http_util::{
    bind_loopback, read_http_request, wake_loopback, write_http_response,
};
use boxcop_engine::json_util::canonical;
use boxcop_engine::package_channel::{
    bootstrap_with_fetcher, rotate_store_with_fetcher, validate_channel,
};
use boxcop_engine::package_exceptions::Exceptions;
use boxcop_engine::package_intelligence::{
    build_payload, datadog_records, github_records, osv_records, report, reviewed_github_records,
    sign, verify, Policy, PolicyStore,
};
use boxcop_engine::package_proxy::{
    artifact_url, ArtifactStream, Firewall, RegistryServer, UpstreamClient, UpstreamError,
};
use boxcop_engine::package_routing::{disable, enable, status, BLOCK, REGISTRY};
use boxcop_engine::package_service::provision;
use boxcop_engine::security_events::firewall_events;
use ed25519_dalek::SigningKey;
use flate2::{write::GzEncoder, Compression};
use rand::{rngs::SysRng, TryRng};
use serde_json::{json, Value};
use sha2::{Digest, Sha512};
use std::collections::HashSet;
use std::fs;
use std::io::{BufReader, Cursor, Write};
use std::os::unix::fs::symlink;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tempfile::TempDir;

fn payload(rows: Vec<Value>, sequence: i64) -> Value {
    build_payload(rows, sequence, json!({}), None).unwrap()
}

fn osv_doc(withdrawn: Option<&str>) -> Value {
    let mut doc = json!({
        "id": "MAL-2026-1",
        "affected": [{
            "package": {"ecosystem": "npm", "name": "fixture"},
            "versions": ["1.0.0"],
            "ranges": [{
                "type": "SEMVER",
                "events": [
                    {"introduced": "2.0.0"},
                    {"fixed": "2.1.0"},
                    {"introduced": "3.0.0"},
                    {"last_affected": "3.1.0"}
                ]
            }]
        }]
    });
    if let Some(w) = withdrawn {
        doc["withdrawn"] = json!(w);
    }
    doc
}

fn gh_doc(id: &str, range: &str) -> Value {
    json!({
        "ghsa_id": id,
        "type": "malware",
        "html_url": format!("https://github.com/advisories/{id}"),
        "vulnerabilities": [{
            "package": {"ecosystem": "npm", "name": "fixture"},
            "vulnerable_version_range": range
        }]
    })
}

#[test]
fn package_intelligence_matching_versions_signing_and_rollback() {
    // Ecosystem identity, PyPI normalization, local version exclusion
    let pol = Policy::from_payload(payload(
        datadog_records(&json!({"some_pkg": ["1.0"]}), "PyPI").unwrap(),
        1,
    ))
    .unwrap();
    assert_eq!(pol.assess("PyPI", "Some.Pkg", "1.0.0")["decision"], "block");
    assert_eq!(
        pol.assess("npm", "some_pkg", "1.0.0")["decision"],
        "unknown"
    );
    assert_eq!(
        pol.assess("PyPI", "some-pkg", "1.0.1")["decision"],
        "unknown"
    );
    assert_eq!(
        pol.assess("PyPI", "brand-new-release", "0.0.1")["decision"],
        "unknown"
    );
    assert_eq!(
        pol.assess("PyPI", "some-pkg", "1.0+vendor")["decision"],
        "unknown"
    );
    assert!(pol.status()["release_age_policy"].is_null());

    // Compromise vs name-wide ban & legacy npm case sensitivity
    let pol2 = Policy::from_payload(payload(
        datadog_records(
            &json!({"compromised": ["1.0.0"], "malicious-intent": null, "LegacyName": ["1.0.0"]}),
            "npm",
        )
        .unwrap(),
        1,
    ))
    .unwrap();
    assert_eq!(
        pol2.assess("npm", "compromised", "1.0.1")["decision"],
        "unknown"
    );
    assert_eq!(
        pol2.assess("npm", "compromised", "1.0.0-rc.1")["decision"],
        "unknown"
    );
    assert_eq!(
        pol2.assess("npm", "malicious-intent", "9.0.0")["decision"],
        "block"
    );
    assert_eq!(
        pol2.assess("npm", "LegacyName", "1.0.0")["decision"],
        "block"
    );
    assert_eq!(
        pol2.assess("npm", "legacyname", "1.0.0")["decision"],
        "unknown"
    );

    // OSV review vs reviewed_ids and interval boundaries
    let unreviewed = Policy::from_payload(payload(
        osv_records(&osv_doc(None), &HashSet::new(), None),
        1,
    ))
    .unwrap();
    assert_eq!(
        unreviewed.assess("npm", "fixture", "1.0.0")["decision"],
        "review"
    );
    let reviewed_set: HashSet<String> = ["MAL-2026-1".to_string()].into_iter().collect();
    let reviewed =
        Policy::from_payload(payload(osv_records(&osv_doc(None), &reviewed_set, None), 1)).unwrap();
    for v in ["1.0.0", "2.0.0", "2.0.1", "3.1.0"] {
        assert_eq!(
            reviewed.assess("npm", "fixture", v)["decision"],
            "block",
            "v={v}"
        );
    }
    for v in ["1.0.1", "2.1.0", "2.9.0", "3.1.1"] {
        assert_eq!(
            reviewed.assess("npm", "fixture", v)["decision"],
            "unknown",
            "v={v}"
        );
    }

    // Invalid upstream package identity quarantined with report id
    let mut bad_osv = osv_doc(None);
    bad_osv["affected"][0]["package"] = json!({"ecosystem": "PyPI", "name": "invalid-name-"});
    let mut excluded = Vec::new();
    assert!(osv_records(&bad_osv, &reviewed_set, Some(&mut excluded)).is_empty());
    assert_eq!(
        excluded,
        vec![json!({"id": "MAL-2026-1", "reason": "invalid_package_identity"})]
    );

    // GitHub classification, range matching, prerelease exclusion, imported OpenSSF demotion
    let gh_pol = Policy::from_payload(payload(
        github_records(&gh_doc("GHSA-1", ">= 1.0.0, < 2.0.0")),
        1,
    ))
    .unwrap();
    assert_eq!(
        gh_pol.assess("npm", "fixture", "1.9.0")["decision"],
        "block"
    );
    assert_eq!(
        gh_pol.assess("npm", "fixture", "2.0.0")["decision"],
        "unknown"
    );
    assert_eq!(
        gh_pol.assess("npm", "fixture", "1.0.0-beta.1")["decision"],
        "unknown"
    );

    let mut imported_gh = gh_doc("GHSA-2", ">= 1.0.0, < 2.0.0");
    imported_gh["identifiers"] = json!([{"type": "MAL", "value": "MAL-2026-1"}]);
    let imp_pol = Policy::from_payload(payload(github_records(&imported_gh), 1)).unwrap();
    assert_eq!(
        imp_pol.assess("npm", "fixture", "1.0.0")["decision"],
        "review"
    );

    // Reviewed GitHub malware exception honors withdrawal
    let mut rev_doc = gh_doc("GHSA-3", ">= 1.0.0, < 2.0.0");
    rev_doc["type"] = json!("reviewed");
    assert!(github_records(&rev_doc).is_empty());
    let approval = json!({
        "reviewed_at": "2026-11-04",
        "source": rev_doc["html_url"],
        "npm": {"fixture": ["1.0.0"]}
    });
    let rev_pol =
        Policy::from_payload(payload(reviewed_github_records(&rev_doc, &approval), 1)).unwrap();
    assert_eq!(
        rev_pol.assess("npm", "fixture", "1.0.0")["decision"],
        "block"
    );
    assert_eq!(
        rev_pol.assess("npm", "fixture", "1.0.1")["decision"],
        "unknown"
    );
    rev_doc["withdrawn_at"] = json!("2026-11-04T00:00:00Z");
    let withdrawn_pol =
        Policy::from_payload(payload(reviewed_github_records(&rev_doc, &approval), 1)).unwrap();
    assert_eq!(
        withdrawn_pol.assess("npm", "fixture", "1.0.0")["decision"],
        "unknown"
    );

    // Dependency-confusion malware with huge SemVer integers (> u32::MAX / JS MAX_SAFE_INTEGER)
    let big_rows = datadog_records(
        &json!({
            "huge-ver-pkg": ["999999999999999.0.0", "8999999999999999.99999999.99999999999"]
        }),
        "npm",
    )
    .unwrap();
    let big_pol = Policy::from_payload(payload(big_rows, 1)).unwrap();
    assert_eq!(
        big_pol.assess("npm", "huge-ver-pkg", "999999999999999.0.0")["decision"],
        "block"
    );
    assert_eq!(
        big_pol.assess(
            "npm",
            "huge-ver-pkg",
            "8999999999999999.99999999.99999999999"
        )["decision"],
        "block"
    );
    assert_eq!(
        big_pol.assess("npm", "huge-ver-pkg", "1.0.0")["decision"],
        "unknown"
    );
    let big_range_pol = Policy::from_payload(payload(
        github_records(&gh_doc("GHSA-BIG", ">= 999999999999999.0.0")),
        1,
    ))
    .unwrap();
    assert_eq!(
        big_range_pol.assess("npm", "fixture", "999999999999999.0.0")["decision"],
        "block"
    );
    assert_eq!(
        big_range_pol.assess("npm", "fixture", "999999999999999.0.1")["decision"],
        "block"
    );
    assert_eq!(
        big_range_pol.assess("npm", "fixture", "999999999999998.9.9")["decision"],
        "unknown"
    );

    // Signing, tamper detection, wrong key, persistent rollback & sequence reuse
    let dir = TempDir::new().unwrap();
    let key = {
        let mut seed = [0u8; 32];
        SysRng
            .try_fill_bytes(&mut seed)
            .expect("operating system randomness unavailable");
        SigningKey::from_bytes(&seed)
    };
    let wrong = {
        let mut seed = [0u8; 32];
        SysRng
            .try_fill_bytes(&mut seed)
            .expect("operating system randomness unavailable");
        SigningKey::from_bytes(&seed)
    };
    let pub_bytes = key.verifying_key().to_bytes();
    let signed1 = sign(&payload(vec![], 1), &key).unwrap();
    assert!(verify(&signed1, &wrong.verifying_key().to_bytes()).is_err());

    let mut env_json: Value = serde_json::from_slice(&signed1).unwrap();
    let p_str = env_json["payload"].as_str().unwrap().to_string();
    let tampered = format!("{}AAAA", &p_str[..p_str.len() - 4]);
    env_json["payload"] = json!(tampered);
    assert!(verify(&canonical(&env_json).unwrap(), &pub_bytes).is_err());

    let store_path = dir.path().join("policy.json");
    let mut store = PolicyStore::open(&store_path, pub_bytes.to_vec()).unwrap();
    let signed2 = sign(&payload(vec![], 2), &key).unwrap();
    store.install(&signed2).unwrap();
    let before = fs::read(&store_path).unwrap();

    let mut restarted = PolicyStore::open(&store_path, pub_bytes.to_vec()).unwrap();
    // Re-installing identical signed bytes succeeds via fast-path without altering file.
    restarted.install(&signed2).unwrap();
    assert_eq!(fs::read(&store_path).unwrap(), before);
    assert!(restarted
        .install(&signed1)
        .unwrap_err()
        .contains("rollback"));
    assert!(restarted
        .install(&sign(&payload(vec![], 3), &wrong).unwrap())
        .is_err());
    let reused_seq = sign(
        &payload(
            datadog_records(&json!({"fixture": null}), "npm").unwrap(),
            2,
        ),
        &key,
    )
    .unwrap();
    assert!(restarted
        .install(&reused_seq)
        .unwrap_err()
        .contains("sequence reused"));
    assert_eq!(fs::read(&store_path).unwrap(), before);
    assert_eq!(restarted.policy.as_ref().unwrap().sequence(), 2);

    // Provision key pinning & channel bootstrap floor
    let prov_dir = dir.path().join("prov");
    provision(&prov_dir, &signed1, pub_bytes).unwrap();
    assert!(provision(
        &prov_dir,
        &sign(&payload(vec![], 2), &wrong).unwrap(),
        wrong.verifying_key().to_bytes()
    )
    .is_err());

    let chan_dir = dir.path().join("chan");
    let channel = json!({
        "schema": "boxcop.package-channel.v1",
        "url": "https://feed.example/v1/policy.json",
        "public_key": base64::engine::general_purpose::STANDARD.encode(pub_bytes),
        "minimum_sequence": 2,
    });
    assert!(
        bootstrap_with_fetcher(&channel, &chan_dir, |_| Ok(signed1.clone()))
            .unwrap_err()
            .contains("floor")
    );
    assert!(!chan_dir.join("public.key").exists());
    bootstrap_with_fetcher(&channel, &chan_dir, |_| Ok(signed2.clone())).unwrap();
    assert_eq!(fs::read(chan_dir.join("public.key")).unwrap(), pub_bytes);
    for bad_url in [
        "http://feed.example/policy",
        "https://secret@feed.example/policy",
        "https://feed.example/policy?key=secret",
    ] {
        let mut bad_ch = channel.clone();
        bad_ch["url"] = json!(bad_url);
        assert!(validate_channel(&bad_ch).is_err());
    }
}

struct FakeUpstream {
    artifacts: Mutex<Vec<String>>,
    versions: Vec<String>,
    tags: Value,
    name: String,
}

impl FakeUpstream {
    fn new(name: &str, versions: &[&str], tags: Value) -> Self {
        Self {
            artifacts: Mutex::new(Vec::new()),
            versions: versions.iter().map(|s| s.to_string()).collect(),
            tags,
            name: name.to_string(),
        }
    }
}

impl UpstreamClient for FakeUpstream {
    fn metadata(&self, url: &str, _compact: bool) -> Result<Value, UpstreamError> {
        if url.contains("registry.npmjs.org") {
            let pkg = if url.contains("%40scope") {
                "@scope/fixture".to_string()
            } else {
                self.name.clone()
            };
            let mut vers_map = serde_json::Map::new();
            for v in &self.versions {
                vers_map.insert(
                    v.clone(),
                    json!({
                        "name": pkg,
                        "version": v,
                        "dist": {
                            "tarball": format!("https://registry.npmjs.org/{pkg}/-/{}-{v}.tgz", self.name),
                            "integrity": "sha512-fixture",
                        }
                    }),
                );
            }
            Ok(json!({
                "name": pkg,
                "dist-tags": self.tags,
                "versions": vers_map,
            }))
        } else {
            let files: Vec<Value> = self
                .versions
                .iter()
                .map(|v| {
                    json!({
                        "filename": format!("{}-{v}-py3-none-any.whl", self.name),
                        "url": format!("https://files.pythonhosted.org/packages/{}-{v}-py3-none-any.whl", self.name),
                        "hashes": {"sha256": "abc"},
                        "core-metadata": true,
                        "requires-python": ">=3.8",
                    })
                })
                .collect();
            Ok(json!({"name": self.name, "files": files}))
        }
    }

    fn stream_artifact(&self, _method: &str, url: &str) -> Result<ArtifactStream, UpstreamError> {
        self.artifacts.lock().unwrap().push(url.to_string());
        let bytes = b"inert fixture bytes".to_vec();
        Ok(ArtifactStream {
            content_length: Some(bytes.len() as u64),
            has_content_encoding: false,
            reader: Box::new(Cursor::new(bytes)),
        })
    }
}

#[test]
fn feed_key_rotation_moves_only_from_keys_the_build_retires() {
    let b64 = base64::engine::general_purpose::STANDARD;
    let key = |seed: u8| SigningKey::from_bytes(&[seed; 32]);
    let (old, new, stranger) = (key(1), key(2), key(3));
    let public = |k: &SigningKey| k.verifying_key().to_bytes();
    let rows = || datadog_records(&json!({"evil": null}), "npm").unwrap();
    // The old feed is far ahead; the new feed restarts its sequence.
    let old_feed = sign(&payload(rows(), 284), &old).unwrap();
    let new_feed = sign(&payload(rows(), 1), &new).unwrap();
    let channel = |retired: &[&SigningKey]| {
        json!({
            "schema": "boxcop.package-channel.v1",
            "url": "https://feed.example/v2/policy.json",
            "public_key": b64.encode(public(&new)),
            "minimum_sequence": 1,
            "retired_public_keys": retired.iter().map(|k| b64.encode(public(k))).collect::<Vec<_>>(),
        })
    };
    let dir = TempDir::new().unwrap();
    let state = dir.path().join("state");
    provision(&state, &old_feed, public(&old)).unwrap();
    let pin = state.join("public.key");
    let stored = state.join("policy.json");

    // A build that does not retire the pinned key refuses, on both paths, and changes nothing.
    for unrelated in [channel(&[]), channel(&[&stranger])] {
        assert!(
            rotate_store_with_fetcher(&unrelated, &state, |_| Ok(new_feed.clone()))
                .unwrap_err()
                .contains("explicit key rotation")
        );
        assert!(bootstrap_with_fetcher(&unrelated, &state, |_| Ok(new_feed.clone())).is_err());
    }
    let retiring = channel(&[&stranger, &old]);
    // Plain bootstrap never rotates, even when the build retires the pinned key.
    assert!(bootstrap_with_fetcher(&retiring, &state, |_| Ok(new_feed.clone())).is_err());

    // Nothing on disk changes until a feed signed with the new key has been verified.
    type Fetch<'a> = Box<dyn Fn(&str) -> Result<Vec<u8>, String> + 'a>;
    let failures: Vec<Fetch> = vec![
        Box::new(|_| Err("offline".to_string())),
        Box::new(|_| Ok(old_feed.clone())),
        Box::new(|_| Ok(sign(&payload(rows(), 1), &stranger).unwrap())),
        Box::new(|_| Ok(b"not a feed".to_vec())),
    ];
    for fetch in failures {
        assert!(rotate_store_with_fetcher(&retiring, &state, fetch).is_err());
        assert_eq!(fs::read(&pin).unwrap(), public(&old));
        assert_eq!(fs::read(&stored).unwrap(), old_feed);
    }
    let mut floor = retiring.clone();
    floor["minimum_sequence"] = json!(2);
    assert!(
        rotate_store_with_fetcher(&floor, &state, |_| Ok(new_feed.clone()))
            .unwrap_err()
            .contains("floor")
    );
    assert_eq!(fs::read(&pin).unwrap(), public(&old));

    // The move: new pin, new list, and the lower sequence is accepted this once.
    let store = rotate_store_with_fetcher(&retiring, &state, |url| {
        assert_eq!(url, "https://feed.example/v2/policy.json");
        Ok(new_feed.clone())
    })
    .unwrap();
    assert_eq!(store.policy.as_ref().unwrap().sequence(), 1);
    assert_eq!(fs::read(&pin).unwrap(), public(&new));
    assert_eq!(fs::read(&stored).unwrap(), new_feed);
    let reopened = PolicyStore::open(&stored, public(&new).to_vec()).unwrap();
    assert_eq!(
        reopened.policy.unwrap().assess("npm", "evil", "1.0.0")["decision"],
        "block"
    );

    // An interrupted move (list replaced, pin not yet written) is repeated on the next start.
    fs::write(&pin, public(&old)).unwrap();
    rotate_store_with_fetcher(&retiring, &state, |_| Ok(new_feed.clone())).unwrap();
    assert_eq!(fs::read(&pin).unwrap(), public(&new));

    // An older build, pinned to the old key, refuses a Mac that has already moved on.
    let older_build = json!({
        "schema": "boxcop.package-channel.v1",
        "url": "https://feed.example/v1/policy.json",
        "public_key": b64.encode(public(&old)),
        "minimum_sequence": 1,
    });
    assert!(bootstrap_with_fetcher(&older_build, &state, |_| Ok(old_feed.clone())).is_err());
    assert!(rotate_store_with_fetcher(&older_build, &state, |_| Ok(old_feed.clone())).is_err());
    assert_eq!(fs::read(&pin).unwrap(), public(&new));

    // Malformed retired lists are rejected when the channel is read.
    for bad in [
        json!("hlaVp1IS"),
        json!([42]),
        json!(["not base64"]),
        json!([b64.encode([7u8; 31])]),
        json!([b64.encode(public(&new))]),
        json!(vec![b64.encode(public(&old)); 9]),
    ] {
        let mut value = retiring.clone();
        value["retired_public_keys"] = bad;
        assert!(validate_channel(&value).is_err());
    }
}

#[test]
fn registry_firewall_filtering_tiers_exceptions_and_http_guards() {
    let dir = TempDir::new().unwrap();
    let key = {
        let mut seed = [0u8; 32];
        SysRng
            .try_fill_bytes(&mut seed)
            .expect("operating system randomness unavailable");
        SigningKey::from_bytes(&seed)
    };
    let store = Arc::new(RwLock::new(
        PolicyStore::open(
            dir.path().join("policy.json"),
            key.verifying_key().to_bytes().to_vec(),
        )
        .unwrap(),
    ));
    let mut rows = Vec::new();
    for eco in ["npm", "PyPI"] {
        rows.push(
            report(
                "github",
                &format!("GHSA-reported-{eco}"),
                eco,
                "mixed",
                vec![json!({"kind": "exact", "versions": ["1.1.0"]})],
                "review",
                None,
                &[],
                None,
                None,
                None,
            )
            .unwrap(),
        );
        rows.push(
            report(
                "datadog",
                &format!("confirmed-{eco}"),
                eco,
                "mixed",
                vec![json!({"kind": "exact", "versions": ["1.2.0"]})],
                "block",
                None,
                &[],
                None,
                None,
                None,
            )
            .unwrap(),
        );
    }
    store
        .write()
        .unwrap()
        .install(&sign(&payload(rows, 1), &key).unwrap())
        .unwrap();

    let upstream = Arc::new(FakeUpstream::new(
        "mixed",
        &["1.0.0", "1.1.0", "1.2.0"],
        json!({"latest": "1.2.0"}),
    ));
    let exc = Arc::new(Exceptions::new(dir.path()));
    let fw = Arc::new(Firewall::new(
        store.clone(),
        vec![b'x'; 32],
        Some(upstream.clone()),
        Some(EventLog::new(dir.path().join("blocks.json"))),
        Some(exc.clone()),
    ));

    // Reject arbitrary upstream URLs
    for bad in [
        "http://registry.npmjs.org/a.tgz",
        "https://registry.npmjs.org.evil.test/a.tgz",
        "https://user@registry.npmjs.org/a.tgz",
        "https://127.0.0.1/a.tgz",
        "https://registry.npmjs.org/a/../b.tgz",
        "https://registry.npmjs.org/%2e%2e/b.tgz",
        "https://registry.npmjs.org/a.tgz?token=secret",
    ] {
        assert!(artifact_url("npm", bad).is_err(), "Should reject {bad}");
    }

    // Authenticated artifact links are HMAC-verified and restart-stable
    let link = fw
        .link(
            "",
            "npm",
            "mixed",
            "1.0.0",
            "https://registry.npmjs.org/mixed/-/mixed-1.0.0.tgz",
        )
        .unwrap();
    let restarted = Firewall::new(
        store.clone(),
        vec![b'x'; 32],
        Some(upstream.clone()),
        None,
        None,
    );
    assert_eq!(restarted.resolve(&link).unwrap()["version"], "1.0.0");
    assert!(restarted
        .resolve(&link.replace("mixed-1.0.0.tgz", "other.tgz"))
        .is_err());
    let wrong_secret = Firewall::new(
        store.clone(),
        vec![b'y'; 32],
        Some(upstream.clone()),
        None,
        None,
    );
    assert!(wrong_secret.resolve(&link).is_err());

    // Live RegistryServer HTTP tests
    let server = RegistryServer::start(fw.clone(), 0).unwrap();
    let base = format!("http://127.0.0.1:{}", server.port);
    let agent = ureq::AgentBuilder::new().try_proxy_from_env(false).build();

    // Dist-tag moves back from confirmed 1.2.0 and reported 1.1.0 to clean 1.0.0
    let doc: Value = serde_json::from_str(
        &agent
            .get(&format!("{base}/npm/mixed"))
            .call()
            .unwrap()
            .into_string()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(doc["dist-tags"], json!({"latest": "1.0.0"}));
    assert!(doc["versions"]["1.1.0"]["deprecated"]
        .as_str()
        .unwrap()
        .contains("not yet confirmed"));
    assert!(doc["versions"]["1.2.0"]["deprecated"]
        .as_str()
        .unwrap()
        .contains("confirmed malware"));

    // Refusal endpoints return 403 with exact error codes
    let r11 = agent
        .get(
            doc["versions"]["1.1.0"]["dist"]["tarball"]
                .as_str()
                .unwrap(),
        )
        .call();
    match r11 {
        Err(ureq::Error::Status(403, resp)) => {
            let body: Value = serde_json::from_str(&resp.into_string().unwrap()).unwrap();
            assert_eq!(body["error"], "BOXCOP_REPORTED_MALWARE");
        }
        other => panic!("Expected 403 reported, got {other:?}"),
    }
    let r12 = agent
        .get(
            doc["versions"]["1.2.0"]["dist"]["tarball"]
                .as_str()
                .unwrap(),
        )
        .call();
    match r12 {
        Err(ureq::Error::Status(403, resp)) => {
            let body: Value = serde_json::from_str(&resp.into_string().unwrap()).unwrap();
            assert_eq!(body["error"], "BOXCOP_KNOWN_MALWARE");
        }
        other => panic!("Expected 403 confirmed, got {other:?}"),
    }

    // Browser/credential headers refused with 400, POST/PUT refused with 501
    for (hdr, val) in [
        ("Origin", "https://evil.test"),
        ("Authorization", "Bearer secret"),
        ("Cookie", "secret"),
    ] {
        let res = agent.get(&format!("{base}/npm/mixed")).set(hdr, val).call();
        match res {
            Err(ureq::Error::Status(400, resp)) => {
                if hdr == "Authorization" {
                    assert!(resp.status_text().contains("Credentials not accepted"));
                    let body: Value = serde_json::from_str(&resp.into_string().unwrap()).unwrap();
                    let err = body["error"].as_str().unwrap();
                    assert!(err.contains("does not accept credentials"));
                    assert!(err.contains("//registry.example/:_authToken"));
                }
            }
            other => panic!("Expected 400 for hdr={hdr}, got {other:?}"),
        }
    }
    match agent
        .post(&format!("{base}/npm/mixed"))
        .send_bytes(b"publish")
    {
        Err(ureq::Error::Status(501, resp)) => {
            assert!(resp.status_text().contains("read-only"));
            let body: Value = serde_json::from_str(&resp.into_string().unwrap()).unwrap();
            let err = body["error"].as_str().unwrap();
            assert!(err.contains("read-only"));
            assert!(err.contains("--registry=https://registry.npmjs.org/"));
            assert!(err.contains("publishConfig.registry"));
        }
        other => panic!("Expected 501 for POST, got {other:?}"),
    }
    match agent
        .put(&format!("{base}/npm/mixed"))
        .set("Authorization", "Bearer secret")
        .send_bytes(b"publish")
    {
        Err(ureq::Error::Status(501, resp)) => {
            let body: Value = serde_json::from_str(&resp.into_string().unwrap()).unwrap();
            assert!(body["error"].as_str().unwrap().contains("read-only"));
        }
        other => panic!("Expected 501 for PUT, got {other:?}"),
    }

    // Exact reported release exception works without restart; confirmed never bypassed
    exc.change("allow", "npm", "mixed", "1.1.0").unwrap();
    assert!(fw.verdict("npm", "mixed", Some("1.1.0"))["refused"].is_null());
    assert_eq!(
        fw.verdict("PyPI", "mixed", Some("1.1.0"))["refused"],
        "reported"
    );
    exc.change("allow", "npm", "mixed", "1.2.0").unwrap();
    assert_eq!(
        fw.verdict("npm", "mixed", Some("1.2.0"))["refused"],
        "confirmed"
    );

    // Firewall events recorded only for refusals
    let evs = firewall_events(dir.path(), 50);
    assert!(evs.iter().any(|e| e["version"] == "1.1.0"));
    assert!(evs.iter().any(|e| e["version"] == "1.2.0"));

    // Status endpoint
    let st: Value = serde_json::from_str(
        &agent
            .get(&format!("{base}/status"))
            .call()
            .unwrap()
            .into_string()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(st["available"], true);
    assert_eq!(st["stale"], false);

    server.shutdown();
    let _ = now_iso_utc();
}

#[test]
fn package_routing_reversibility_and_safety() {
    let dir = TempDir::new().unwrap();
    let home = dir.path().join("home");
    let state = dir.path().join("state");
    fs::create_dir(&home).unwrap();
    let cfg = home.join(".npmrc");
    let original = "@private:registry=https://registry.example/\n//registry.example/:_authToken=synthetic-secret\n";
    fs::write(&cfg, original).unwrap();

    enable(&home, &state).unwrap();
    assert!(status(&home).unwrap().configured);
    assert!(!fs::read_to_string(state.join("npm-routing.json"))
        .unwrap()
        .contains("synthetic-secret"));
    enable(&home, &state).unwrap(); // idempotent
    assert_eq!(fs::read_to_string(&cfg).unwrap().matches(BLOCK).count(), 1);

    // Unrelated user edit preserved across disable
    let mut edited = fs::read_to_string(&cfg).unwrap();
    edited.push_str("fund=false\n");
    fs::write(&cfg, edited).unwrap();
    disable(&home, &state).unwrap();
    assert_eq!(
        fs::read_to_string(&cfg).unwrap(),
        format!("{original}fund=false\n")
    );

    // Created .npmrc is cleanly deleted on disable
    let dir2 = TempDir::new().unwrap();
    let st2 = dir2.path().join("state");
    enable(dir2.path(), &st2).unwrap();
    disable(dir2.path(), &st2).unwrap();
    assert!(!dir2.path().join(".npmrc").exists());

    // Custom registry, global authToken, or replace-registry-host=always refused
    for existing in [
        "registry=https://private.example/\n",
        "_authToken=synthetic-secret\n",
        "replace-registry-host=always\n",
        "replace-registry-host = \"ALWAYS\"\n",
    ] {
        fs::write(dir2.path().join(".npmrc"), existing).unwrap();
        assert!(
            enable(dir2.path(), &st2).is_err(),
            "Should refuse: {existing:?}"
        );
        assert_eq!(
            fs::read_to_string(dir2.path().join(".npmrc")).unwrap(),
            existing
        );
    }

    // Last-line override away from always, and host-scoped npmjs token, remain allowed
    for allowed in [
        "replace-registry-host=always\nreplace-registry-host=npmjs\n",
        "//registry.npmjs.org/:_authToken=synthetic-secret\n",
    ] {
        fs::write(dir2.path().join(".npmrc"), allowed).unwrap();
        enable(dir2.path(), &st2).unwrap();
        disable(dir2.path(), &st2).unwrap();
        assert_eq!(
            fs::read_to_string(dir2.path().join(".npmrc")).unwrap(),
            allowed
        );
    }

    // Edited block refuses silent disable; symlink refuses enable
    fs::remove_file(dir2.path().join(".npmrc")).unwrap();
    enable(dir2.path(), &st2).unwrap();
    let tampered = fs::read_to_string(dir2.path().join(".npmrc"))
        .unwrap()
        .replace(REGISTRY, "https://custom.example/");
    fs::write(dir2.path().join(".npmrc"), tampered).unwrap();
    assert!(disable(dir2.path(), &st2).is_err());

    fs::remove_file(dir2.path().join(".npmrc")).unwrap();
    symlink(dir2.path().join("other"), dir2.path().join(".npmrc")).unwrap();
    assert!(enable(dir2.path(), &st2).is_err());
}

fn write_tar_entry(tar: &mut Vec<u8>, path: &str, contents: &[u8]) {
    let mut header = [0u8; 512];
    let path_bytes = path.as_bytes();
    assert!(path_bytes.len() <= 100);
    header[..path_bytes.len()].copy_from_slice(path_bytes);
    header[100..108].copy_from_slice(b"0000644\0");
    header[108..116].copy_from_slice(b"0000000\0");
    header[116..124].copy_from_slice(b"0000000\0");
    let size_oct = format!("{:011o}\0", contents.len());
    header[124..136].copy_from_slice(size_oct.as_bytes());
    header[136..148].copy_from_slice(b"00000000000\0");
    header[148..156].copy_from_slice(b"        ");
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    let checksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    let chk_oct = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(chk_oct.as_bytes());
    tar.extend_from_slice(&header);
    tar.extend_from_slice(contents);
    let pad = (512 - (contents.len() % 512)) % 512;
    tar.resize(tar.len() + pad, 0);
}

fn build_npm_tgz(name: &str, version: &str, export_value: &str) -> (Vec<u8>, String) {
    let mut tar = Vec::new();
    let pkg_json = json!({
        "name": name,
        "version": version,
        "main": "index.js",
    })
    .to_string();
    let index_js = format!("module.exports = {export_value:?};\n");
    write_tar_entry(&mut tar, "package/package.json", pkg_json.as_bytes());
    write_tar_entry(&mut tar, "package/index.js", index_js.as_bytes());
    tar.resize(tar.len() + 1024, 0);
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&tar).unwrap();
    let bytes = gz.finish().unwrap();
    let digest = Sha512::digest(&bytes);
    let integrity = format!(
        "sha512-{}",
        base64::engine::general_purpose::STANDARD.encode(digest)
    );
    (bytes, integrity)
}

struct PublicOnlyUpstream {
    tgz: Vec<u8>,
    integrity: String,
    metadata_urls: Mutex<Vec<String>>,
    artifact_urls: Mutex<Vec<String>>,
}

impl UpstreamClient for PublicOnlyUpstream {
    fn metadata(&self, url: &str, _compact: bool) -> Result<Value, UpstreamError> {
        self.metadata_urls.lock().unwrap().push(url.to_string());
        if url == "https://registry.npmjs.org/public-lib" {
            Ok(json!({
                "name": "public-lib",
                "dist-tags": {"latest": "1.0.0"},
                "versions": {
                    "1.0.0": {
                        "name": "public-lib",
                        "version": "1.0.0",
                        "dist": {
                            "tarball": "https://registry.npmjs.org/public-lib/-/public-lib-1.0.0.tgz",
                            "integrity": self.integrity,
                        }
                    }
                }
            }))
        } else {
            Err(UpstreamError::Status(404))
        }
    }

    fn stream_artifact(&self, _method: &str, url: &str) -> Result<ArtifactStream, UpstreamError> {
        self.artifact_urls.lock().unwrap().push(url.to_string());
        if url == "https://registry.npmjs.org/public-lib/-/public-lib-1.0.0.tgz" {
            Ok(ArtifactStream {
                content_length: Some(self.tgz.len() as u64),
                has_content_encoding: false,
                reader: Box::new(Cursor::new(self.tgz.clone())),
            })
        } else {
            Err(UpstreamError::Status(404))
        }
    }
}

struct MockPrivateRegistry {
    port: u16,
    hits: Arc<Mutex<Vec<(String, bool)>>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockPrivateRegistry {
    fn start(token: &str, tgz: Vec<u8>, integrity: String) -> Self {
        let (listener, port) = bind_loopback(0).unwrap();
        let hits = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let expected_auth = format!("Bearer {token}");
        let hits_bg = hits.clone();
        let stop_bg = stop.clone();
        let handle = thread::spawn(move || {
            for stream in listener.incoming() {
                if stop_bg.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = stream else {
                    continue;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                let Ok(read_clone) = stream.try_clone() else {
                    continue;
                };
                let mut reader = BufReader::new(read_clone);
                let Ok(Some(req)) = read_http_request(&mut reader) else {
                    continue;
                };
                let auth_ok = req.header("Authorization") == Some(expected_auth.as_str());
                hits_bg.lock().unwrap().push((req.target.clone(), auth_ok));
                let is_head = req.method == "HEAD";
                if !auth_ok {
                    let body = br#"{"error":"unauthorized"}"#;
                    let len = body.len().to_string();
                    let _ = write_http_response(
                        &mut stream,
                        401,
                        Some("Unauthorized"),
                        &[
                            ("Content-Type", "application/json"),
                            ("Content-Length", &len),
                        ],
                        if is_head { None } else { Some(body) },
                    );
                    continue;
                }
                let lower = req.target.to_ascii_lowercase();
                if lower == "/@private%2finternal-lib" || lower == "/@private/internal-lib" {
                    let doc = json!({
                        "name": "@private/internal-lib",
                        "dist-tags": {"latest": "1.0.0"},
                        "versions": {
                            "1.0.0": {
                                "name": "@private/internal-lib",
                                "version": "1.0.0",
                                "dist": {
                                    "tarball": format!("http://127.0.0.1:{port}/@private/internal-lib/-/internal-lib-1.0.0.tgz"),
                                    "integrity": integrity,
                                }
                            }
                        }
                    });
                    let body = serde_json::to_vec(&doc).unwrap();
                    let len = body.len().to_string();
                    let _ = write_http_response(
                        &mut stream,
                        200,
                        None,
                        &[
                            ("Content-Type", "application/json"),
                            ("Content-Length", &len),
                        ],
                        if is_head { None } else { Some(&body) },
                    );
                } else if lower == "/@private/internal-lib/-/internal-lib-1.0.0.tgz" {
                    let len = tgz.len().to_string();
                    let _ = write_http_response(
                        &mut stream,
                        200,
                        None,
                        &[
                            ("Content-Type", "application/octet-stream"),
                            ("Content-Length", &len),
                        ],
                        if is_head { None } else { Some(&tgz) },
                    );
                } else {
                    let body = br#"{"error":"not found"}"#;
                    let len = body.len().to_string();
                    let _ = write_http_response(
                        &mut stream,
                        404,
                        None,
                        &[
                            ("Content-Type", "application/json"),
                            ("Content-Length", &len),
                        ],
                        if is_head { None } else { Some(body) },
                    );
                }
            }
        });
        Self {
            port,
            hits,
            stop,
            handle: Some(handle),
        }
    }

    fn shutdown(mut self) {
        self.stop.store(true, Ordering::SeqCst);
        wake_loopback(self.port);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn corepack_home() -> Option<std::path::PathBuf> {
    if let Some(existing) = std::env::var_os("COREPACK_HOME") {
        let p = std::path::PathBuf::from(existing);
        if p.is_dir() {
            return Some(p);
        }
    }
    let real_home = std::env::var_os("HOME").map(std::path::PathBuf::from)?;
    for rel in [".cache/node/corepack", "Library/Caches/node/corepack"] {
        let cand = real_home.join(rel);
        if cand.is_dir() {
            return Some(cand);
        }
    }
    None
}

fn clean_pkg_manager_cmd(bin: &str) -> Option<Command> {
    let cp_home = corepack_home();
    let mut probe = Command::new(bin);
    probe.arg("--version").env("COREPACK_ENABLE_NETWORK", "0");
    if let Some(ref p) = cp_home {
        probe.env("COREPACK_HOME", p);
    }
    let available = probe.output().is_ok_and(|o| o.status.success());
    if !available {
        return None;
    }
    let mut cmd = Command::new(bin);
    for (k, _) in std::env::vars() {
        let lower = k.to_ascii_lowercase();
        if lower.starts_with("npm_config_")
            || lower.starts_with("pnpm_")
            || matches!(
                lower.as_str(),
                "http_proxy" | "https_proxy" | "all_proxy" | "no_proxy"
            )
        {
            cmd.env_remove(&k);
        }
    }
    cmd.env("COREPACK_ENABLE_NETWORK", "0");
    if let Some(p) = cp_home {
        cmd.env("COREPACK_HOME", p);
    }
    Some(cmd)
}

#[test]
fn real_npm_and_pnpm_install_with_project_private_scoped_registry() {
    let dir = TempDir::new().unwrap();
    let key = SigningKey::from_bytes(&[9u8; 32]);
    let store = Arc::new(RwLock::new(
        PolicyStore::open(
            dir.path().join("policy.json"),
            key.verifying_key().to_bytes().to_vec(),
        )
        .unwrap(),
    ));
    store
        .write()
        .unwrap()
        .install(&sign(&payload(vec![], 1), &key).unwrap())
        .unwrap();

    let (pub_tgz, pub_integrity) = build_npm_tgz("public-lib", "1.0.0", "from-public");
    let (priv_tgz, priv_integrity) =
        build_npm_tgz("@private/internal-lib", "1.0.0", "from-private");

    let upstream = Arc::new(PublicOnlyUpstream {
        tgz: pub_tgz,
        integrity: pub_integrity,
        metadata_urls: Mutex::new(Vec::new()),
        artifact_urls: Mutex::new(Vec::new()),
    });
    let fw = Arc::new(Firewall::new(
        store,
        vec![b'k'; 32],
        Some(upstream.clone()),
        None,
        None,
    ));
    let boxcop = RegistryServer::start(fw, 0).unwrap();
    let private_reg = MockPrivateRegistry::start("test-private-token", priv_tgz, priv_integrity);

    // Scoped vs unscoped upstream 404 responses on the live proxy
    let agent = ureq::AgentBuilder::new().try_proxy_from_env(false).build();
    let boxcop_base = format!("http://127.0.0.1:{}", boxcop.port);
    for scoped_path in [
        "/npm/@org%2Fprivate-pkg",
        "/@org/private-pkg/-/private-pkg-1.0.0.tgz",
    ] {
        match agent.get(&format!("{boxcop_base}{scoped_path}")).call() {
            Err(ureq::Error::Status(404, resp)) => {
                assert!(resp.status_text().contains("public npmjs.org"));
                let body: Value = serde_json::from_str(&resp.into_string().unwrap()).unwrap();
                let err = body["error"].as_str().unwrap();
                assert!(err.contains("public registry.npmjs.org"), "err={err}");
                assert!(err.contains("@scope:registry"), "err={err}");
            }
            other => panic!("Expected scoped 404 for {scoped_path}, got {other:?}"),
        }
    }
    match agent
        .get(&format!("{boxcop_base}/npm/missing-public"))
        .call()
    {
        Err(ureq::Error::Status(404, resp)) => {
            let body: Value = serde_json::from_str(&resp.into_string().unwrap()).unwrap();
            assert_eq!(body["error"], "Package or artifact not found upstream");
        }
        other => panic!("Expected unscoped 404, got {other:?}"),
    }

    let project_npmrc = format!(
        "@private:registry=http://127.0.0.1:{0}/\n//127.0.0.1:{0}/:_authToken=test-private-token\n",
        private_reg.port
    );
    let pkg_json = json!({
        "name": "scoped-consumer",
        "version": "1.0.0",
        "dependencies": {
            "public-lib": "1.0.0",
            "@private/internal-lib": "1.0.0",
        }
    })
    .to_string();

    let home = dir.path().join("home");
    fs::create_dir_all(&home).unwrap();
    fs::write(
        home.join(".npmrc"),
        format!(
            "# BEGIN BOXCOP PACKAGE PROTECTION\nregistry=http://127.0.0.1:{}/npm/\n# END BOXCOP PACKAGE PROTECTION\n",
            boxcop.port
        ),
    )
    .unwrap();

    // Real npm: fresh install + cold frozen `npm ci` + scoped-404 terminal error
    if let Some(mut cmd) = clean_pkg_manager_cmd("npm") {
        upstream.metadata_urls.lock().unwrap().clear();
        upstream.artifact_urls.lock().unwrap().clear();
        private_reg.hits.lock().unwrap().clear();

        let proj = dir.path().join("npm-proj");
        let cache = dir.path().join("npm-cache");
        fs::create_dir_all(&proj).unwrap();
        fs::write(proj.join(".npmrc"), &project_npmrc).unwrap();
        fs::write(proj.join("package.json"), &pkg_json).unwrap();

        let out = cmd
            .arg("install")
            .current_dir(&proj)
            .env("HOME", &home)
            .env("npm_config_cache", &cache)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "npm install failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            fs::read_to_string(proj.join("node_modules/public-lib/index.js"))
                .unwrap()
                .contains("from-public")
        );
        assert!(
            fs::read_to_string(proj.join("node_modules/@private/internal-lib/index.js"))
                .unwrap()
                .contains("from-private")
        );

        // Public traffic went through BoxCop; private traffic went only to the private registry with auth
        let pub_meta = upstream.metadata_urls.lock().unwrap().clone();
        let pub_art = upstream.artifact_urls.lock().unwrap().clone();
        assert!(pub_meta.iter().any(|u| u.ends_with("/public-lib")));
        assert!(pub_art.iter().any(|u| u.ends_with("/public-lib-1.0.0.tgz")));
        assert!(!pub_meta.iter().any(|u| u.contains("internal-lib")));
        assert!(!pub_art.iter().any(|u| u.contains("internal-lib")));

        let priv_hits = private_reg.hits.lock().unwrap().clone();
        assert!(priv_hits.len() >= 2, "priv_hits={priv_hits:?}");
        assert!(priv_hits.iter().all(|(_, auth_ok)| *auth_ok));
        assert!(!priv_hits
            .iter()
            .any(|(path, _)| path.contains("public-lib")));

        let lockfile = fs::read_to_string(proj.join("package-lock.json")).unwrap();
        assert!(lockfile.contains("https://registry.npmjs.org/public-lib/-/public-lib-1.0.0.tgz"));
        assert!(!lockfile.contains(&format!("127.0.0.1:{}", boxcop.port)));

        // Cold `npm ci` with empty cache and no node_modules
        fs::remove_dir_all(proj.join("node_modules")).unwrap();
        let _ = fs::remove_dir_all(&cache);
        upstream.metadata_urls.lock().unwrap().clear();
        upstream.artifact_urls.lock().unwrap().clear();
        private_reg.hits.lock().unwrap().clear();

        let ci = clean_pkg_manager_cmd("npm")
            .unwrap()
            .arg("ci")
            .current_dir(&proj)
            .env("HOME", &home)
            .env("npm_config_cache", &cache)
            .output()
            .unwrap();
        assert!(
            ci.status.success(),
            "npm ci failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&ci.stdout),
            String::from_utf8_lossy(&ci.stderr)
        );
        assert!(upstream
            .artifact_urls
            .lock()
            .unwrap()
            .iter()
            .any(|u| u.ends_with("/public-lib-1.0.0.tgz")));
        assert!(private_reg
            .hits
            .lock()
            .unwrap()
            .iter()
            .any(|(p, ok)| p.ends_with("internal-lib-1.0.0.tgz") && *ok));

        // Unconfigured private scoped package on npmjs.org surfaces actionable BoxCop 404 hint
        let miss_dir = dir.path().join("npm-miss");
        fs::create_dir_all(&miss_dir).unwrap();
        fs::write(
            miss_dir.join("package.json"),
            r#"{"name":"miss","version":"1.0.0"}"#,
        )
        .unwrap();
        let miss = clean_pkg_manager_cmd("npm")
            .unwrap()
            .args(["install", "@org/unconfigured-private", "--no-audit"])
            .current_dir(&miss_dir)
            .env("HOME", &home)
            .env("npm_config_cache", &cache)
            .output()
            .unwrap();
        assert!(!miss.status.success());
        let combined = format!(
            "{}\n{}",
            String::from_utf8_lossy(&miss.stdout),
            String::from_utf8_lossy(&miss.stderr)
        );
        assert!(
            combined.contains("BoxCop's proxy does not forward credentials"),
            "Expected actionable BoxCop hint in npm output, got:\n{combined}"
        );
    }

    // Real pnpm: fresh install + cold `--frozen-lockfile`
    if let Some(mut cmd) = clean_pkg_manager_cmd("pnpm") {
        upstream.metadata_urls.lock().unwrap().clear();
        upstream.artifact_urls.lock().unwrap().clear();
        private_reg.hits.lock().unwrap().clear();

        let proj = dir.path().join("pnpm-proj");
        let store_dir = dir.path().join("pnpm-store");
        let xdg = dir.path().join("pnpm-xdg");
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(&xdg).unwrap();
        fs::write(proj.join(".npmrc"), &project_npmrc).unwrap();
        fs::write(proj.join("package.json"), &pkg_json).unwrap();

        let out = cmd
            .args(["install", "--store-dir"])
            .arg(&store_dir)
            .current_dir(&proj)
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &xdg)
            .env("XDG_CACHE_HOME", &xdg)
            .env("XDG_DATA_HOME", &xdg)
            .env("XDG_STATE_HOME", &xdg)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "pnpm install failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            fs::read_to_string(proj.join("node_modules/public-lib/index.js"))
                .unwrap()
                .contains("from-public")
        );
        assert!(
            fs::read_to_string(proj.join("node_modules/@private/internal-lib/index.js"))
                .unwrap()
                .contains("from-private")
        );

        let pub_meta = upstream.metadata_urls.lock().unwrap().clone();
        let pub_art = upstream.artifact_urls.lock().unwrap().clone();
        assert!(pub_meta.iter().any(|u| u.ends_with("/public-lib")));
        assert!(pub_art.iter().any(|u| u.ends_with("/public-lib-1.0.0.tgz")));
        assert!(!pub_meta.iter().any(|u| u.contains("internal-lib")));
        assert!(!pub_art.iter().any(|u| u.contains("internal-lib")));

        let priv_hits = private_reg.hits.lock().unwrap().clone();
        assert!(priv_hits.len() >= 2, "priv_hits={priv_hits:?}");
        assert!(priv_hits.iter().all(|(_, auth_ok)| *auth_ok));
        assert!(!priv_hits
            .iter()
            .any(|(path, _)| path.contains("public-lib")));

        let lockfile = fs::read_to_string(proj.join("pnpm-lock.yaml")).unwrap();
        assert!(!lockfile.contains(&format!("127.0.0.1:{}", boxcop.port)));

        // Cold `--frozen-lockfile`
        fs::remove_dir_all(proj.join("node_modules")).unwrap();
        let _ = fs::remove_dir_all(&store_dir);
        upstream.metadata_urls.lock().unwrap().clear();
        upstream.artifact_urls.lock().unwrap().clear();
        private_reg.hits.lock().unwrap().clear();

        let frozen = clean_pkg_manager_cmd("pnpm")
            .unwrap()
            .args(["install", "--frozen-lockfile", "--store-dir"])
            .arg(&store_dir)
            .current_dir(&proj)
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", &xdg)
            .env("XDG_CACHE_HOME", &xdg)
            .env("XDG_DATA_HOME", &xdg)
            .env("XDG_STATE_HOME", &xdg)
            .output()
            .unwrap();
        assert!(
            frozen.status.success(),
            "pnpm frozen install failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&frozen.stdout),
            String::from_utf8_lossy(&frozen.stderr)
        );
        assert!(upstream
            .artifact_urls
            .lock()
            .unwrap()
            .iter()
            .any(|u| u.ends_with("/public-lib-1.0.0.tgz")));
        assert!(private_reg
            .hits
            .lock()
            .unwrap()
            .iter()
            .any(|(p, ok)| p.ends_with("internal-lib-1.0.0.tgz") && *ok));
    }

    private_reg.shutdown();
    boxcop.shutdown();
}
