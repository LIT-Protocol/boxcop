//! Package intelligence, signing, rollback protection, registry firewall, and npm routing tests.

use base64::Engine as _;
use boxcop_engine::event_log::EventLog;
use boxcop_engine::fs_util::now_iso_utc;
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
    artifact_url, whole_package, ArtifactStream, Firewall, FirewallError, NpmReleaseAgePolicy,
    RegistryServer, ReleaseAgeSettings, UpstreamClient, UpstreamError, NPM_INSTALL_MEDIA_TYPE,
};
use boxcop_engine::package_routing::{disable, enable, status, BLOCK, REGISTRY};
use boxcop_engine::package_service::provision;
use boxcop_engine::security_events::firewall_events;
use chrono::{DateTime, TimeZone, Utc};
use ed25519_dalek::SigningKey;
use rand::{rngs::SysRng, TryRng};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs;
use std::io::Cursor;
use std::os::unix::fs::symlink;
use std::sync::{Arc, Mutex, RwLock};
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

    // Browser/credential headers refused with 400, POST refused with 501
    for (hdr, val) in [
        ("Origin", "https://evil.test"),
        ("Authorization", "Bearer secret"),
        ("Cookie", "secret"),
    ] {
        let res = agent.get(&format!("{base}/npm/mixed")).set(hdr, val).call();
        assert!(matches!(res, Err(ureq::Error::Status(400, _))), "hdr={hdr}");
    }
    assert!(matches!(
        agent
            .post(&format!("{base}/npm/mixed"))
            .send_bytes(b"publish"),
        Err(ureq::Error::Status(501, _))
    ));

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

    // Custom registry or global authToken refused
    for existing in [
        "registry=https://private.example/\n",
        "_authToken=synthetic-secret\n",
    ] {
        fs::write(dir2.path().join(".npmrc"), existing).unwrap();
        assert!(enable(dir2.path(), &st2).is_err());
        assert_eq!(
            fs::read_to_string(dir2.path().join(".npmrc")).unwrap(),
            existing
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

struct TimedNpmUpstream {
    packages: Mutex<std::collections::HashMap<String, Value>>,
    compact_flags: Mutex<Vec<bool>>,
}

impl TimedNpmUpstream {
    fn new(packages: Vec<(&str, Value)>) -> Self {
        let map = packages
            .into_iter()
            .map(|(name, doc)| (name.to_string(), doc))
            .collect();
        Self {
            packages: Mutex::new(map),
            compact_flags: Mutex::new(Vec::new()),
        }
    }

    fn take_compact_flags(&self) -> Vec<bool> {
        std::mem::take(&mut *self.compact_flags.lock().unwrap())
    }
}

impl UpstreamClient for TimedNpmUpstream {
    fn metadata(&self, url: &str, compact: bool) -> Result<Value, UpstreamError> {
        self.compact_flags.lock().unwrap().push(compact);
        let name = url
            .strip_prefix("https://registry.npmjs.org/")
            .ok_or_else(|| UpstreamError::Invalid("Unexpected host".into()))?;
        let guard = self.packages.lock().unwrap();
        let Some(full) = guard.get(name) else {
            return Err(UpstreamError::Status(404));
        };
        if compact {
            // Simulate npm's real compact install metadata, which omits top-level "time".
            let mut copy = full.clone();
            if let Some(obj) = copy.as_object_mut() {
                obj.remove("time");
            }
            Ok(copy)
        } else {
            Ok(full.clone())
        }
    }

    fn stream_artifact(&self, _method: &str, _url: &str) -> Result<ArtifactStream, UpstreamError> {
        Ok(ArtifactStream {
            content_length: Some(7),
            has_content_encoding: false,
            reader: Box::new(Cursor::new(b"tarball".to_vec())),
        })
    }
}

fn npm_fixture_doc(
    name: &str,
    versions: &[(&str, Option<&str>)],
    tags: Value,
    include_time_object: bool,
) -> Value {
    let mut ver_map = serde_json::Map::new();
    let mut time_map = serde_json::Map::new();
    for (ver, published) in versions {
        ver_map.insert(
            (*ver).to_string(),
            json!({
                "name": name,
                "version": ver,
                "dist": {"tarball": format!("https://registry.npmjs.org/{name}/-/{name}-{ver}.tgz")},
            }),
        );
        if let Some(ts) = published {
            time_map.insert((*ver).to_string(), Value::String((*ts).to_string()));
        }
    }
    let mut doc = json!({
        "name": name,
        "dist-tags": tags,
        "versions": Value::Object(ver_map),
    });
    if include_time_object {
        doc.as_object_mut()
            .unwrap()
            .insert("time".into(), Value::Object(time_map));
    }
    doc
}

#[test]
fn npm_minimum_release_age_cutoff_ranges_pins_missing_times_and_feed_precedence() {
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
    // Brand-new versions that are also listed in the signed malware feed must keep their feed verdicts.
    let rows = vec![
        report(
            "datadog",
            "DD-fresh-confirmed",
            "npm",
            "aged-pkg",
            vec![json!({"kind": "exact", "versions": ["1.4.0"]})],
            "block",
            None,
            &[],
            None,
            None,
            None,
        )
        .unwrap(),
        report(
            "github",
            "GHSA-fresh-reported",
            "npm",
            "aged-pkg",
            vec![json!({"kind": "exact", "versions": ["1.5.0"]})],
            "review",
            None,
            &[],
            None,
            None,
            None,
        )
        .unwrap(),
    ];
    store
        .write()
        .unwrap()
        .install(&sign(&payload(rows, 1), &key).unwrap())
        .unwrap();

    // Fixed clock: 2026-12-10T12:00:00Z. With a 72-hour cooldown, the exact cutoff is 2026-12-07T12:00:00Z.
    let clock_now = Arc::new(Mutex::new(
        Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap(),
    ));
    let clock_reader = clock_now.clone();
    let fixed_clock: Arc<dyn Fn() -> DateTime<Utc> + Send + Sync> =
        Arc::new(move || *clock_reader.lock().unwrap());

    let upstream = Arc::new(TimedNpmUpstream::new(vec![
        (
            "aged-pkg",
            npm_fixture_doc(
                "aged-pkg",
                &[
                    ("1.0.0", Some("2026-12-01T00:00:00Z")), // old eligible release
                    ("1.1.0", Some("2026-12-07T12:00:00Z")), // exact 72h cutoff -> eligible
                    ("1.2.0", Some("2026-12-07T12:00:01Z")), // 1s inside cooldown -> blocked
                    ("1.3.0", Some("2026-12-10T11:00:00Z")), // 1h old -> blocked
                    ("1.4.0", Some("2026-12-10T11:55:00Z")), // confirmed malware + brand new
                    ("1.5.0", Some("2026-12-10T11:55:00Z")), // reported malware + brand new
                ],
                json!({"latest": "1.3.0"}),
                true,
            ),
        ),
        (
            "missing-time-pkg",
            npm_fixture_doc(
                "missing-time-pkg",
                &[
                    ("1.0.0", Some("2026-11-01T00:00:00Z")), // valid old publish time -> eligible
                    ("1.1.0", None),                         // missing publish time -> blocked
                    ("1.2.0", Some("not-a-timestamp")),      // invalid publish time -> blocked
                ],
                json!({"latest": "1.1.0"}),
                true,
            ),
        ),
        (
            "no-time-object",
            npm_fixture_doc(
                "no-time-object",
                &[("1.0.0", None)],
                json!({"latest": "1.0.0"}),
                false,
            ),
        ),
    ]));

    let settings = Arc::new(ReleaseAgeSettings::in_directory(dir.path()));
    let fw = Arc::new(
        Firewall::new(
            store,
            vec![b'k'; 32],
            Some(upstream.clone()),
            Some(EventLog::new(dir.path().join("blocks.json"))),
            None,
        )
        .with_clock(fixed_clock)
        .with_release_age_settings(settings.clone()),
    );
    let server = RegistryServer::start(fw, 0).unwrap();
    let base = format!("http://127.0.0.1:{}", server.port);
    let agent = ureq::AgentBuilder::new().try_proxy_from_env(false).build();

    // 1. Default setting is OFF: current behavior and compact metadata are preserved.
    let status_off: Value = serde_json::from_str(
        &agent
            .get(&format!("{base}/status"))
            .call()
            .unwrap()
            .into_string()
            .unwrap(),
    )
    .unwrap();
    assert!(status_off["release_age_policy"].is_null());

    let doc_off: Value = serde_json::from_str(
        &agent
            .get(&format!("{base}/npm/aged-pkg"))
            .set("Accept", NPM_INSTALL_MEDIA_TYPE)
            .call()
            .unwrap()
            .into_string()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(upstream.take_compact_flags(), vec![true]);
    assert_eq!(doc_off["dist-tags"]["latest"], "1.3.0");
    assert!(doc_off["versions"]["1.2.0"].get("deprecated").is_none());
    assert!(doc_off["versions"]["1.3.0"].get("deprecated").is_none());
    // Signed-feed blocks still work when release age is off.
    assert!(doc_off["versions"]["1.4.0"]["deprecated"]
        .as_str()
        .unwrap()
        .contains("confirmed malware"));
    assert!(doc_off["versions"]["1.5.0"]["deprecated"]
        .as_str()
        .unwrap()
        .contains("not yet confirmed"));
    // Tarball download of brand-new 1.3.0 succeeds and uses compact metadata when setting is off.
    assert_eq!(
        agent
            .get(&format!("{base}/npm/aged-pkg/-/aged-pkg-1.3.0.tgz"))
            .call()
            .unwrap()
            .into_string()
            .unwrap(),
        "tarball"
    );
    assert_eq!(upstream.take_compact_flags(), vec![true]);

    // 2. Enable opt-in 72-hour minimum release age live (no restart needed).
    settings.set_npm_min_age_hours(72).unwrap();
    assert_eq!(settings.current(), NpmReleaseAgePolicy::from_hours(72));
    let status_on: Value = serde_json::from_str(
        &agent
            .get(&format!("{base}/status"))
            .call()
            .unwrap()
            .into_string()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        status_on["release_age_policy"],
        json!({
            "ecosystem": "npm",
            "min_age_hours": 72,
            "min_age_seconds": 259200,
            "missing_publish_time": "block",
        })
    );

    // 3. Range / latest resolution with older eligible versions and a release at the exact cutoff.
    // Even when the client sends the compact Accept header, BoxCop requests full metadata to read "time".
    let doc_on: Value = serde_json::from_str(
        &agent
            .get(&format!("{base}/npm/aged-pkg"))
            .set("Accept", NPM_INSTALL_MEDIA_TYPE)
            .call()
            .unwrap()
            .into_string()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(upstream.take_compact_flags(), vec![false]);

    // 1.0.0 (9d old) and 1.1.0 (exact 72h cutoff) are eligible; dist-tags.latest moves to 1.1.0.
    assert_eq!(doc_on["dist-tags"]["latest"], "1.1.0");
    assert!(doc_on["versions"]["1.0.0"].get("deprecated").is_none());
    assert!(doc_on["versions"]["1.1.0"].get("deprecated").is_none());
    assert_eq!(
        doc_on["versions"]["1.1.0"]["dist"]["tarball"],
        "https://registry.npmjs.org/aged-pkg/-/aged-pkg-1.1.0.tgz"
    );
    // Eligible release right at the exact cutoff streams cleanly.
    assert_eq!(
        agent
            .get(&format!("{base}/npm/aged-pkg/-/aged-pkg-1.1.0.tgz"))
            .call()
            .unwrap()
            .into_string()
            .unwrap(),
        "tarball"
    );
    assert_eq!(upstream.take_compact_flags(), vec![false]);

    // 1.2.0 (1s inside cooldown) and 1.3.0 (1h old) are deprecated with /refused/BOXCOP_RELEASE_TOO_NEW/... links
    // so semver ranges like ^1.0.0 pick non-deprecated 1.1.0 while exact pins fail loudly with 403.
    for ver in ["1.2.0", "1.3.0"] {
        assert!(doc_on["versions"][ver]["deprecated"]
            .as_str()
            .unwrap()
            .contains("minimum release age"));
        assert!(doc_on["versions"][ver]["dist"]["tarball"]
            .as_str()
            .unwrap()
            .contains("/refused/BOXCOP_RELEASE_TOO_NEW/npm/aged-pkg/"));
    }

    // 4. Signed-feed blocks retain precedence over release age even for brand-new releases.
    assert!(doc_on["versions"]["1.4.0"]["dist"]["tarball"]
        .as_str()
        .unwrap()
        .contains("/refused/BOXCOP_KNOWN_MALWARE/"));
    assert!(doc_on["versions"]["1.5.0"]["dist"]["tarball"]
        .as_str()
        .unwrap()
        .contains("/refused/BOXCOP_REPORTED_MALWARE/"));
    match agent
        .get(
            doc_on["versions"]["1.4.0"]["dist"]["tarball"]
                .as_str()
                .unwrap(),
        )
        .call()
    {
        Err(ureq::Error::Status(403, resp)) => {
            let body: Value = serde_json::from_str(&resp.into_string().unwrap()).unwrap();
            assert_eq!(body["error"], "BOXCOP_KNOWN_MALWARE");
        }
        other => panic!("Expected 403 confirmed malware, got {other:?}"),
    }

    // 5. Exact pin inside cooldown fails via refusal link, direct version metadata, and direct tarball path.
    let refusal_url = doc_on["versions"]["1.2.0"]["dist"]["tarball"]
        .as_str()
        .unwrap()
        .to_string();
    for url in [
        refusal_url.as_str(),
        &format!("{base}/npm/aged-pkg/1.2.0"),
        &format!("{base}/npm/aged-pkg/-/aged-pkg-1.2.0.tgz"),
    ] {
        match agent.get(url).call() {
            Err(ureq::Error::Status(403, resp)) => {
                let body: Value = serde_json::from_str(&resp.into_string().unwrap()).unwrap();
                assert_eq!(body["error"], "BOXCOP_RELEASE_TOO_NEW", "url={url}");
                let msg = body["message"].as_str().unwrap();
                assert!(msg.contains("2026-12-07T12:00:01Z"), "msg={msg}");
                assert!(msg.contains("2026-12-10T12:00:01Z"), "msg={msg}");
            }
            other => panic!("Expected 403 BOXCOP_RELEASE_TOO_NEW for {url}, got {other:?}"),
        }
    }

    // Recorded block event uses minimum-release-age policy and is not mislabeled as malware.
    let evs = firewall_events(dir.path(), 50);
    let age_ev = evs
        .iter()
        .find(|e| e["package"] == "aged-pkg" && e["version"] == "1.2.0")
        .expect("missing release-age event");
    assert!(age_ev["title"].as_str().unwrap().contains("(too new)"));
    assert_eq!(age_ev["policy_ids"], json!(["minimum-release-age"]));
    assert_eq!(age_ev["allowable"], false);

    // 6. Missing or invalid publish times fail closed while older valid releases remain eligible.
    let missing_doc: Value = serde_json::from_str(
        &agent
            .get(&format!("{base}/npm/missing-time-pkg"))
            .call()
            .unwrap()
            .into_string()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(missing_doc["dist-tags"]["latest"], "1.0.0");
    assert!(missing_doc["versions"]["1.0.0"].get("deprecated").is_none());
    for ver in ["1.1.0", "1.2.0"] {
        let link = missing_doc["versions"][ver]["dist"]["tarball"]
            .as_str()
            .unwrap();
        match agent.get(link).call() {
            Err(ureq::Error::Status(403, resp)) => {
                let body: Value = serde_json::from_str(&resp.into_string().unwrap()).unwrap();
                assert_eq!(body["error"], "BOXCOP_RELEASE_TOO_NEW");
                assert!(body["message"]
                    .as_str()
                    .unwrap()
                    .contains("missing a valid publish time"));
            }
            other => panic!("Expected 403 missing publish time for {ver}, got {other:?}"),
        }
    }
    match agent.get(&format!("{base}/npm/no-time-object")).call() {
        Err(ureq::Error::Status(403, resp)) => {
            let body: Value = serde_json::from_str(&resp.into_string().unwrap()).unwrap();
            assert_eq!(body["error"], "BOXCOP_RELEASE_TOO_NEW");
        }
        other => panic!("Expected 403 when whole package lacks time object, got {other:?}"),
    }

    // 7. Advancing the fixed clock by 1 second moves 1.2.0 onto the exact cutoff -> now eligible.
    *clock_now.lock().unwrap() = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 1).unwrap();
    assert_eq!(
        agent
            .get(&format!("{base}/npm/aged-pkg/-/aged-pkg-1.2.0.tgz"))
            .call()
            .unwrap()
            .into_string()
            .unwrap(),
        "tarball"
    );
    // Stale refusal link now answers 409 because the cooldown has elapsed.
    assert!(matches!(
        agent.get(&refusal_url).call(),
        Err(ureq::Error::Status(409, _))
    ));

    // 8. Turning minimum release age back off immediately restores default behavior.
    settings.set_npm_min_age_hours(0).unwrap();
    assert!(settings.current().is_none());
    assert_eq!(
        agent
            .get(&format!("{base}/npm/aged-pkg/-/aged-pkg-1.3.0.tgz"))
            .call()
            .unwrap()
            .into_string()
            .unwrap(),
        "tarball"
    );

    server.shutdown();
}

#[test]
fn release_age_settings_keep_last_policy_when_the_file_cannot_be_read() {
    use boxcop_engine::fs_util::current_uid;
    use std::os::unix::fs::PermissionsExt;
    if current_uid() == 0 {
        return; // root ignores file modes, so the unreadable case cannot be produced.
    }
    let dir = TempDir::new().unwrap();
    let settings = ReleaseAgeSettings::in_directory(dir.path());
    assert_eq!(settings.current(), None, "off by default");
    settings.set_npm_min_age_hours(24).unwrap();
    assert_eq!(settings.min_age_hours(), 24);
    let path = dir.path().join("release-age.json");
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // An I/O failure other than "not found" must not silently turn the cooldown off.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    assert_eq!(settings.min_age_hours(), 24);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    // Removing the file is the documented way back to the default (off).
    fs::remove_file(&path).unwrap();
    assert_eq!(settings.current(), None);
    // Symlinks are never followed.
    fs::write(
        dir.path().join("elsewhere.json"),
        br#"{"npm_min_age_hours":24}"#,
    )
    .unwrap();
    symlink(dir.path().join("elsewhere.json"), &path).unwrap();
    assert_eq!(settings.current(), None);
}

#[test]
fn oversized_release_age_policy_never_wraps_into_allowing_new_releases() {
    let dir = TempDir::new().unwrap();
    let key = SigningKey::from_bytes(&[7u8; 32]);
    let store = Arc::new(RwLock::new(
        PolicyStore::open(
            dir.path().join("policy.json"),
            key.verifying_key().to_bytes().to_vec(),
        )
        .unwrap(),
    ));
    let upstream = Arc::new(TimedNpmUpstream::new(vec![(
        "huge-age",
        npm_fixture_doc(
            "huge-age",
            &[("1.0.0", Some("2026-12-10T11:00:00Z"))],
            json!({"latest": "1.0.0"}),
            true,
        ),
    )]));
    let now = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
    let fw = Firewall::new(store, vec![b'k'; 32], Some(upstream), None, None)
        .with_clock(Arc::new(move || now))
        .with_npm_min_release_age(Some(NpmReleaseAgePolicy {
            min_age_seconds: u64::MAX,
        }));
    let verdict = fw
        .refusal("/refused/BOXCOP_RELEASE_TOO_NEW/npm/huge-age/1.0.0/huge-age-1.0.0.tgz")
        .unwrap();
    assert_eq!(verdict["refused"], "too_new");
    match fw.npm_artifact("/npm/huge-age/-/huge-age-1.0.0.tgz") {
        Err(FirewallError::Blocked(v)) => assert_eq!(v["refused"], "too_new"),
        other => panic!("expected a cooldown block, got {:?}", other.map(|_| ())),
    }
    assert_eq!(
        NpmReleaseAgePolicy::from_seconds(u64::MAX)
            .unwrap()
            .min_age_hours(),
        24 * 365
    );
}

#[test]
fn whole_package_cooldown_block_names_the_earliest_eligible_release() {
    let too_new = |ver: &str, eligible: Option<&str>| {
        json!({
            "decision": "block", "reports": [], "ecosystem": "npm", "name": "fresh",
            "version": ver, "refused": "too_new",
            "published_at": eligible.map(|_| "2026-12-10T00:00:00Z"),
            "eligible_at": eligible, "min_age_seconds": 86400,
            "missing_publish_time": eligible.is_none(),
        })
    };
    let rows = vec![
        too_new("1.0.2", None),
        too_new("1.0.1", Some("2026-12-12T00:00:00Z")),
        too_new("1.0.0", Some("2026-12-11T00:00:00Z")),
    ];
    let merged = whole_package(&rows);
    assert_eq!(merged["eligible_at"], "2026-12-11T00:00:00Z");
    assert!(merged["version"].is_null());

    // A feed verdict still outranks every cooldown block.
    let mut with_feed = rows.clone();
    with_feed.push(
        json!({"decision": "review", "reports": [], "ecosystem": "npm",
        "name": "fresh", "version": "0.9.0", "refused": "reported"}),
    );
    assert_eq!(whole_package(&with_feed)["refused"], "reported");
}
