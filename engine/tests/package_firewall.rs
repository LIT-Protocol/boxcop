//! Package intelligence, signing, rollback protection, registry firewall, and npm routing tests.

use base64::Engine as _;
use boxcop_engine::event_log::EventLog;
use boxcop_engine::fs_util::{now_iso_utc, random_hex};
use boxcop_engine::http_util::{
    bind_loopback, read_http_request, wake_loopback, write_http_response,
};
use boxcop_engine::json_util::canonical;
use boxcop_engine::package_channel::{
    bootstrap_with_fetcher, management_status_in as channel_management_status_in,
    rotate_store_with_fetcher, validate_channel,
};
use boxcop_engine::package_exceptions::Exceptions;
use boxcop_engine::package_intelligence::{
    build_payload, datadog_records, github_records, osv_records, report, reviewed_github_records,
    sign, verify, Policy, PolicyStore,
};
use boxcop_engine::package_proxy::{
    artifact_url, discover_registry_port, fetch_verified_status_with_port, registry_url_main,
    verify_registry_endpoint, verify_registry_endpoint_on, whole_package, ArtifactStream, Firewall,
    FirewallError, NpmReleaseAgePolicy, RegistryServer, ReleaseAgeSettings, UpstreamClient,
    UpstreamError, NPM_INSTALL_MEDIA_TYPE, REGISTRY_IDENTITY_DOMAIN,
};
use boxcop_engine::package_routing::{
    disable, enable, enable_for_port, managed_port, status, status_for_port, BLOCK, REGISTRY,
};
use boxcop_engine::package_runtime::PackageRuntime;
use boxcop_engine::package_scripts::{
    compute_domain_proof, compute_identity_proof, enable_routing, probe_control_socket,
    sandbox_available, set_engine_executable, verify_proxy_identity, ControlServer, ProxyIdentity,
    ScriptRuntime,
};
use boxcop_engine::package_service::{management_status_in, provision};
use boxcop_engine::security_events::firewall_events;
use chrono::{DateTime, TimeZone, Utc};
use ed25519_dalek::SigningKey;
use flate2::{write::GzEncoder, Compression};
use rand::{rngs::SysRng, TryRng};
use serde_json::{json, Value};
use sha2::{Digest, Sha512};
use std::collections::HashSet;
use std::fs;
use std::io::{BufReader, Cursor, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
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

fn random_test_bytes() -> [u8; 32] {
    hex::decode(random_hex(32))
        .expect("random_hex emits valid hex")
        .try_into()
        .expect("32 random bytes")
}

#[test]
fn registry_proxy_discovery_identity_routing_cli_and_restart() {
    assert_eq!(PackageRuntime::default().port, 0);

    // Distinct HMAC domain separates registry and containment proxy identity proofs.
    let shared_material = random_test_bytes();
    let challenge = random_hex(16);
    assert_ne!(
        compute_identity_proof(&shared_material, 18794, &challenge),
        compute_domain_proof(
            REGISTRY_IDENTITY_DOMAIN,
            &shared_material,
            18794,
            &challenge
        )
    );
    let dbg_id = format!(
        "{:?}",
        ProxyIdentity::from_parts_with_domain(18794, shared_material, REGISTRY_IDENTITY_DOMAIN)
    );
    assert!(dbg_id.contains("<redacted>"));
    assert!(dbg_id.contains(REGISTRY_IDENTITY_DOMAIN));
    assert!(!dbg_id.contains(&hex::encode(shared_material)[..8]));

    let root_guard = tempfile::Builder::new()
        .prefix("bc-rdisc-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(root_guard.path()).unwrap();
    let home = root.join("home");
    let data = root.join("data");
    let pkg_dir = data.join("package-protection");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&pkg_dir).unwrap();
    // Simulate a legacy 0755 package-protection directory; PackageRuntime must tighten to 0700.
    fs::set_permissions(&pkg_dir, fs::Permissions::from_mode(0o755)).unwrap();

    // Seed a legacy 8794 managed block (without `port` in npm-routing.json) and an unrelated line
    // to verify seamless migration and preservation of user edits + `created`/`added_newline`.
    let npmrc = home.join(".npmrc");
    fs::write(&npmrc, format!("fund=false\n{BLOCK}")).unwrap();
    fs::write(
        pkg_dir.join("npm-routing.json"),
        br#"{"added_newline":false,"created":false}"#,
    )
    .unwrap();
    assert!(enable_for_port(&home, &pkg_dir, 0).is_err());

    let signing = SigningKey::from_bytes(&random_test_bytes());
    let pub_b64 =
        base64::engine::general_purpose::STANDARD.encode(signing.verifying_key().as_bytes());
    let signed = sign(
        &build_payload(
            datadog_records(&json!({"evil-pkg": ["1.0.0"]}), "npm").unwrap(),
            1,
            json!({}),
            None,
        )
        .unwrap(),
        &signing,
    )
    .unwrap();
    provision(&pkg_dir, &signed, signing.verifying_key().to_bytes()).unwrap();
    let channel = json!({
        "schema": "boxcop.package-channel.v1",
        "url": "https://raw.githubusercontent.com/LIT-Protocol/boxcop/package-feed-v2/policy.json",
        "public_key": pub_b64,
        "minimum_sequence": 1,
    });

    let wait_idle = |rt: &Arc<PackageRuntime>| {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let st = rt.status(None);
            if st["busy"] == false {
                return st;
            }
            assert!(
                Instant::now() < deadline,
                "PackageRuntime stayed busy: {st}"
            );
            thread::sleep(Duration::from_millis(20));
        }
    };

    // Offline before start: discovery and --registry-url fail closed (exit 1).
    assert!(!verify_registry_endpoint(&pkg_dir));
    assert!(fetch_verified_status_with_port(&pkg_dir).is_none());
    let data_arg = data.to_string_lossy().into_owned();
    assert_eq!(
        registry_url_main(&["--data-dir".into(), data_arg.clone()]),
        1
    );
    assert_eq!(
        registry_url_main(&["--data-dir".into(), "relative".into()]),
        2
    );
    assert_eq!(registry_url_main(&["--format".into(), "bogus".into()]), 2);
    assert_eq!(
        registry_url_main(&[
            "--format".into(),
            "npm".into(),
            "--format".into(),
            "pypi".into(),
        ]),
        2
    );
    assert_eq!(registry_url_main(&["--unknown".into()]), 2);

    // Start PackageRuntime on ephemeral port 0 (auto-enabled via `status` because .npmrc is managed).
    let rt1 = Arc::new(
        PackageRuntime::new(
            Some(home.clone()),
            Some(pkg_dir.clone()),
            Some(Some(channel.clone())),
            0,
        )
        .with_refresh_hook(Arc::new(|_, _| {})),
    );
    let _ = rt1.command("status", None, None, None);
    let st1 = wait_idle(&rt1);
    assert_eq!(st1["active"], true, "{st1}");
    let port1 = rt1.server_port().expect("ephemeral port bound");
    assert_ne!(port1, 0);
    assert_eq!(
        fs::symlink_metadata(&pkg_dir).unwrap().permissions().mode() & 0o7777,
        0o700
    );

    // Legacy 8794 block migrated to port1, unrelated `fund=false` preserved, receipt records `port`.
    let npmrc_after_1 = fs::read_to_string(&npmrc).unwrap();
    assert!(npmrc_after_1.starts_with("fund=false\n"), "{npmrc_after_1}");
    assert_eq!(managed_port(&npmrc_after_1), Some(port1));
    if port1 != 8794 {
        assert!(!npmrc_after_1.contains(REGISTRY), "{npmrc_after_1}");
    }
    assert!(status(&home).unwrap().configured);
    assert!(status_for_port(&home, port1).unwrap().configured);
    assert!(
        !status_for_port(&home, port1.wrapping_add(1).max(1))
            .unwrap()
            .configured
    );
    let receipt1: Value =
        serde_json::from_slice(&fs::read(pkg_dir.join("npm-routing.json")).unwrap()).unwrap();
    assert_eq!(receipt1["port"], json!(port1));
    assert_eq!(receipt1["created"], false);
    assert_eq!(receipt1["added_newline"], false);

    // Discovery, identity verification, and authenticated management_status succeed.
    assert_eq!(discover_registry_port(&pkg_dir), Some(port1));
    assert!(verify_registry_endpoint_on(&pkg_dir, port1));
    assert!(!verify_registry_endpoint_on(&pkg_dir, 0));
    let (probed_port, proof1) = probe_control_socket(&pkg_dir, &challenge).unwrap();
    assert_eq!(probed_port, port1);
    assert!(verify_proxy_identity(port1, &challenge, &proof1));
    let (vport, vstatus) = fetch_verified_status_with_port(&pkg_dir).unwrap();
    assert_eq!(vport, port1);
    assert_eq!(vstatus["available"], true);
    let svc_st = management_status_in(Some(&home), &pkg_dir).unwrap();
    assert_eq!(svc_st["helper_available"], true, "{svc_st}");
    let ch_st = channel_management_status_in(&home, &pkg_dir, Some(Some(channel.clone())));
    assert_eq!(ch_st["helper_available"], true, "{ch_st}");

    // --registry-url binary prints the verified URL for every format and nothing else.
    let engine_bin = env!("CARGO_BIN_EXE_boxcop-engine");
    for (fmt, suffix) in [
        ("base", ""),
        ("npm", "/npm/"),
        ("pnpm", "/pnpm/"),
        ("pypi", "/pypi/simple/"),
    ] {
        let out = Command::new(engine_bin)
            .args(["--registry-url", "--data-dir", &data_arg, "--format", fmt])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{fmt}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&out.stdout),
            format!("http://127.0.0.1:{port1}{suffix}\n")
        );
    }

    // RegistryServer /_boxcop/identity rejects bad Host, Origin, Authorization, Cookie,
    // Proxy-Authorization, duplicate Content-Length, and invalid nonce.
    let raw_tcp = |port: u16, req: &str| -> u16 {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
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
    for bad in [
        format!("GET /_boxcop/identity HTTP/1.0\r\nHost: evil.example:{port1}\r\nX-BoxCop-Challenge: {challenge}\r\n\r\n"),
        format!("GET /_boxcop/identity HTTP/1.0\r\nHost: 127.0.0.1:{port1}\r\nOrigin: https://evil.example\r\nX-BoxCop-Challenge: {challenge}\r\n\r\n"),
        format!("GET /_boxcop/identity HTTP/1.0\r\nHost: 127.0.0.1:{port1}\r\nAuthorization: Bearer tok\r\nX-BoxCop-Challenge: {challenge}\r\n\r\n"),
        format!("GET /_boxcop/identity HTTP/1.0\r\nHost: 127.0.0.1:{port1}\r\nCookie: a=1\r\nX-BoxCop-Challenge: {challenge}\r\n\r\n"),
        format!("GET /_boxcop/identity HTTP/1.0\r\nHost: 127.0.0.1:{port1}\r\nProxy-Authorization: Basic Zm9vOmJhcg==\r\nX-BoxCop-Challenge: {challenge}\r\n\r\n"),
        format!("GET /_boxcop/identity HTTP/1.0\r\nHost: 127.0.0.1:{port1}\r\nContent-Length: 0\r\nContent-Length: 0\r\nX-BoxCop-Challenge: {challenge}\r\n\r\n"),
        format!("GET /_boxcop/identity HTTP/1.0\r\nHost: 127.0.0.1:{port1}\r\nX-BoxCop-Challenge: not-hex\r\n\r\n"),
    ] {
        assert_eq!(raw_tcp(port1, &bad), 400, "{bad}");
    }

    // Registry control socket rejects POST /run (script-only endpoint) and duplicate Content-Length on /status.
    let raw_ctrl = |req: &str| -> u16 {
        let mut s = UnixStream::connect(pkg_dir.join("control.sock")).unwrap();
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
    let run_body = format!("nonce={challenge}");
    assert_eq!(
        raw_ctrl(&format!(
            "POST /run HTTP/1.0\r\nHost: boxcop\r\nContent-Length: {}\r\n\r\n{run_body}",
            run_body.len()
        )),
        400
    );
    assert_eq!(
        raw_ctrl("GET /status HTTP/1.0\r\nHost: boxcop\r\n\r\n"),
        400
    );
    assert_eq!(
        raw_ctrl(&format!(
            "GET /status HTTP/1.0\r\nHost: boxcop\r\nX-BoxCop-Challenge: {challenge}\r\nX-BoxCop-Challenge: {challenge}\r\n\r\n"
        )),
        400
    );
    assert_eq!(
        raw_ctrl(&format!(
            "GET /status HTTP/1.0\r\nHost: boxcop\r\nX-BoxCop-Challenge: {challenge}\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n"
        )),
        400
    );

    // Overlapping PackageRuntime on the same package-protection directory fails without disturbing rt1.
    let rt_dup = Arc::new(
        PackageRuntime::new(
            Some(home.clone()),
            Some(pkg_dir.clone()),
            Some(Some(channel.clone())),
            0,
        )
        .with_refresh_hook(Arc::new(|_, _| {})),
    );
    let _ = rt_dup.command("enable", None, None, None);
    let dup_st = wait_idle(&rt_dup);
    assert_eq!(dup_st["active"], false, "{dup_st}");
    assert!(
        dup_st["summary"]
            .as_str()
            .unwrap_or("")
            .contains("Another instance"),
        "{dup_st}"
    );
    assert_eq!(discover_registry_port(&pkg_dir), Some(port1));
    // A rejected overlapping runtime must also be refused when asked to disable.
    let _ = rt_dup.command("disable", None, None, None);
    let dup_dis = wait_idle(&rt_dup);
    assert!(
        dup_dis["summary"]
            .as_str()
            .unwrap_or("")
            .contains("Another instance"),
        "{dup_dis}"
    );
    assert_eq!(fs::read_to_string(&npmrc).unwrap(), npmrc_after_1);
    assert!(pkg_dir.join("npm-routing.json").exists());
    assert_eq!(discover_registry_port(&pkg_dir), Some(port1));
    rt_dup.close();

    // Hold an accepted TCP connection across rt1.close() and confirm it is rejected after shutdown.
    let mut held = TcpStream::connect(("127.0.0.1", port1)).unwrap();
    let _ = held.set_read_timeout(Some(Duration::from_secs(2)));
    thread::sleep(Duration::from_millis(50));
    rt1.close();
    let _ = write!(
        held,
        "GET /_boxcop/identity HTTP/1.0\r\nHost: 127.0.0.1:{port1}\r\nX-BoxCop-Challenge: {challenge}\r\n\r\n"
    );
    let mut held_resp = String::new();
    let _ = held.read_to_string(&mut held_resp);
    assert!(!held_resp.starts_with("HTTP/1.0 200"), "{held_resp:?}");
    assert!(!pkg_dir.join("control.sock").exists());
    assert!(!verify_registry_endpoint(&pkg_dir));

    // Live decoy listener returning HTTP 200 with a forged /_boxcop/identity proof is rejected
    // by discovery, authenticated status, and the `--registry-url` CLI while running.
    let decoy = TcpListener::bind("127.0.0.1:0").unwrap();
    let decoy_port = decoy.local_addr().unwrap().port();
    decoy.set_nonblocking(true).unwrap();
    let decoy_stop = Arc::new(AtomicBool::new(false));
    let decoy_stop_t = decoy_stop.clone();
    let decoy_thread = thread::spawn(move || {
        while !decoy_stop_t.load(Ordering::Acquire) {
            match decoy.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf);
                    let forged = "c".repeat(64);
                    let _ = write!(
                        s,
                        "HTTP/1.0 200 OK\r\nX-BoxCop-Proof: {forged}\r\nContent-Length: 64\r\n\r\n{forged}"
                    );
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    let decoy_ctrl = ControlServer::start_registry(
        pkg_dir.join("control.sock"),
        ProxyIdentity::from_parts_with_domain(
            decoy_port,
            random_test_bytes(),
            REGISTRY_IDENTITY_DOMAIN,
        ),
        Arc::new(|| json!({"available": true, "stale": false})),
    )
    .unwrap();
    assert!(!verify_registry_endpoint(&pkg_dir));
    assert!(fetch_verified_status_with_port(&pkg_dir).is_none());
    let live_decoy_out = Command::new(engine_bin)
        .args(["--registry-url", "--data-dir", &data_arg])
        .output()
        .unwrap();
    assert_eq!(live_decoy_out.status.code(), Some(1));
    assert!(live_decoy_out.stdout.is_empty());
    let decoy_svc = management_status_in(Some(&home), &pkg_dir).unwrap();
    assert_eq!(decoy_svc["helper_available"], false);
    decoy_ctrl.shutdown();
    decoy_stop.store(true, Ordering::Release);
    decoy_thread.join().unwrap();

    // Offline (no control socket): CLI exits 1 with empty stdout and status is unavailable.
    let fake_out = Command::new(engine_bin)
        .args(["--registry-url", "--data-dir", &data_arg])
        .output()
        .unwrap();
    assert_eq!(fake_out.status.code(), Some(1));
    assert!(fake_out.stdout.is_empty());
    let down_svc = management_status_in(Some(&home), &pkg_dir).unwrap();
    assert_eq!(down_svc["helper_available"], false);

    // Sequential restart binds a new ephemeral port, rotates identity key, and updates ~/.npmrc.
    let rt2 = Arc::new(
        PackageRuntime::new(
            Some(home.clone()),
            Some(pkg_dir.clone()),
            Some(Some(channel.clone())),
            0,
        )
        .with_refresh_hook(Arc::new(|_, _| {})),
    );
    let _ = rt2.command("status", None, None, None);
    let st2 = wait_idle(&rt2);
    assert_eq!(st2["active"], true, "{st2}");
    let port2 = rt2.server_port().expect("restarted port");
    assert_eq!(discover_registry_port(&pkg_dir), Some(port2));
    assert!(!verify_proxy_identity(port2, &challenge, &proof1));
    let npmrc_after_2 = fs::read_to_string(&npmrc).unwrap();
    assert!(npmrc_after_2.starts_with("fund=false\n"), "{npmrc_after_2}");
    assert_eq!(managed_port(&npmrc_after_2), Some(port2));

    // Containment wrapper dynamically discovers port2 into REGISTRY_PORT and allows reaching it,
    // while denying an unrelated unverified port.
    if sandbox_available() {
        set_engine_executable(Path::new(engine_bin));
        let script_dir = data.join("script-protection");
        let pkg_work = root.join("proj/node_modules/demo-pkg");
        let tmp_base = root.join("tmp");
        fs::create_dir_all(&pkg_work).unwrap();
        fs::create_dir_all(&tmp_base).unwrap();
        let scripts = ScriptRuntime::new(
            Some(home.clone()),
            Some(script_dir),
            0,
            false,
            vec![80, 443],
            None,
            Some(Arc::new(|_| None)),
        );
        assert_eq!(scripts.command("enable", "", "")["active"], true);
        let unrelated = TcpListener::bind("127.0.0.1:0").unwrap();
        let unrelated_port = unrelated.local_addr().unwrap().port();
        let out = Command::new(&scripts.shell)
            .current_dir(&pkg_work)
            .args([
                "-c",
                &format!(
                    "printf 'NP=%s:%s:%s\\n' \"$NO_PROXY\" \"$no_proxy\" \"$npm_config_noproxy\"; \
                     printf 'OK='; /usr/bin/curl -q -fsS -m 2 --noproxy '*' http://127.0.0.1:{port2}/status 2>/dev/null || printf 'FAIL'; \
                     printf '\\nBAD='; /usr/bin/curl -q -fsS -m 1 --noproxy '*' http://127.0.0.1:{unrelated_port}/ 2>/dev/null || printf 'FAIL'; printf '\\n'"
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
        drop(unrelated);
        let body = String::from_utf8_lossy(&out.stdout);
        let expected_np = format!("NP=127.0.0.1:{port2}:127.0.0.1:{port2}:127.0.0.1:{port2}");
        assert!(body.contains(&expected_np), "{body}");
        assert!(
            body.contains("OK=") && body.contains("\"available\":true"),
            "{body}"
        );
        assert!(body.contains("BAD=FAIL"), "{body}");
        assert_eq!(scripts.command("disable", "", "")["active"], false);
        scripts.close();
    }

    // Closing rt2 leaves routing intact; a subsequent offline disable cleans it up.
    rt2.close();
    assert_eq!(
        managed_port(&fs::read_to_string(&npmrc).unwrap()),
        Some(port2)
    );
    let rt_offline = Arc::new(
        PackageRuntime::new(
            Some(home.clone()),
            Some(pkg_dir.clone()),
            Some(Some(channel.clone())),
            0,
        )
        .with_refresh_hook(Arc::new(|_, _| {})),
    );
    let _ = rt_offline.command("disable", None, None, None);
    let _ = wait_idle(&rt_offline);
    assert_eq!(fs::read_to_string(&npmrc).unwrap(), "fund=false\n");
    assert!(!pkg_dir.join("npm-routing.json").exists());
    assert!(!pkg_dir.join("control.sock").exists());
    rt_offline.close();

    // Edited managed block or overriding registry= is refused; created .npmrc is deleted on disable.
    let home2 = root.join("home2");
    let st_dir2 = root.join("st2");
    fs::create_dir_all(&home2).unwrap();
    enable_for_port(&home2, &st_dir2, 41234).unwrap();
    enable_for_port(&home2, &st_dir2, 45678).unwrap();
    assert_eq!(
        managed_port(&fs::read_to_string(home2.join(".npmrc")).unwrap()),
        Some(45678)
    );
    let mut tampered = fs::read_to_string(home2.join(".npmrc")).unwrap();
    tampered.push_str("registry=https://other.example/\n");
    fs::write(home2.join(".npmrc"), tampered).unwrap();
    assert!(enable_for_port(&home2, &st_dir2, 49999).is_err());
    // Restore untampered block and confirm disable removes the created .npmrc completely.
    let clean = "# BEGIN BOXCOP PACKAGE PROTECTION\nregistry=http://127.0.0.1:45678/npm/\n# END BOXCOP PACKAGE PROTECTION\n";
    fs::write(home2.join(".npmrc"), clean).unwrap();
    disable(&home2, &st_dir2).unwrap();
    assert!(!home2.join(".npmrc").exists());

    // Symlinked package-protection dir is rejected on enable.
    let sym_pkg = data.join("sym-pkg");
    symlink(&pkg_dir, &sym_pkg).unwrap();
    let rt_sym = Arc::new(
        PackageRuntime::new(Some(home), Some(sym_pkg), Some(Some(channel)), 0)
            .with_refresh_hook(Arc::new(|_, _| {})),
    );
    let _ = rt_sym.command("enable", None, None, None);
    let sym_st = wait_idle(&rt_sym);
    assert_eq!(sym_st["active"], false, "{sym_st}");
    rt_sym.close();
}

#[test]
fn registry_routing_hardening_and_cooperative_shutdown() {
    let root_guard = tempfile::Builder::new()
        .prefix("bc-rh-")
        .tempdir_in("/tmp")
        .unwrap();
    let root = fs::canonicalize(root_guard.path()).unwrap();

    // 1. Concurrent registry and script routing updates preserve both blocks and user settings.
    let home = root.join("home");
    let data = root.join("data");
    let pkg_state = data.join("package-protection");
    let script_state = data.join("script-protection");
    let shell = script_state.join("boxcop-script-shell");
    fs::create_dir_all(&home).unwrap();
    fs::write(home.join(".npmrc"), "fund=false\n").unwrap();
    let h1 = home.clone();
    let ps1 = pkg_state.clone();
    let t_reg = thread::spawn(move || {
        for p in 41000..41016 {
            enable_for_port(&h1, &ps1, p).unwrap();
        }
    });
    let h2 = home.clone();
    let ss2 = script_state.clone();
    let sh2 = shell.clone();
    let t_scr = thread::spawn(move || {
        for _ in 0..16 {
            enable_routing(&h2, &ss2, &sh2).unwrap();
        }
    });
    t_reg.join().unwrap();
    t_scr.join().unwrap();
    let combined = fs::read_to_string(home.join(".npmrc")).unwrap();
    assert!(combined.starts_with("fund=false\n"), "{combined}");
    assert_eq!(managed_port(&combined), Some(41015));
    assert!(
        combined.contains(&format!("script-shell={}", shell.display())),
        "{combined}"
    );

    // 2. Typed receipt validation, port mismatch, friendly manual-review errors, and migration checks.
    let home2 = root.join("home2");
    let st2 = root.join("st2");
    fs::create_dir_all(&home2).unwrap();
    enable_for_port(&home2, &st2, 42000).unwrap();
    let npmrc2 = home2.join(".npmrc");
    let receipt2 = st2.join("npm-routing.json");
    let valid_receipt = fs::read(&receipt2).unwrap();
    let valid_npmrc = fs::read(&npmrc2).unwrap();

    // Manually altered port in managed block (doesn't match receipt port 42000).
    fs::write(
        &npmrc2,
        "# BEGIN BOXCOP PACKAGE PROTECTION\nregistry=http://127.0.0.1:42999/npm/\n# END BOXCOP PACKAGE PROTECTION\n",
    )
    .unwrap();
    assert_eq!(
        enable_for_port(&home2, &st2, 43000).unwrap_err(),
        "Existing BoxCop routing needs manual review"
    );

    // Corrupt, wrong-shape, unknown-field, port=0, and symlinked receipts map to friendly message.
    fs::write(&npmrc2, &valid_npmrc).unwrap();
    for bad in [
        b"{not json".as_slice(),
        b"{}".as_slice(),
        br#"{"created":true}"#.as_slice(),
        br#"{"created":true,"added_newline":false,"extra":1}"#.as_slice(),
        br#"{"created":true,"added_newline":false,"port":0}"#.as_slice(),
    ] {
        fs::write(&receipt2, bad).unwrap();
        assert_eq!(
            enable_for_port(&home2, &st2, 43000).unwrap_err(),
            "Existing BoxCop routing needs manual review",
            "{}",
            String::from_utf8_lossy(bad)
        );
    }
    let sym_target = root.join("receipt-target.json");
    fs::write(&sym_target, &valid_receipt).unwrap();
    fs::remove_file(&receipt2).unwrap();
    symlink(&sym_target, &receipt2).unwrap();
    assert_eq!(
        enable_for_port(&home2, &st2, 43000).unwrap_err(),
        "Existing BoxCop routing needs manual review"
    );
    fs::remove_file(&receipt2).unwrap();
    fs::write(&receipt2, &valid_receipt).unwrap();

    // Unscoped credentials and replace-registry-host=always are rechecked during migration.
    for extra in [
        "_authToken=synthetic-secret\n",
        "replace-registry-host=always\n",
    ] {
        let mut with_extra = String::from_utf8(valid_npmrc.clone()).unwrap();
        with_extra.push_str(extra);
        fs::write(&npmrc2, with_extra).unwrap();
        assert!(enable_for_port(&home2, &st2, 43000).is_err(), "{extra}");
    }
    fs::write(&npmrc2, &valid_npmrc).unwrap();

    // Rollback receipt if writing .npmrc fails during migration (skip as root where chmod 0500 writes).
    if boxcop_engine::fs_util::current_uid() != 0 {
        fs::set_permissions(&home2, fs::Permissions::from_mode(0o500)).unwrap();
        let err = enable_for_port(&home2, &st2, 43000);
        fs::set_permissions(&home2, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(err.is_err());
        assert_eq!(fs::read(&receipt2).unwrap(), valid_receipt);
    }

    // 3. Symlinked package-protection dir with a recognized retired public.key is never mutated.
    let old_key = SigningKey::from_bytes(&random_test_bytes());
    let new_key = SigningKey::from_bytes(&random_test_bytes());
    let real_pkg = root.join("real-pkg");
    let sym_pkg = data.join("sym-retired-pkg");
    fs::create_dir_all(&real_pkg).unwrap();
    fs::set_permissions(&real_pkg, fs::Permissions::from_mode(0o700)).unwrap();
    let old_pub = old_key.verifying_key().to_bytes();
    fs::write(real_pkg.join("public.key"), old_pub).unwrap();
    let sentinel_policy = b"{\"sentinel\":true}";
    fs::write(real_pkg.join("policy.json"), sentinel_policy).unwrap();
    symlink(&real_pkg, &sym_pkg).unwrap();
    let rot_channel = json!({
        "schema": "boxcop.package-channel.v1",
        "url": "https://raw.githubusercontent.com/LIT-Protocol/boxcop/package-feed-v2/policy.json",
        "public_key": base64::engine::general_purpose::STANDARD.encode(new_key.verifying_key().as_bytes()),
        "retired_public_keys": [base64::engine::general_purpose::STANDARD.encode(old_pub)],
        "minimum_sequence": 1,
    });
    let rt_rot = Arc::new(
        PackageRuntime::new(Some(home2), Some(sym_pkg), Some(Some(rot_channel)), 0)
            .with_refresh_hook(Arc::new(|_, _| {})),
    );
    let _ = rt_rot.command("enable", None, None, None);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let st = rt_rot.status(None);
        if st["busy"] == false {
            assert_eq!(st["active"], false, "{st}");
            break;
        }
        assert!(Instant::now() < deadline);
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(fs::read(real_pkg.join("public.key")).unwrap(), old_pub);
    assert_eq!(
        fs::read(real_pkg.join("policy.json")).unwrap(),
        sentinel_policy
    );
    rt_rot.close();

    // 4. Cooperative shutdown skips sending 200 after a blocking upstream metadata fetch completes.
    struct BlockingUpstream {
        state: Arc<(Mutex<(bool, bool)>, std::sync::Condvar)>,
    }
    impl UpstreamClient for BlockingUpstream {
        fn metadata(&self, _u: &str, _c: bool) -> Result<Value, UpstreamError> {
            let (lock, cv) = &*self.state;
            let mut g = lock.lock().unwrap();
            g.0 = true;
            cv.notify_all();
            while !g.1 {
                g = cv.wait(g).unwrap();
            }
            Ok(json!({
                "name": "slow-pkg",
                "versions": {
                    "1.0.0": {
                        "name": "slow-pkg",
                        "version": "1.0.0",
                        "dist": { "tarball": "https://registry.npmjs.org/slow-pkg/-/slow-pkg-1.0.0.tgz" }
                    }
                },
                "dist-tags": { "latest": "1.0.0" }
            }))
        }
        fn stream_artifact(&self, _m: &str, _u: &str) -> Result<ArtifactStream, UpstreamError> {
            Err(UpstreamError::Status(404))
        }
    }
    let gate = Arc::new((Mutex::new((false, false)), std::sync::Condvar::new()));
    let store_path = root.join("coop-policy.json");
    let signed = sign(&payload(vec![], 1), &new_key).unwrap();
    let mut store =
        PolicyStore::open(&store_path, new_key.verifying_key().to_bytes().to_vec()).unwrap();
    store.install(&signed).unwrap();
    let fw = Arc::new(Firewall::new(
        Arc::new(RwLock::new(store)),
        hex::decode(random_hex(32)).unwrap(),
        Some(Arc::new(BlockingUpstream {
            state: gate.clone(),
        })),
        None,
        None,
    ));
    let srv = RegistryServer::start(fw, 0).unwrap();
    let port = srv.port;
    let client = thread::spawn(move || {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
        write!(
            s,
            "GET /npm/slow-pkg HTTP/1.0\r\nHost: 127.0.0.1:{port}\r\n\r\n"
        )
        .unwrap();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        resp
    });
    {
        let (lock, cv) = &*gate;
        let mut g = lock.lock().unwrap();
        let wait_deadline = Instant::now() + Duration::from_secs(3);
        while !g.0 {
            let (ng, res) = cv
                .wait_timeout(g, wait_deadline.saturating_duration_since(Instant::now()))
                .unwrap();
            g = ng;
            assert!(!res.timed_out(), "upstream metadata was never entered");
        }
    }
    srv.shutdown();
    {
        let (lock, cv) = &*gate;
        let mut g = lock.lock().unwrap();
        g.1 = true;
        cv.notify_all();
    }
    let resp = client.join().unwrap();
    assert!(!resp.starts_with("HTTP/1.0 200"), "{resp:?}");
}
