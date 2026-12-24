//! Exercise the installed engine boundary, using only inert files and a
//! throwaway channel. No network request or real user's skill is needed.
use base64::{engine::general_purpose::STANDARD, Engine as _};
use chrono::Utc;
use ed25519_dalek::{Signer, SigningKey};
use rand::{rngs::SysRng, TryRng};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{fs, process::Command};

#[test]
fn only_a_pinned_signature_can_promote_a_local_file_to_automatic_quarantine() {
    let lab = tempfile::tempdir().unwrap();
    let root = lab.path().canonicalize().unwrap();
    let binary = root.join("boxcop-engine");
    fs::copy(env!("CARGO_BIN_EXE_boxcop-engine"), &binary).unwrap();
    let home = root.join("home");
    let data = home.join("data");
    let skill = home.join(".agents/skills/sample");
    let helper = skill.join("scripts/check.js");
    fs::create_dir_all(helper.parent().unwrap()).unwrap();
    fs::write(skill.join("SKILL.md"), "Ordinary skill").unwrap();
    let inert = b"// inert marker for the process-level skill fixture";
    fs::write(&helper, inert).unwrap();

    let mut seed = [0u8; 32];
    SysRng.try_fill_bytes(&mut seed).unwrap();
    let key = SigningKey::from_bytes(&seed);
    let channel = json!({
        "schema": "boxcop.package-channel.v1", "url": "https://feed.invalid/policy.json",
        "public_key": STANDARD.encode(key.verifying_key().to_bytes()), "minimum_sequence": 1,
    });
    fs::write(root.join("channel.json"), channel.to_string()).unwrap();
    let command = |action: &str, args: &[&str], success: bool| -> Value {
        let result = Command::new(&binary)
            .env_clear()
            .env("HOME", &home)
            .args(["--skill-protection", action, "--data-dir"])
            .arg(&data)
            .args(args)
            .output()
            .unwrap();
        assert_eq!(
            result.status.success(),
            success,
            "{action}: {:?}",
            result.stderr
        );
        assert!(!String::from_utf8_lossy(&result.stdout).contains("inert marker"));
        serde_json::from_slice(&result.stdout).unwrap()
    };
    let invoke = |action: &str| command(action, &[], true);
    let first = invoke("protect");
    assert_eq!(first["checked"], 1);
    assert_eq!(first["feed_published_at"], 0);
    assert_eq!(first["quarantined"], json!([]));

    let revision = first["feed_revision"].as_u64().unwrap() + 1;
    let payload = serde_json::to_vec(&json!({
        "issued_at": Utc::now().timestamp(),
        "rules": {"revision": revision, "sha256": [hex::encode(Sha256::digest(inert))], "hosts": [], "github": []}
    })).unwrap();
    let message = [b"boxcop.skill-policy.v1\0".as_slice(), &payload].concat();
    let mut envelope =
        json!({"payload": STANDARD.encode(&payload), "signature": STANDARD.encode([0u8; 64])});
    let cache = data.join("skill-protection/skills.json");
    fs::write(&cache, envelope.to_string()).unwrap();
    assert_eq!(invoke("protect")["quarantined"], json!([]));
    assert!(helper.exists());

    envelope["signature"] = json!(STANDARD.encode(key.sign(&message).to_bytes()));
    fs::write(&cache, envelope.to_string()).unwrap();
    let scan = invoke("scan");
    assert_eq!(scan["feed_revision"], revision);
    assert_eq!(scan["findings"][0]["confirmed"], true);
    assert!(helper.exists());
    let report = invoke("protect");
    assert!(!skill.exists());
    let held = invoke("held");
    assert_eq!(held["quarantined"], report["quarantined"]);
    let id = held["quarantined"][0]["id"].as_str().unwrap();
    assert_eq!(
        command("restore", &[id], false),
        json!({"restored":false, "reason":"confirmed"})
    );
    let stray = data
        .join("skill-protection/quarantine")
        .join(id)
        .join("extra");
    fs::write(&stray, "changed after quarantine").unwrap();
    assert_eq!(
        command("restore", &[id, "--allow-confirmed"], false),
        json!({"restored":false, "reason":"changed"})
    );
    assert!(!skill.exists());
    fs::remove_file(stray).unwrap();
    assert_eq!(
        command("restore", &[id, "--allow-confirmed"], true)["restored"],
        true
    );
    assert_eq!(fs::read(helper).unwrap(), inert);
    assert_eq!(invoke("held")["quarantined"], json!([]));
}
