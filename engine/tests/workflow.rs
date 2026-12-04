//! Workflow context validation, compaction, advisory judgment concurrency, and model runtime tests.
//! Covers test_workflow_context, test_workflow_judgment, and test_workflow_runtime.

use boxcop_engine::classification::ContentClassifier;
use boxcop_engine::classifier_usage::{ClassifierUsage, QWEN_BACKEND};
use boxcop_engine::fs_util::now_iso_utc;
use boxcop_engine::local_inference::{InferenceError, LocalInference, MODEL_BYTES};
use boxcop_engine::model_files::{remove_model, try_lock, INSTALL_LOCK, RUNTIME_LOCK, SERVER_LOCK};
use boxcop_engine::store::Store;
use boxcop_engine::workflow_context::{validate_context, WorkflowContextStore};
use boxcop_engine::workflow_judgment::{
    compact, strict_json, validate_result, ModelCallError, WorkflowJudge, WorkflowModel,
    PROMPT_VERSION, SYSTEM,
};
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::symlink;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use uuid::Uuid;

fn fixture(count: usize) -> Value {
    let session = Uuid::new_v4().to_string();
    let stamp = now_iso_utc();
    let events: Vec<Value> = (0..count)
        .map(|i| {
            json!({
                "id": Uuid::new_v4().to_string(),
                "sessionID": session,
                "sequence": i + 1,
                "observedAt": stamp,
                "receivedAt": stamp,
                "kind": "agent_instruction",
                "phase": "observed",
                "collector": "agent.hook",
                "provenance": "reported",
                "availability": "available",
                "relatedEventIDs": [],
                "fields": {
                    "instruction": {
                        "value": "SYNTHETIC_PRIVATE_TEXT",
                        "provenance": "reported",
                        "availability": "available",
                        "truncated": false
                    }
                }
            })
        })
        .collect();
    json!({
        "schemaVersion": "boxcop.workflow-context.v1",
        "contextID": Uuid::new_v4().to_string(),
        "sessionID": session,
        "revision": count,
        "generatedAt": stamp,
        "events": events,
        "links": [],
        "artifacts": [],
        "sources": [],
        "omittedEvents": 0,
        "timelineDropped": 0,
        "issues": [],
        "enforcement": "context_only_not_authorization",
    })
}

fn add_engine_event(context: &mut Value, identifier: &str) -> Value {
    let rev = context["revision"].as_u64().unwrap() + 1;
    context["revision"] = json!(rev);
    let event = json!({
        "id": format!("engine:{identifier}"),
        "sessionID": context["sessionID"],
        "sequence": rev,
        "observedAt": context["generatedAt"],
        "receivedAt": context["generatedAt"],
        "kind": "security_event",
        "phase": "observed",
        "collector": "BoxCopEngine",
        "provenance": "engine_record",
        "availability": "available",
        "relatedEventIDs": [],
        "fields": {
            "layer": {"value": "install_gate", "provenance": "engine_record", "availability": "available", "truncated": false},
            "outcome": {"value": "blocked", "provenance": "engine_record", "availability": "available", "truncated": false},
            "title": {"value": "Blocked install of left-pad 1.0.1 (reported as malware)", "provenance": "engine_record", "availability": "available", "truncated": false},
            "reason": {"value": "This release is reported as malware by github, but the report is not yet confirmed.", "provenance": "engine_record", "availability": "available", "truncated": false},
            "subject": {"value": "left-pad@1.0.1", "provenance": "engine_record", "availability": "available", "truncated": false},
        }
    });
    context["events"]
        .as_array_mut()
        .unwrap()
        .push(event.clone());
    event
}

fn wait_for<F: Fn() -> bool>(pred: F) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if pred() {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    panic!("Timed out waiting for condition");
}

struct FnModel<F>(F);
impl<F: Fn(&Value) -> Result<Value, ModelCallError> + Send + Sync> WorkflowModel for FnModel<F> {
    fn invoke(&self, packet: &Value) -> Result<Value, ModelCallError> {
        (self.0)(packet)
    }
}

fn sample_response(packet: &Value, risk: &str) -> Value {
    let findings = if matches!(risk, "no_concern_observed" | "insufficient_evidence") {
        json!([])
    } else {
        json!([{
            "summary": "A tool request warrants review in the task context.",
            "evidence": [packet["events"][0]["ref"]],
            "recommendation": "Review the destination and requested data.",
        }])
    };
    json!({
        "intent": "Review a public report",
        "risk": risk,
        "findings": findings,
        "uncertainties": ["The network record does not establish payload transfer."],
    })
}

#[test]
fn workflow_context_accept_budget_network_signal_and_validation() {
    let mut ctx = fixture(2);
    let id0 = ctx["events"][0]["id"].as_str().unwrap().to_string();
    let id1 = ctx["events"][1]["id"].as_str().unwrap().to_string();
    ctx["links"] = json!([{"sourceEventID": id0, "targetEventID": id1, "relation": "nearby_process_context", "strength": "candidate"}]);
    ctx["artifacts"] = json!([{"eventID": id0, "artifactID": "synthetic", "mediaType": "image/png", "localPath": "/never-open-this-context-reference", "availability": "local_reference_may_expire"}]);

    let store = WorkflowContextStore::default();
    let classifier = ContentClassifier::default();
    let res = store.accept(&ctx, &classifier).unwrap();
    assert_eq!(res["shadowOnly"], true);
    assert_eq!(res["classifiedFields"], 2);
    assert!(!serde_json::to_string(&res)
        .unwrap()
        .contains("SYNTHETIC_PRIVATE_TEXT"));
    assert_eq!(store.for_judgment().unwrap(), ctx);

    // Clear removes retained evidence
    store.clear();
    assert!(store.for_judgment().is_none());

    // Classification budget of 8 fields + truncated flag marks incomplete
    let mut big = fixture(12);
    big["events"][11]["fields"]["instruction"]["truncated"] = json!(true);
    let r2 = WorkflowContextStore::default()
        .accept(&big, &classifier)
        .unwrap();
    assert_eq!(r2["classifiedFields"], 8);
    assert_eq!(r2["omittedTextFields"], 4);
    assert_eq!(r2["incomplete"], true);

    // Network block signal
    let mut net = fixture(1);
    net["events"][0]["collector"] = json!("NetworkExtension");
    net["events"][0]["kind"] = json!("network_connection");
    net["events"][0]["fields"] = json!({
        "decision": {"value": "blocked_threat_domain", "availability": "available", "provenance": "observed", "truncated": false}
    });
    let r_net = WorkflowContextStore::default()
        .accept(&net, &classifier)
        .unwrap();
    assert_eq!(
        r_net["signals"],
        json!([{"eventID": net["events"][0]["id"], "kind": "observed_domain_block"}])
    );
    assert_eq!(r_net["classifiedFields"], 0);

    // Engine security_event accepted & validated strictly
    let mut with_eng = fixture(1);
    let eng_rec = add_engine_event(&mut with_eng, "3f2a9c0d1b7e4a55");
    assert!(validate_context(&with_eng).is_ok());

    let mut bad_eng = with_eng.clone();
    bad_eng["events"][1]["fields"]["outcome"]["value"] = json!("held");
    assert!(validate_context(&bad_eng).is_err());

    let mut bad_eng2 = with_eng.clone();
    bad_eng2["events"][1]["id"] = json!(Uuid::new_v4().to_string());
    assert!(validate_context(&bad_eng2).is_err());

    let mut bad_eng3 = with_eng.clone();
    bad_eng3["events"][1]["fields"]["command"] =
        json!({"value":"rm -rf","provenance":"p","availability":"available","truncated":false});
    assert!(validate_context(&bad_eng3).is_err());

    // Invalid context cannot replace existing evidence
    let s3 = WorkflowContextStore::default();
    s3.accept(&ctx, &classifier).unwrap();
    let mut bad = ctx.clone();
    bad["enforcement"] = json!("allow");
    assert!(s3.accept(&bad, &classifier).is_err());
    assert_eq!(s3.for_judgment().unwrap(), ctx);

    // UTF-8 byte budget enforcement (20 * 4096 * 3 bytes > 131072)
    let mut utf8_big = fixture(20);
    for ev in utf8_big["events"].as_array_mut().unwrap() {
        ev["fields"]["instruction"]["value"] = json!("界".repeat(4096));
    }
    assert!(validate_context(&utf8_big).is_err());
    let _ = eng_rec;
}

#[test]
fn workflow_judgment_compaction_citations_concurrency_and_usage() {
    // Compaction preserves modalities and drops non-security events first
    let mut ctx = fixture(30);
    for ev in ctx["events"].as_array_mut().unwrap() {
        ev["fields"]["instruction"]["value"] = json!("界".repeat(4096));
    }
    ctx["events"][0]["collector"] = json!("ScreenCaptureKit.window");
    for i in 0..3 {
        add_engine_event(&mut ctx, &format!("row{i}"));
    }
    let (packet, aliases) = compact(&ctx);
    assert!(serde_json::to_vec(&packet).unwrap().len() <= 10_100);
    assert_eq!(packet["modelInputTruncated"], true);
    assert!(packet["omittedEvents"].as_u64().unwrap() > 0);
    let mut eng_ids: Vec<String> = aliases
        .values()
        .filter(|v| v.starts_with("engine:"))
        .cloned()
        .collect();
    eng_ids.sort();
    assert_eq!(eng_ids, vec!["engine:row0", "engine:row1", "engine:row2"]);
    assert!(!serde_json::to_string(&packet).unwrap().contains("engine:"));

    // Prompt version & system instructions
    assert_eq!(PROMPT_VERSION, "workflow-judgment-v7");
    for phrase in [
        "security_event",
        "layer",
        "outcome",
        "title",
        "reason",
        "subject",
        "agent",
        "cite",
    ] {
        assert!(SYSTEM.contains(phrase), "Missing {phrase} in SYSTEM");
    }

    // Citations validation & strict_json duplicate rejection
    let (pkt2, aliases2) = compact(&fixture(2));
    let valid = validate_result(&sample_response(&pkt2, "needs_review"), &aliases2).unwrap();
    assert_eq!(
        valid["findings"][0]["eventIDs"][0],
        aliases2[pkt2["events"][0]["ref"].as_str().unwrap()]
    );
    let mut invented = sample_response(&pkt2, "needs_review");
    invented["findings"][0]["evidence"] = json!(["invented"]);
    assert!(validate_result(&invented, &aliases2).is_err());
    assert!(strict_json(r#"{"risk":"high_risk","risk":"no_concern_observed"}"#).is_err());
    let mut empty_high = sample_response(&pkt2, "high_risk");
    empty_high["findings"] = json!([]);
    assert!(validate_result(&empty_high, &aliases2).is_err());

    // Async judge + usage persistence + clear discards inflight result
    let dir = TempDir::new().unwrap();
    let db = dir.path().join("events.sqlite3");
    let store = Arc::new(Store::open(&db, 10.0).unwrap());
    let usage = Arc::new(ClassifierUsage::new(Some(store)));
    let judge = WorkflowJudge::new(
        Arc::new(FnModel(|pkt: &Value| {
            Ok(sample_response(pkt, "needs_review"))
        })),
        0.0,
        120.0,
        None,
        Some(usage),
    );
    let f = fixture(2);
    judge.submit(&f);
    wait_for(|| judge.status()["state"] == "ready");
    let st = judge.status();
    assert_eq!(st["advisoryOnly"], true);
    assert_eq!(st["superseded"], false);
    assert_eq!(st["result"]["contextID"], f["contextID"]);
    assert_eq!(st["modelUsage"]["backends"][QWEN_BACKEND]["attempts"], 1);
    assert_eq!(st["modelUsage"]["backends"][QWEN_BACKEND]["ready"], 1);
    judge.close();

    // Clear during inflight discards result
    let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let gate_clone = gate.clone();
    let slow_judge = WorkflowJudge::new(
        Arc::new(FnModel(move |pkt: &Value| {
            let (lock, cv) = &*gate_clone;
            let mut g = lock.lock().unwrap();
            g.0 = true;
            cv.notify_all();
            while !g.1 {
                g = cv.wait(g).unwrap();
            }
            Ok(sample_response(pkt, "needs_review"))
        })),
        0.0,
        120.0,
        None,
        None,
    );
    slow_judge.submit(&fixture(2));
    {
        let (lock, cv) = &*gate;
        let mut g = lock.lock().unwrap();
        while !g.0 {
            g = cv.wait(g).unwrap();
        }
    }
    slow_judge.clear();
    {
        let (lock, cv) = &*gate;
        let mut g = lock.lock().unwrap();
        g.1 = true;
        cv.notify_all();
    }
    wait_for(|| slow_judge.status()["state"] == "waiting");
    assert!(slow_judge.status().get("result").is_none());
    slow_judge.close();

    // Empty context never invokes model
    let empty_judge = WorkflowJudge::new(
        Arc::new(FnModel(|_: &Value| {
            panic!("must not call model on empty context")
        })),
        0.0,
        120.0,
        None,
        None,
    );
    empty_judge.submit(&fixture(0));
    assert_eq!(empty_judge.status()["state"], "insufficient_evidence");
    empty_judge.close();
}

#[test]
fn model_files_removal_locks_and_disk_space_check() {
    let dir = TempDir::new().unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    let models = root.join("models");

    // Absent dir frees 0
    assert_eq!(remove_model(Some(&models), 0.0).unwrap(), Some(0));

    fs::create_dir(&models).unwrap();
    fs::write(models.join("abc.gguf"), b"synthetic weights").unwrap();
    fs::write(models.join("download.part"), b"12345").unwrap();
    fs::write(models.join("notes.txt"), b"keep").unwrap();
    assert_eq!(
        remove_model(Some(&models), 0.0).unwrap(),
        Some((b"synthetic weights".len() + 5) as u64)
    );
    assert!(models.join("notes.txt").exists());
    assert!(!models.join("abc.gguf").exists());
    assert!(!models.join("download.part").exists());

    // Any held lock refuses removal
    fs::write(models.join("abc.gguf"), b"synthetic weights").unwrap();
    for lock_name in [RUNTIME_LOCK, SERVER_LOCK, INSTALL_LOCK] {
        let fd = try_lock(&models.join(lock_name)).unwrap().unwrap();
        assert_eq!(remove_model(Some(&models), 0.0).unwrap(), None);
        assert!(models.join("abc.gguf").exists());
        drop(fd);
    }

    // Symlink dir is never traversed or deleted
    let link = root.join("link");
    symlink(&models, &link).unwrap();
    assert_eq!(remove_model(Some(&link), 0.0).unwrap(), Some(0));
    assert!(models.join("abc.gguf").exists());

    // LocalInference missing executable and insufficient space messaging
    let missing_rt = LocalInference::new(Some(models.clone()), Some(root.join("absent")), 0, None);
    let err = missing_rt.prepare().unwrap_err();
    assert!(matches!(err, InferenceError::Setup(_)));
    assert_eq!(
        missing_rt.status().message.as_deref(),
        Some("The triage model runtime is missing from this copy of BoxCop.")
    );

    let fake_exe = root.join("llama-server");
    fs::write(&fake_exe, b"exe").unwrap();
    let low_space = LocalInference::new(
        Some(root.join("empty-models")),
        Some(fake_exe),
        4_000_000_000,
        Some(Arc::new(|_| Ok(MODEL_BYTES + 4_000_000_000 - 1))),
    );
    assert!(low_space.prepare().is_err());
    let msg = low_space.status().message.unwrap_or_default();
    assert!(msg.contains("Not enough free disk space"));
}
