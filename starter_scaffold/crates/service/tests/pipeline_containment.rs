//! End-to-end pipeline coverage: ransomware fast-path, allowlist, Tier 1
//! recommendation, quarantine restore, and firewall unblock over IPC.
//!
//! These tests use the recording process/firewall backends and therefore run
//! on Linux CI. Windows acceptance still needs a real 10/11 host.

#![cfg(not(windows))]

use chrono::{TimeZone, Utc};
use common::{
    ContainmentAction, ContainmentLedgerStatus, EventType, IntegrityLevel, IpcRequest, IpcResponse,
    ProcessInfo, TelemetryEvent,
};
use containment::{MockProcess, ProcessController};
use service::ipc::handle_request;
use service::pipeline::{
    block_outbound_ip, process_event, process_event_with, quarantine_file, PipelineObservation,
};
use service::ServiceRuntime;
use std::fs;
use uuid::Uuid;

fn temp_vault() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("403-e2e-{}", Uuid::new_v4().simple()))
}

fn event(pid: u32, name: &str, path: &str, signed: bool) -> TelemetryEvent {
    TelemetryEvent {
        event_id: Uuid::new_v4(),
        timestamp_utc: Utc.with_ymd_and_hms(2026, 12, 19, 5, 0, 0).unwrap(),
        event_type: EventType::FileWriteBurst,
        process: ProcessInfo {
            pid,
            ppid: 1000,
            image_name: name.into(),
            image_path: path.into(),
            command_line: Some(name.into()),
            sha256: Some("e".repeat(64)),
            is_signed: signed,
            signer_name: None,
            integrity_level: Some(IntegrityLevel::Medium),
            lineage: vec!["explorer.exe".into(), name.into()],
        },
        metrics_window_60s: None,
        network_detail: None,
        script_detail: None,
    }
}

fn obs(mutations: u32, entropy: f32, at: chrono::DateTime<Utc>) -> PipelineObservation {
    PipelineObservation {
        parent_image_name: None,
        mutation_count_3s: mutations,
        avg_entropy_3s: entropy,
        opened_lsass_handle: false,
        now: at,
    }
}

#[cfg(not(windows))]
#[test]
fn ransomware_fast_path_suspend_ledger_and_ipc_resume() {
    let vault = temp_vault();
    let mut runtime = ServiceRuntime::open_in_memory(&vault).unwrap();
    runtime
        .store
        .ensure_learning_mode_started(Utc::now())
        .unwrap();
    runtime.engine.process_mut().insert(MockProcess {
        pid: 4242,
        parent_pid: 1000,
        image_name: "locker.exe".into(),
        image_path: r"C:\Users\Public\locker.exe".into(),
    });
    let sample = event(4242, "locker.exe", r"C:\Users\Public\locker.exe", false);
    let outcome = process_event(&mut runtime, &sample, obs(64, 7.5, sample.timestamp_utc)).unwrap();
    assert!(outcome.decision.learning_mode);
    assert!(outcome.decision.fast_path_override);
    assert!(runtime.engine.process().is_suspended(4242));
    let action_id = outcome.containment.unwrap().action_id;

    match handle_request(
        &mut runtime,
        IpcRequest::ListContainmentActions { limit: 5 },
    ) {
        IpcResponse::ContainmentActions { actions } => {
            assert_eq!(actions.len(), 1);
            assert_eq!(actions[0].action_id, action_id);
        }
        other => panic!("unexpected {other:?}"),
    }

    match handle_request(&mut runtime, IpcRequest::ResumeProcess { action_id }) {
        IpcResponse::ContainmentRolledBack { action } => {
            assert_eq!(action.status, ContainmentLedgerStatus::RolledBack);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(!runtime.engine.process().is_suspended(4242));
    let _ = fs::remove_dir_all(vault);
}

#[cfg(not(windows))]
#[test]
fn protected_os_allowlist_blocks_containment() {
    let vault = temp_vault();
    let mut runtime = ServiceRuntime::open_in_memory(&vault).unwrap();
    runtime.engine.process_mut().insert(MockProcess {
        pid: 600,
        parent_pid: 4,
        image_name: "lsass.exe".into(),
        image_path: r"C:\Windows\System32\lsass.exe".into(),
    });
    let sample = event(600, "lsass.exe", r"C:\Windows\System32\lsass.exe", true);
    let outcome = process_event(&mut runtime, &sample, obs(80, 7.9, sample.timestamp_utc)).unwrap();
    assert_eq!(outcome.decision.action, ContainmentAction::LogOnly);
    assert!(outcome.containment.is_none());
    assert!(outcome.containment_blocked.is_some());
    assert!(!runtime.engine.process().is_suspended(600));
    let _ = fs::remove_dir_all(vault);
}

struct FixedScorer(f32);

impl inference::RiskScorer for FixedScorer {
    fn score(
        &mut self,
        _features: &[f32; common::TIER1_FEATURE_COUNT],
    ) -> Result<f32, inference::tier1_onnx::ScorerError> {
        Ok(self.0)
    }
}

#[cfg(not(windows))]
#[test]
fn high_tier1_score_flags_tier2_recommended() {
    let vault = temp_vault();
    let mut runtime = ServiceRuntime::open_in_memory(&vault).unwrap();
    let sample = event(700, "dropper.exe", r"C:\Users\Public\dropper.exe", false);
    let mut scorer = FixedScorer(0.91);
    let outcome = process_event_with(
        &runtime.store,
        &mut scorer,
        &mut runtime.engine,
        &sample,
        obs(0, 0.0, sample.timestamp_utc),
    )
    .unwrap();
    assert!(outcome.tier2_recommended);
    assert!(outcome.risk_score >= 0.65);
    let _ = fs::remove_dir_all(vault);
}

#[cfg(not(windows))]
#[test]
fn quarantine_persists_vault_and_ipc_restore_verifies_bytes() {
    let vault = temp_vault();
    let mut runtime = ServiceRuntime::open_in_memory(&vault).unwrap();
    runtime.engine.process_mut().insert(MockProcess {
        pid: 8080,
        parent_pid: 1000,
        image_name: "dropper.exe".into(),
        image_path: r"C:\Users\Public\dropper.exe".into(),
    });
    let source = vault
        .parent()
        .unwrap()
        .join(format!("403-e2e-src-{}.bin", Uuid::new_v4().simple()));
    fs::write(&source, b"intact-bytes").unwrap();
    let record = quarantine_file(
        &mut runtime,
        "evt-restore",
        8080,
        "dropper.exe",
        r"C:\Users\Public\dropper.exe",
        source.to_str().unwrap(),
        Utc::now(),
    )
    .unwrap();
    assert!(!source.exists());
    assert!(runtime.store.list_quarantine().unwrap()[0].sha256.len() == 64);

    match handle_request(
        &mut runtime,
        IpcRequest::RestoreQuarantine {
            action_id: record.action_id,
        },
    ) {
        IpcResponse::ContainmentRolledBack { action } => {
            assert_eq!(action.status, ContainmentLedgerStatus::RolledBack);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(fs::read(&source).unwrap(), b"intact-bytes");
    let _ = fs::remove_file(&source);
    let _ = fs::remove_dir_all(vault);
}

#[cfg(not(windows))]
#[test]
fn firewall_block_persists_rule_and_ipc_unblock() {
    let vault = temp_vault();
    let mut runtime = ServiceRuntime::open_in_memory(&vault).unwrap();
    let record = block_outbound_ip(
        &mut runtime,
        "evt-block",
        9090,
        "beacon.exe",
        r"C:\Users\Public\beacon.exe",
        "198.51.100.20",
        Utc::now(),
    )
    .unwrap();
    let rule = record.firewall_rule.clone().unwrap();
    assert!(rule.starts_with("403-Block-9090"));
    assert!(runtime.engine.firewall().rules.contains_key(&rule));

    match handle_request(
        &mut runtime,
        IpcRequest::RemoveFirewallRule {
            action_id: record.action_id,
        },
    ) {
        IpcResponse::ContainmentRolledBack { action } => {
            assert_eq!(action.firewall_rule.as_deref(), Some(rule.as_str()));
            assert_eq!(action.status, ContainmentLedgerStatus::RolledBack);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(!runtime.engine.firewall().rules.contains_key(&rule));
    let _ = fs::remove_dir_all(vault);
}

/// Persist the actual result, then read it through the same framed ListAlerts
/// response used by desktop-core after a restart on the heuristic backend.
fn verify_recorded_score(scorer: inference::Tier1Scorer, source: common::ipc::ScoreSource) {
    let root = temp_vault();
    fs::create_dir_all(&root).unwrap();
    let db = root.join("synthetic.db");
    let vault = root.join("vault");
    let sample = event(4343, "fixture.exe", r"C:\Users\Public\fixture.exe", false);
    let (id, score) = {
        let mut runtime = ServiceRuntime::open_in_memory(&vault).unwrap();
        runtime.store = service::BaselineStore::open(&db).unwrap();
        runtime.scorer = scorer;
        let outcome =
            process_event(&mut runtime, &sample, obs(0, 0.0, sample.timestamp_utc)).unwrap();
        assert!(!outcome.scoring_failed);
        assert!(outcome.decision.learning_mode);
        assert!(outcome.containment.is_none());
        assert_eq!(outcome.alert_ids.len(), 1);
        let IpcResponse::Alerts { alerts } =
            handle_request(&mut runtime, IpcRequest::ListAlerts { limit: 10 })
        else {
            panic!("expected alerts")
        };
        assert_eq!(alerts[0].lineage, sample.process.lineage);
        (outcome.alert_ids[0], outcome.risk_score)
    };
    let mut reopened = ServiceRuntime::open_in_memory(&vault).unwrap();
    reopened.store = service::BaselineStore::open(&db).unwrap();
    assert!(matches!(
        handle_request(&mut reopened, IpcRequest::GetScoringHealth),
        IpcResponse::ScoringHealth {
            backend: common::ipc::ScoringBackend::Heuristic,
            ..
        }
    ));
    let response = handle_request(&mut reopened, IpcRequest::ListAlerts { limit: 10 });
    let mut frame = Vec::new();
    common::write_frame(&mut frame, &response).unwrap();
    let IpcResponse::Alerts { alerts } = common::read_frame(&mut frame.as_slice()).unwrap() else {
        panic!("expected alerts");
    };
    assert_eq!(alerts.len(), 1);
    assert!(alerts[0].lineage.is_empty());
    assert!(serde_json::to_value(&alerts[0])
        .unwrap()
        .get("lineage")
        .is_none());
    assert_eq!(alerts[0].id, id);
    assert_eq!(alerts[0].event_id, sample.event_id.to_string());
    assert_eq!(
        alerts[0].tier1,
        Some(common::ipc::AlertScore {
            value: score,
            source
        })
    );
    assert_eq!(alerts[0].action_taken, ContainmentAction::LogOnly);
    assert!(reopened
        .store
        .list_containment_actions(1)
        .unwrap()
        .is_empty());
    drop(reopened);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn heuristic_score_survives_restart_and_framed_ipc() {
    verify_recorded_score(
        inference::Tier1Scorer::fallback(),
        common::ipc::ScoreSource::Heuristic,
    );
}

/// Explicit acceptance gate. Missing runtime/model or fallback must fail this
/// invocation, even on hosts where the default test suite has no ONNX assets.
#[test]
#[ignore = "requires local TIER1_ONNX_PATH and ORT_DYLIB_PATH"]
fn onnx_score_survives_restart_on_heuristic_backend() {
    let model = std::env::var_os("TIER1_ONNX_PATH").expect("set TIER1_ONNX_PATH");
    let library = std::env::var_os("ORT_DYLIB_PATH").expect("set ORT_DYLIB_PATH");
    assert!(
        std::path::Path::new(&library).is_file(),
        "expected local ONNX Runtime library"
    );
    let scorer = inference::Tier1Scorer::from_classifier_path(std::path::Path::new(&model))
        .expect("load the local Tier 1 classifier");
    verify_recorded_score(scorer, common::ipc::ScoreSource::Onnx);
}

#[test]
fn alert_lineage_is_captured_before_pid_reuse_and_never_persisted() {
    use service::ProcessTreeGraph;
    let vault = temp_vault();
    let mut runtime = ServiceRuntime::open_in_memory(&vault).unwrap();
    let mut sample = event(4343, "fixture.exe", r"C:\Users\Public\fixture.exe", false);
    let mut tree = ProcessTreeGraph::new();
    let time = sample.timestamp_utc;
    for (pid, parent, name) in [
        (10, 1, "shell.exe"),
        (1000, 10, "editor.exe"),
        (4343, 1000, "fixture.exe"),
    ] {
        tree.record_process_start(
            pid,
            parent,
            name,
            format!(r"C:\private\{name}"),
            Some("private arguments".into()),
            time,
        );
    }
    sample.process.lineage = tree.lineage(4343);
    sample.process.command_line = Some("private arguments".into());
    let first = process_event(&mut runtime, &sample, obs(0, 0.0, time)).unwrap();
    assert_eq!(first.alert_ids.len(), 1);
    let next = time + chrono::Duration::seconds(1);
    tree.record_process_stop(4343, time);
    tree.record_process_start(
        4343,
        10,
        "fixture.exe",
        &sample.process.image_path,
        None,
        next,
    );
    // Even a replayed UUID, PID and image must not alias the old SQLite row.
    sample.timestamp_utc = next;
    sample.event_type = common::EventType::ProcessStart;
    sample.process.lineage = tree.lineage(4343);
    process_event(&mut runtime, &sample, obs(0, 0.0, next)).unwrap();
    let response = handle_request(&mut runtime, IpcRequest::ListAlerts { limit: 50 });
    let mut frame = Vec::new();
    common::write_frame(&mut frame, &response).unwrap();
    assert!(!std::str::from_utf8(&frame[4..])
        .unwrap()
        .contains("private"));
    let IpcResponse::Alerts { alerts } = common::read_frame(&mut frame.as_slice()).unwrap() else {
        panic!("expected alerts");
    };
    assert_eq!(alerts.len(), 2);
    assert_eq!(alerts[0].lineage, ["shell.exe", "fixture.exe"]);
    assert_eq!(alerts[1].id, first.alert_ids[0]);
    assert_eq!(
        alerts[1].lineage,
        ["shell.exe", "editor.exe", "fixture.exe"]
    );
    assert!(runtime
        .store
        .list_alerts(50)
        .unwrap()
        .iter()
        .all(|row| row.lineage.is_empty()));
    assert!(runtime
        .store
        .list_containment_actions(50)
        .unwrap()
        .is_empty());
    let _ = fs::remove_dir_all(vault);
}
