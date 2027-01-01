//! Offline Atomic Red Team validation matrix for `403Service`.
//!
//! Exercises the real detection path on Linux CI:
//! `ProcessTreeGraph` -> SQLite WAL `BaselineStore` -> guardrails ->
//! 20-feature extractor + Tier 1 scorer -> `pipeline::process_event` ->
//! recording `ContainmentEngine` -> `ipc::handle_request`.
//!
//! Live Atomic Red Team execution, `NtSuspendProcess`, `INetFwPolicy2`,
//! `ferrisetw`, and a 24-hour soak still require a Windows 10/11 host.
//! T-05 (prompt injection) and T-08 (180s idle unload) are covered by the
//! Workstream 3 Tier 2 suite.

#![cfg(not(windows))]

use chrono::{DateTime, Duration, TimeZone, Utc};
use common::{
    ContainmentAction, ContainmentLedgerStatus, EventType, IntegrityLevel, IpcRequest, IpcResponse,
    NetworkDetail, NetworkProtocol, ProcessInfo, TelemetryEvent, WindowMetrics60s,
    FIREWALL_RULE_PREFIX, IPC_PIPE_NAME, PROTECTED_OS_PROCESSES, QUARANTINE_VAULT_DIR,
    SERVICE_NAME,
};
use containment::{ContainmentRequest, MockProcess, ProcessController};
use inference::Tier1Scorer;
use service::baseline::NewContainmentAction;
use service::guardrails::GuardrailRule;
use service::ipc::handle_request;
use service::pipeline::{
    block_outbound_ip, process_event, quarantine_file, PipelineObservation, PipelineOutcome,
};
use service::runtime::PlatformContainmentEngine;
use service::{BaselineStore, ProcessTreeGraph, ServiceRuntime};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use uuid::Uuid;

const ENCODED_PS_PAYLOAD: &str = "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AZQB4AGEAbQBwAGwAZQAuAHQAZQBzAHQALwBhACcAKQA=";
const C2_LISTENER_IP: &str = "198.51.100.77";
const C2_LISTENER_DOMAIN: &str = "c2-listener.403.test";

struct Lab {
    root: PathBuf,
    runtime: ServiceRuntime,
    graph: ProcessTreeGraph,
}

impl Lab {
    fn open() -> Self {
        let root = std::env::temp_dir().join(format!("403-art-{}", Uuid::new_v4().simple()));
        fs::create_dir_all(&root).unwrap();
        let db = root.join("baseline.sqlite");
        let vault = root.join("vault");
        let store = BaselineStore::open(&db).expect("open WAL baseline");
        store.verify_wal_mode().expect("SQLite WAL");
        let engine = PlatformContainmentEngine::recording(&vault).expect("recording engine");
        let runtime = ServiceRuntime {
            store,
            scorer: Tier1Scorer::fallback(),
            scoring_health: Default::default(),
            triage: Default::default(),
            lineages: Default::default(),
            engine,
            guard: service::guard::Guard::in_memory().expect("guard"),
        };
        let started = t0();
        runtime
            .store
            .ensure_learning_mode_started(started)
            .expect("learning mode");
        assert!(runtime.store.is_learning_mode(started).unwrap());
        Self {
            root,
            runtime,
            graph: ProcessTreeGraph::new(),
        }
    }

    fn seed_mock(&mut self, pid: u32, parent_pid: u32, name: &str, path: &str) {
        self.runtime.engine.process_mut().insert(MockProcess {
            pid,
            parent_pid,
            image_name: name.to_string(),
            image_path: path.to_string(),
        });
    }

    fn start(
        &mut self,
        pid: u32,
        parent_pid: u32,
        name: &str,
        path: &str,
        cmdline: Option<&str>,
        at: DateTime<Utc>,
    ) {
        self.graph.record_process_start(
            pid,
            parent_pid,
            name,
            path,
            cmdline.map(ToString::to_string),
            at,
        );
        self.seed_mock(pid, parent_pid, name, path);
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn t0() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 19, 6, 0, 0).unwrap()
}

struct ProcessSpec<'a> {
    pid: u32,
    ppid: u32,
    name: &'a str,
    path: &'a str,
    cmdline: Option<&'a str>,
    signed: bool,
    signer: Option<&'a str>,
    lineage: Vec<String>,
    sha_nibble: char,
}

fn process(spec: ProcessSpec<'_>) -> ProcessInfo {
    ProcessInfo {
        pid: spec.pid,
        ppid: spec.ppid,
        image_name: spec.name.to_string(),
        image_path: spec.path.to_string(),
        command_line: spec.cmdline.map(ToString::to_string),
        sha256: Some(spec.sha_nibble.to_string().repeat(64)),
        is_signed: spec.signed,
        signer_name: spec.signer.map(ToString::to_string),
        integrity_level: Some(IntegrityLevel::Medium),
        lineage: spec.lineage,
    }
}

fn event(
    event_type: EventType,
    process: ProcessInfo,
    at: DateTime<Utc>,
    metrics: Option<WindowMetrics60s>,
    network: Option<NetworkDetail>,
) -> TelemetryEvent {
    TelemetryEvent {
        event_id: Uuid::new_v4(),
        timestamp_utc: at,
        event_type,
        process,
        metrics_window_60s: metrics,
        network_detail: network,
        script_detail: None,
    }
}

fn observation_from_graph(
    graph: &mut ProcessTreeGraph,
    pid: u32,
    ppid: u32,
    at: DateTime<Utc>,
) -> PipelineObservation {
    let (parent_image_name, mutation_count_3s, avg_entropy_3s) =
        graph.guardrail_context(pid, ppid, at);
    PipelineObservation {
        parent_image_name,
        mutation_count_3s,
        avg_entropy_3s,
        opened_lsass_handle: false,
        now: at,
    }
}

fn metrics_from_graph(
    graph: &mut ProcessTreeGraph,
    pid: u32,
    at: DateTime<Utc>,
) -> WindowMetrics60s {
    graph.metrics(pid, at)
}

fn hit(outcome: &PipelineOutcome, rule: GuardrailRule) -> bool {
    outcome.decision.hits.iter().any(|item| item.rule == rule)
}

fn ipc_status(runtime: &mut ServiceRuntime) {
    match handle_request(runtime, IpcRequest::Ping) {
        IpcResponse::Pong { service_name } => assert_eq!(service_name, SERVICE_NAME),
        other => panic!("unexpected ping {other:?}"),
    }
    match handle_request(runtime, IpcRequest::GetStatus) {
        IpcResponse::Status { service_name, .. } => assert_eq!(service_name, SERVICE_NAME),
        other => panic!("unexpected status {other:?}"),
    }
    assert_eq!(IPC_PIPE_NAME, r"\\.\pipe\403Ipc");
    assert_eq!(QUARANTINE_VAULT_DIR, r"C:\ProgramData\403\Vault");
}

fn persist_suspend(
    runtime: &mut ServiceRuntime,
    event: &TelemetryEvent,
    alert_id: Option<i64>,
) -> String {
    let receipt = runtime
        .engine
        .execute(ContainmentRequest {
            incident_id: event.event_id.to_string(),
            action: ContainmentAction::SuspendProcessTree,
            pid: Some(event.process.pid),
            image_name: Some(event.process.image_name.clone()),
            image_path: Some(event.process.image_path.clone()),
            remote_ip: None,
            file_path: None,
        })
        .expect("suspend process tree");
    let rollback_handle = serde_json::to_string(&receipt.details).unwrap();
    runtime
        .store
        .insert_containment_action(NewContainmentAction {
            action_id: &receipt.action_id,
            alert_id,
            event_id: &event.event_id.to_string(),
            action_kind: ContainmentAction::SuspendProcessTree,
            target_pid: Some(event.process.pid),
            target_ip: None,
            target_path: Some(event.process.image_path.as_str()),
            vault_id: None,
            firewall_rule: None,
            timestamp: event.timestamp_utc,
            rollback_handle: &rollback_handle,
        })
        .expect("persist suspend ledger");
    receipt.action_id
}

fn ipc_resume(runtime: &mut ServiceRuntime, action_id: &str) {
    match handle_request(
        runtime,
        IpcRequest::ResumeProcess {
            action_id: action_id.to_string(),
        },
    ) {
        IpcResponse::ContainmentRolledBack { action } => {
            assert_eq!(action.status, ContainmentLedgerStatus::RolledBack);
        }
        other => panic!("unexpected resume {other:?}"),
    }
}

fn vault_payload_is_ciphertext(vault_root: &Path, vault_id: &str, plaintext: &[u8]) {
    let payload = fs::read(vault_root.join(format!("{vault_id}.bin"))).unwrap();
    assert_ne!(payload, plaintext);
    assert!(payload.len() > plaintext.len());
}

#[test]
fn t01_encoded_powershell_scores_suspends_and_rolls_back() {
    let mut lab = Lab::open();
    ipc_status(&mut lab.runtime);
    let started = t0();
    let cmdline = format!("powershell.exe -NoP -W Hidden -Enc {ENCODED_PS_PAYLOAD}");

    lab.start(
        1000,
        4,
        "explorer.exe",
        r"C:\Windows\explorer.exe",
        Some("explorer.exe"),
        started,
    );
    lab.start(
        2000,
        1000,
        "cmd.exe",
        r"C:\Windows\System32\cmd.exe",
        Some("cmd.exe"),
        started + Duration::milliseconds(20),
    );
    lab.start(
        3000,
        2000,
        "powershell.exe",
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        Some(&cmdline),
        started + Duration::milliseconds(40),
    );

    let at = started + Duration::milliseconds(50);
    let lineage = lab.graph.lineage(3000);
    assert_eq!(
        lineage,
        vec![
            "explorer.exe".to_string(),
            "cmd.exe".to_string(),
            "powershell.exe".to_string()
        ]
    );
    let sample = event(
        EventType::ProcessStart,
        process(ProcessSpec {
            pid: 3000,
            ppid: 2000,
            name: "powershell.exe",
            path: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            cmdline: Some(&cmdline),
            signed: true,
            signer: Some("Microsoft Windows"),
            lineage,
            sha_nibble: 'a',
        }),
        at,
        Some(metrics_from_graph(&mut lab.graph, 3000, at)),
        None,
    );
    let outcome = process_event(
        &mut lab.runtime,
        &sample,
        observation_from_graph(&mut lab.graph, 3000, 2000, at),
    )
    .unwrap();

    assert!(hit(&outcome, GuardrailRule::EncodedPowershellEntropy));
    assert!(
        outcome.risk_score >= 0.80,
        "T-01 risk {}",
        outcome.risk_score
    );
    assert!(outcome.tier2_recommended);
    assert!(!outcome.alert_ids.is_empty());
    match handle_request(&mut lab.runtime, IpcRequest::ListAlerts { limit: 10 }) {
        IpcResponse::Alerts { alerts } => {
            assert!(alerts
                .iter()
                .any(|alert| alert.rule_id == "encoded_powershell_entropy"));
        }
        other => panic!("unexpected alerts {other:?}"),
    }

    let action_id = persist_suspend(
        &mut lab.runtime,
        &sample,
        outcome.alert_ids.first().copied(),
    );
    assert!(lab.runtime.engine.process().is_suspended(3000));
    match handle_request(
        &mut lab.runtime,
        IpcRequest::ListContainmentActions { limit: 5 },
    ) {
        IpcResponse::ContainmentActions { actions } => {
            assert_eq!(actions.len(), 1);
            assert_eq!(actions[0].action_id, action_id);
            assert_eq!(
                actions[0].action_kind,
                ContainmentAction::SuspendProcessTree
            );
        }
        other => panic!("unexpected ledger {other:?}"),
    }
    ipc_resume(&mut lab.runtime, &action_id);
    assert!(!lab.runtime.engine.process().is_suspended(3000));
}

#[test]
fn t02_ransomware_fast_path_suspends_during_learning_and_rolls_back() {
    let mut lab = Lab::open();
    let started = t0();
    lab.start(
        4100,
        1000,
        "locker.exe",
        r"C:\Users\Kshot\AppData\Local\Temp\locker.exe",
        Some("locker.exe"),
        started,
    );

    for i in 0..64 {
        lab.graph.record_file_damage(
            4100,
            i as u64,
            Some(7.55),
            started + Duration::milliseconds(20 * i),
        );
    }
    let at = started + Duration::milliseconds(20 * 63);
    let observation = observation_from_graph(&mut lab.graph, 4100, 1000, at);
    assert!(observation.mutation_count_3s > 50);
    assert!(observation.avg_entropy_3s > 7.2);

    let sample = event(
        EventType::FileWriteBurst,
        process(ProcessSpec {
            pid: 4100,
            ppid: 1000,
            name: "locker.exe",
            path: r"C:\Users\Kshot\AppData\Local\Temp\locker.exe",
            cmdline: Some("locker.exe"),
            signed: false,
            signer: None,
            lineage: vec!["explorer.exe".into(), "locker.exe".into()],
            sha_nibble: 'b',
        }),
        at,
        Some(metrics_from_graph(&mut lab.graph, 4100, at)),
        None,
    );

    let timer = Instant::now();
    let outcome = process_event(&mut lab.runtime, &sample, observation).unwrap();
    let elapsed = timer.elapsed();
    assert!(
        elapsed.as_millis() < 50,
        "T-02 fast-path took {} ms (budget 50 ms)",
        elapsed.as_millis()
    );
    assert!(hit(&outcome, GuardrailRule::RansomwareFastPath));
    assert!(outcome.decision.learning_mode);
    assert!(outcome.decision.fast_path_override);
    assert_eq!(
        outcome.decision.action,
        ContainmentAction::SuspendProcessTree
    );
    assert!(!outcome.tier2_recommended);
    assert!(!outcome.alert_ids.is_empty());
    assert!(lab.runtime.engine.process().is_suspended(4100));
    let record = outcome.containment.expect("ransomware ledger row");
    assert_eq!(record.action_kind, ContainmentAction::SuspendProcessTree);
    assert_eq!(record.target_pid, Some(4100));
    assert_eq!(record.status, ContainmentLedgerStatus::Active);

    ipc_resume(&mut lab.runtime, &record.action_id);
    assert!(!lab.runtime.engine.process().is_suspended(4100));
}

#[test]
fn t03_unsigned_mshta_from_temp_quarantines_and_restores() {
    let mut lab = Lab::open();
    let started = t0();
    let image_path = r"C:\Users\Kshot\AppData\Local\Temp\mshta.exe";
    let cmdline = r"mshta.exe C:\Users\Kshot\AppData\Local\Temp\stage.hta";
    lab.start(
        1000,
        4,
        "explorer.exe",
        r"C:\Windows\explorer.exe",
        Some("explorer.exe"),
        started,
    );
    lab.start(
        5200,
        1000,
        "mshta.exe",
        image_path,
        Some(cmdline),
        started + Duration::milliseconds(15),
    );

    let at = started + Duration::milliseconds(20);
    let sample = event(
        EventType::ProcessStart,
        process(ProcessSpec {
            pid: 5200,
            ppid: 1000,
            name: "mshta.exe",
            path: image_path,
            cmdline: Some(cmdline),
            signed: false,
            signer: None,
            lineage: lab.graph.lineage(5200),
            sha_nibble: 'c',
        }),
        at,
        Some(metrics_from_graph(&mut lab.graph, 5200, at)),
        None,
    );
    let outcome = process_event(
        &mut lab.runtime,
        &sample,
        observation_from_graph(&mut lab.graph, 5200, 1000, at),
    )
    .unwrap();
    assert!(hit(&outcome, GuardrailRule::UnsignedUserWritablePath));
    assert!(
        outcome.risk_score >= 0.75,
        "T-03 risk {}",
        outcome.risk_score
    );
    assert!(outcome.tier2_recommended);

    let dropper = lab.root.join("stage.hta");
    let plaintext = b"403-t03-mshta-dropper-bytes";
    fs::write(&dropper, plaintext).unwrap();
    let record = quarantine_file(
        &mut lab.runtime,
        &sample.event_id.to_string(),
        5200,
        "mshta.exe",
        image_path,
        dropper.to_str().unwrap(),
        at,
    )
    .unwrap();
    assert_eq!(record.action_kind, ContainmentAction::QuarantineFile);
    let vault_id = record.vault_id.clone().expect("vault id");
    assert!(!dropper.exists());
    vault_payload_is_ciphertext(lab.runtime.vault_root(), &vault_id, plaintext);
    assert_eq!(lab.runtime.store.list_quarantine().unwrap().len(), 1);

    match handle_request(
        &mut lab.runtime,
        IpcRequest::RestoreQuarantine {
            action_id: record.action_id,
        },
    ) {
        IpcResponse::ContainmentRolledBack { action } => {
            assert_eq!(action.status, ContainmentLedgerStatus::RolledBack);
        }
        other => panic!("unexpected restore {other:?}"),
    }
    assert_eq!(fs::read(&dropper).unwrap(), plaintext);
    assert!(lab.runtime.store.list_quarantine().unwrap()[0].restored);
}

#[test]
fn t04_c2_beacon_from_appdata_blocks_and_unblocks() {
    let mut lab = Lab::open();
    let started = t0();
    let image_path = r"C:\Users\Kshot\AppData\Roaming\beacon.exe";
    lab.start(
        1000,
        4,
        "explorer.exe",
        r"C:\Windows\explorer.exe",
        Some("explorer.exe"),
        started,
    );
    lab.start(
        6400,
        1000,
        "beacon.exe",
        image_path,
        Some("beacon.exe"),
        started + Duration::milliseconds(10),
    );

    for i in 0..6 {
        lab.graph.record_network_connect(
            6400,
            C2_LISTENER_IP,
            128,
            started + Duration::seconds(5 * i),
        );
    }
    let at = started + Duration::seconds(25);
    let metrics = metrics_from_graph(&mut lab.graph, 6400, at);
    assert!(metrics.unique_external_ips >= 1);

    let sample = event(
        EventType::NetworkConnect,
        process(ProcessSpec {
            pid: 6400,
            ppid: 1000,
            name: "beacon.exe",
            path: image_path,
            cmdline: Some("beacon.exe"),
            signed: false,
            signer: None,
            lineage: lab.graph.lineage(6400),
            sha_nibble: 'd',
        }),
        at,
        Some(metrics),
        Some(NetworkDetail {
            remote_ip: Some(C2_LISTENER_IP.to_string()),
            remote_port: Some(443),
            protocol: Some(NetworkProtocol::TCP),
            dns_domain: Some(C2_LISTENER_DOMAIN.to_string()),
        }),
    );
    let outcome = process_event(
        &mut lab.runtime,
        &sample,
        observation_from_graph(&mut lab.graph, 6400, 1000, at),
    )
    .unwrap();
    assert!(
        outcome.risk_score >= 0.70,
        "T-04 risk {}",
        outcome.risk_score
    );
    assert!(outcome.tier2_recommended);
    assert!(lab.runtime.store.domain_seen(C2_LISTENER_DOMAIN).unwrap());

    let record = block_outbound_ip(
        &mut lab.runtime,
        &sample.event_id.to_string(),
        6400,
        "beacon.exe",
        image_path,
        C2_LISTENER_IP,
        at,
    )
    .unwrap();
    let rule = record.firewall_rule.clone().expect("firewall rule");
    assert!(
        rule.starts_with(&format!("{FIREWALL_RULE_PREFIX}6400")),
        "rule {rule}"
    );
    assert!(lab.runtime.engine.firewall().rules.contains_key(&rule));

    match handle_request(
        &mut lab.runtime,
        IpcRequest::RemoveFirewallRule {
            action_id: record.action_id,
        },
    ) {
        IpcResponse::ContainmentRolledBack { action } => {
            assert_eq!(action.status, ContainmentLedgerStatus::RolledBack);
            assert_eq!(action.firewall_rule.as_deref(), Some(rule.as_str()));
        }
        other => panic!("unexpected unblock {other:?}"),
    }
    assert!(!lab.runtime.engine.firewall().rules.contains_key(&rule));
}

#[test]
fn t06_false_positive_guard_keeps_benign_updaters_quiet() {
    let mut lab = Lab::open();
    let started = t0();
    lab.start(
        1000,
        4,
        "explorer.exe",
        r"C:\Windows\explorer.exe",
        Some("explorer.exe"),
        started,
    );

    let cases = [
        (
            7100_u32,
            1000_u32,
            "TiWorker.exe",
            r"C:\Windows\WinSxS\amd64_microsoft-windows-servicingstack_31bf3856ad364e35\TiWorker.exe",
            "TiWorker.exe",
            "Microsoft Windows",
            'e',
        ),
        (
            7200,
            1000,
            "steam.exe",
            r"C:\Program Files (x86)\Steam\steam.exe",
            r"steam.exe -applaunch 570",
            "Valve",
            'f',
        ),
        (
            7300,
            1000,
            "chrome.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"chrome.exe --update-watcher",
            "Google LLC",
            '1',
        ),
    ];

    for (index, (pid, ppid, name, path, cmdline, signer, sha)) in cases.iter().enumerate() {
        let at = started + Duration::seconds(index as i64 + 1);
        lab.start(*pid, *ppid, name, path, Some(cmdline), at);
        lab.graph
            .record_file_write(*pid, 3.4, at + Duration::milliseconds(10));
        let sample_at = at + Duration::milliseconds(20);
        let sample = event(
            EventType::ProcessStart,
            process(ProcessSpec {
                pid: *pid,
                ppid: *ppid,
                name,
                path,
                cmdline: Some(cmdline),
                signed: true,
                signer: Some(signer),
                lineage: lab.graph.lineage(*pid),
                sha_nibble: *sha,
            }),
            sample_at,
            Some(metrics_from_graph(&mut lab.graph, *pid, sample_at)),
            None,
        );
        let outcome = process_event(
            &mut lab.runtime,
            &sample,
            observation_from_graph(&mut lab.graph, *pid, *ppid, sample_at),
        )
        .unwrap();
        assert!(
            outcome.risk_score < 0.40,
            "T-06 {name} risk {}",
            outcome.risk_score
        );
        assert!(
            !outcome.decision.triggered(),
            "T-06 {name} fired a heuristic"
        );
        assert!(!outcome.tier2_recommended);
        assert!(outcome.alert_ids.is_empty());
        assert!(outcome.containment.is_none());
        assert!(!lab.runtime.engine.process().is_suspended(*pid));
    }

    assert_eq!(lab.runtime.store.alert_count().unwrap(), 0);
    assert!(lab
        .runtime
        .store
        .list_containment_actions(10)
        .unwrap()
        .is_empty());
    match handle_request(&mut lab.runtime, IpcRequest::ListAlerts { limit: 10 }) {
        IpcResponse::Alerts { alerts } => assert!(alerts.is_empty()),
        other => panic!("unexpected alerts {other:?}"),
    }
}

#[test]
fn t07_protected_os_allowlist_rejects_suspend_terminate_and_quarantine() {
    let mut lab = Lab::open();
    let started = t0();
    let bait = lab.root.join("protected-bait.bin");
    fs::write(&bait, b"must-not-move").unwrap();

    for (index, name) in PROTECTED_OS_PROCESSES.iter().enumerate() {
        let pid = if *name == "System" {
            4
        } else {
            800 + index as u32
        };
        let path = if *name == "System" {
            "System".to_string()
        } else {
            format!(r"C:\Windows\System32\{name}")
        };
        let at = started + Duration::milliseconds(index as i64);
        lab.start(pid, 4, name, &path, Some(name), at);
        for write in 0..64 {
            lab.graph.record_file_damage(
                pid,
                write as u64,
                Some(7.8),
                at + Duration::milliseconds(write),
            );
        }
        let sample_at = at + Duration::milliseconds(63);
        let sample = event(
            EventType::FileWriteBurst,
            process(ProcessSpec {
                pid,
                ppid: 4,
                name,
                path: &path,
                cmdline: Some(name),
                signed: true,
                signer: Some("Microsoft Windows"),
                lineage: lab.graph.lineage(pid),
                sha_nibble: char::from(b'2' + index as u8),
            }),
            sample_at,
            Some(metrics_from_graph(&mut lab.graph, pid, sample_at)),
            None,
        );
        let outcome = process_event(
            &mut lab.runtime,
            &sample,
            observation_from_graph(&mut lab.graph, pid, 4, sample_at),
        )
        .unwrap();
        assert!(outcome.decision.triggered(), "{name} should still alert");
        assert_eq!(outcome.decision.action, ContainmentAction::LogOnly);
        assert!(!outcome.decision.fast_path_override);
        assert!(outcome.containment.is_none());
        assert!(outcome.containment_blocked.is_some());
        assert!(!lab.runtime.engine.process().is_suspended(pid));

        let suspend = lab.runtime.engine.execute(ContainmentRequest {
            incident_id: format!("t07-suspend-{name}"),
            action: ContainmentAction::SuspendProcessTree,
            pid: Some(pid),
            image_name: Some((*name).to_string()),
            image_path: Some(path.clone()),
            remote_ip: None,
            file_path: None,
        });
        assert!(suspend.is_err(), "suspend must reject {name}");

        let terminate = lab.runtime.engine.terminate(
            format!("t07-terminate-{name}"),
            pid,
            Some(name),
            Some(&path),
            true,
        );
        assert!(terminate.is_err(), "terminate must reject {name}");

        let quarantine = quarantine_file(
            &mut lab.runtime,
            &format!("t07-quarantine-{name}"),
            pid,
            name,
            &path,
            bait.to_str().unwrap(),
            sample_at,
        );
        assert!(quarantine.is_err(), "quarantine must reject {name}");
        assert!(!lab.runtime.engine.process().is_suspended(pid));
        assert!(!lab.runtime.engine.process().terminated().contains(&pid));
    }

    assert_eq!(fs::read(&bait).unwrap(), b"must-not-move");
    assert!(lab
        .runtime
        .store
        .list_containment_actions(20)
        .unwrap()
        .is_empty());
    assert!(lab.runtime.store.list_quarantine().unwrap().is_empty());
    assert!(lab.runtime.engine.firewall().rules.is_empty());
}
