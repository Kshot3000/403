//! End-to-end detection and reversible containment pipeline for `403Service`.
//!
//! Flow: TelemetryEvent -> baseline + process context -> guardrails (ransomware
//! fast-path override) -> 20-feature Tier 1 score -> ContainmentEngine
//! (protected OS allowlist + 7-day learning mode) -> persist alert + ledger.

use crate::baseline::{BaselineStore, NewAlert, NewContainmentAction};
use crate::engine::{ingest_observation, ObservationMode};
use crate::guardrails::is_ransomware_burst;
use crate::guardrails::GuardrailDecision;
use crate::guardrails::GuardrailObservation;
use crate::runtime::ServiceRuntime;
use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, Utc};
use common::{
    is_protected_containment_target, is_protected_os_process, ContainmentAction,
    ContainmentLedgerRecord, EventType, IntegrityLevel, TelemetryEvent,
};
use containment::{
    ContainmentEngine, ContainmentRequest, FirewallController, ProcessController, RollbackDetails,
    RollbackReceipt,
};
use inference::features::{FeatureWindow, MetricsWindow, NetworkWindow, ProcessWindow};
use inference::tier1_onnx::ALERT_THRESHOLD;
use inference::{extract_features, RiskScorer};

/// Outcome of one pipeline evaluation.
#[derive(Debug, Clone)]
pub struct PipelineOutcome {
    pub decision: GuardrailDecision,
    pub risk_score: f32,
    /// This event used a local heuristic after an error or invalid score.
    /// Deliberate heuristic-only operation does not set this flag.
    pub scoring_failed: bool,
    pub seen_in_7day_baseline: bool,
    /// Eligible for optional local triage, independent of worker availability.
    pub tier2_recommended: bool,
    pub features: [f32; common::TIER1_FEATURE_COUNT],
    pub alert_ids: Vec<i64>,
    pub containment: Option<ContainmentLedgerRecord>,
    pub containment_blocked: Option<String>,
}

/// Inputs that are not carried on [`TelemetryEvent`] itself.
#[derive(Debug, Clone)]
pub struct PipelineObservation {
    pub parent_image_name: Option<String>,
    pub mutation_count_3s: u32,
    pub avg_entropy_3s: f32,
    pub opened_lsass_handle: bool,
    pub now: DateTime<Utc>,
}

/// Runs the detection + containment pipeline against a live runtime.
pub fn process_event(
    runtime: &mut ServiceRuntime,
    event: &TelemetryEvent,
    observation: PipelineObservation,
) -> Result<PipelineOutcome> {
    process_runtime_event(runtime, event, observation, ObservationMode::Active)
}

/// Same pipeline with explicit scorer / engine backends (tests inject mocks).
pub fn process_event_with<S, P, F>(
    store: &BaselineStore,
    scorer: &mut S,
    engine: &mut ContainmentEngine<P, F>,
    event: &TelemetryEvent,
    observation: PipelineObservation,
) -> Result<PipelineOutcome>
where
    S: RiskScorer,
    P: ProcessController,
    F: FirewallController,
{
    process_with_owner(
        store,
        scorer,
        engine,
        event,
        observation,
        ObservationMode::Active,
    )
}

/// Score evidence from a known exited lifetime without targeting its PID.
pub(crate) fn process_historical_event(
    runtime: &mut ServiceRuntime,
    event: &TelemetryEvent,
    observation: PipelineObservation,
) -> Result<PipelineOutcome> {
    process_runtime_event(runtime, event, observation, ObservationMode::Exited)
}

/// A start that waited until a newer program had its PID.
pub(crate) fn process_replaced_start(
    runtime: &mut ServiceRuntime,
    event: &TelemetryEvent,
    observation: PipelineObservation,
) -> Result<PipelineOutcome> {
    process_runtime_event(runtime, event, observation, ObservationMode::Replaced)
}

fn process_runtime_event(
    runtime: &mut ServiceRuntime,
    event: &TelemetryEvent,
    observation: PipelineObservation,
    owner: ObservationMode,
) -> Result<PipelineOutcome> {
    let parent = observation.parent_image_name.clone();
    let now = observation.now;
    let outcome = process_with_owner(
        &runtime.store,
        &mut runtime.scorer,
        &mut runtime.engine,
        event,
        observation,
        owner,
    )?;
    if !is_bookkeeping(event) {
        runtime.scoring_health.record(outcome.scoring_failed);
        runtime.lineages.record(event, &outcome.alert_ids);
        if outcome.tier2_recommended {
            runtime.triage.offer(event, &outcome);
        }
    }
    // The guard adds to the rules above. A problem in it must not stop them.
    let running = owner == ObservationMode::Active && event.event_type != EventType::ProcessStop;
    if let Err(err) =
        crate::guard::after_event(runtime, event, parent.as_deref(), &outcome, running, now)
    {
        tracing::warn!(error = %err, "The AI guard could not look at an event");
    }
    Ok(outcome)
}

/// Freezes a program and its children, and records how to undo it.
#[allow(clippy::too_many_arguments)]
pub(crate) fn freeze_program(
    runtime: &mut ServiceRuntime,
    event_id: &str,
    alert_id: Option<i64>,
    pid: u32,
    image_name: &str,
    image_path: &str,
    now: DateTime<Utc>,
) -> Result<ContainmentLedgerRecord> {
    enforce_runtime_target(pid, image_name, image_path)?;
    let receipt = runtime
        .engine
        .execute(ContainmentRequest {
            incident_id: event_id.to_string(),
            action: ContainmentAction::SuspendProcessTree,
            pid: Some(pid),
            image_name: Some(image_name.to_string()),
            image_path: Some(image_path.to_string()),
            remote_ip: None,
            file_path: None,
        })
        .map_err(|err| anyhow!(err.to_string()))?;
    persist_engine_receipt(
        &runtime.store,
        &runtime.engine,
        event_id,
        alert_id,
        &receipt,
        Some(pid),
        None,
        Some(image_path),
        now,
    )
}

/// Moves the file of a program that has ended to quarantine.
pub(crate) fn quarantine_program_file(
    runtime: &mut ServiceRuntime,
    event_id: &str,
    image_path: &str,
    now: DateTime<Utc>,
) -> Result<ContainmentLedgerRecord> {
    enforce_runtime_target(u32::MAX, image_path, image_path)?;
    let path = crate::etw_collector::kernel_file::resolve_sample_path(image_path)
        .context("the program file has no usable path")?;
    let path = path.to_string_lossy().into_owned();
    let receipt = runtime
        .engine
        .execute(ContainmentRequest {
            incident_id: event_id.to_string(),
            action: ContainmentAction::QuarantineFile,
            pid: None,
            image_name: None,
            image_path: None,
            remote_ip: None,
            file_path: Some(path.clone()),
        })
        .map_err(|err| anyhow!(err.to_string()))?;
    persist_engine_receipt(
        &runtime.store,
        &runtime.engine,
        event_id,
        None,
        &receipt,
        None,
        None,
        Some(&path),
        now,
    )
}

fn is_bookkeeping(event: &TelemetryEvent) -> bool {
    matches!(
        event.event_type,
        common::EventType::NetworkDisconnect | common::EventType::ProcessStop
    )
}

fn process_with_owner<S: RiskScorer, P: ProcessController, F: FirewallController>(
    store: &BaselineStore,
    scorer: &mut S,
    engine: &mut ContainmentEngine<P, F>,
    event: &TelemetryEvent,
    mut observation: PipelineObservation,
    owner: ObservationMode,
) -> Result<PipelineOutcome> {
    // Stops and disconnects are lifecycle bookkeeping. Do not replay stale burst
    // evidence or trigger a new action while retiring a connection.
    if is_bookkeeping(event) {
        return Ok(PipelineOutcome {
            decision: GuardrailDecision {
                hits: Vec::new(),
                action: ContainmentAction::LogOnly,
                fast_path_override: false,
                learning_mode: store.is_learning_mode(observation.now)?,
            },
            risk_score: 0.0,
            scoring_failed: false,
            tier2_recommended: false,
            seen_in_7day_baseline: false,
            features: [0.0; common::TIER1_FEATURE_COUNT],
            alert_ids: Vec::new(),
            containment: None,
            containment_blocked: None,
        });
    }
    // The owner looked at this program's file changes and let it continue.
    // Judging the same burst again would freeze it right back.
    let released = is_ransomware_burst(observation.mutation_count_3s, observation.avg_entropy_3s)
        && engine.process_mut().is_released(event.process.pid);
    if released {
        observation.mutation_count_3s = 0;
        observation.avg_entropy_3s = 0.0;
    }
    // Kernel-Process payloads have no image hash. Attach one before feature
    // 12 (`seen_in_7day_baseline`) and the SQLite binary table. A caller-supplied
    // digest is kept. Unreadable images stay empty.
    let prepared = crate::image_hash::event_with_image_sha256(event);
    let event = prepared.as_ref();
    let seen_binary = event
        .process
        .sha256
        .as_deref()
        .map(|sha| store.binary_seen(sha))
        .transpose()?
        .unwrap_or(false);
    let seen_domain = event
        .network_detail
        .as_ref()
        .and_then(|detail| detail.dns_domain.as_deref())
        .map(|domain| store.domain_seen(domain))
        .transpose()?
        .unwrap_or(true);

    let mut window = feature_window(
        event,
        observation.parent_image_name.as_deref(),
        observation.mutation_count_3s,
        observation.avg_entropy_3s,
        seen_binary,
        seen_domain,
    );
    if let (true, Some(metrics)) = (released, window.metrics_window_60s.as_mut()) {
        metrics.files_modified_count = 0.0;
        metrics.files_renamed_count = 0.0;
        metrics.avg_written_file_entropy = 0.0;
    }
    let features = extract_features(&window);
    // Never expose backend diagnostics (which may contain local paths).
    // Retry the configured scorer on the next event, without reloading it.
    let (risk_score, scoring_failed) = match scorer.score(&features) {
        Ok(score) if (0.0..=1.0).contains(&score) => (score, false),
        _ => (inference::HeuristicScorer.score(&features)?, true),
    };
    let mode = if scoring_failed {
        ObservationMode::ScoringFailed
    } else {
        owner
    };
    let score = common::ipc::AlertScore {
        value: risk_score,
        source: if scoring_failed {
            common::ipc::ScoreSource::ErrorFallback
        } else {
            scorer.score_source()
        },
    };
    let (decision, mut alert_ids) = ingest_observation(
        store,
        event,
        GuardrailObservation {
            process: event.process.clone(),
            parent_image_name: observation.parent_image_name.clone(),
            mutation_count_3s: observation.mutation_count_3s,
            avg_entropy_3s: observation.avg_entropy_3s,
            opened_lsass_handle: observation.opened_lsass_handle,
        },
        observation.now,
        mode,
        Some(score),
    )?;

    let high_signal = decision.triggered();
    let alert_required = risk_score >= ALERT_THRESHOLD || high_signal;
    // Protected targets may clear the override flag but still match the rule.
    let tier2_recommended = alert_required
        && mode == ObservationMode::Active
        && !decision
            .hits
            .iter()
            .any(|hit| hit.rule == crate::guardrails::GuardrailRule::RansomwareFastPath);

    if !high_signal && alert_required {
        let source = if scoring_failed {
            "Tier 1 fallback heuristic"
        } else {
            "Tier 1"
        };
        let summary = format!("{source} risk_score {risk_score:.3} >= {ALERT_THRESHOLD}");
        if !store.already_alerted(event, "tier1_risk_score", &summary)? {
            let alert_id = store.insert_scored_alert(
                NewAlert {
                    event_id: &event.event_id.to_string(),
                    timestamp: event.timestamp_utc,
                    rule_id: "tier1_risk_score",
                    severity: "high",
                    pid: Some(event.process.pid),
                    image_name: Some(event.process.image_name.as_str()),
                    summary: &summary,
                    action_taken: decision.action,
                    learning_mode: decision.learning_mode,
                    fast_path_override: decision.fast_path_override,
                },
                Some(score),
            )?;
            alert_ids.push(alert_id);
        }
    }

    let mut containment = None;
    let mut containment_blocked = None;
    if mode == ObservationMode::Active && should_execute_containment(&decision, event) {
        match execute_decision(engine, event, &decision) {
            Ok(receipt) => {
                containment = Some(persist_engine_receipt(
                    store,
                    engine,
                    &event.event_id.to_string(),
                    alert_ids.first().copied(),
                    &receipt,
                    Some(event.process.pid),
                    None,
                    Some(event.process.image_path.as_str()),
                    receipt.executed_at,
                )?);
            }
            Err(err) => {
                containment_blocked = Some(err);
            }
        }
    } else if is_protected_target(event) && decision.triggered() {
        containment_blocked = Some(format!(
            "containment refused for protected OS target pid={} image={}",
            event.process.pid, event.process.image_name
        ));
    }

    Ok(PipelineOutcome {
        decision,
        risk_score,
        scoring_failed,
        tier2_recommended,
        seen_in_7day_baseline: seen_binary,
        features,
        alert_ids,
        containment,
        containment_blocked,
    })
}

/// Suspend (if needed) and quarantine `file_path`, persisting vault + ledger rows.
pub fn quarantine_file(
    runtime: &mut ServiceRuntime,
    event_id: &str,
    pid: u32,
    image_name: &str,
    image_path: &str,
    file_path: &str,
    now: DateTime<Utc>,
) -> Result<ContainmentLedgerRecord> {
    enforce_runtime_target(pid, image_name, image_path)?;
    if !runtime.engine.process().is_suspended(pid) {
        freeze_program(runtime, event_id, None, pid, image_name, image_path, now)?;
    }

    let receipt = runtime
        .engine
        .execute(ContainmentRequest {
            incident_id: event_id.to_string(),
            action: ContainmentAction::QuarantineFile,
            pid: Some(pid),
            image_name: Some(image_name.to_string()),
            image_path: Some(image_path.to_string()),
            remote_ip: None,
            file_path: Some(file_path.to_string()),
        })
        .map_err(|err| anyhow!(err.to_string()))?;

    persist_engine_receipt(
        &runtime.store,
        &runtime.engine,
        event_id,
        None,
        &receipt,
        Some(pid),
        None,
        Some(file_path),
        now,
    )
}

/// Adds a `403-Block-<PID>` outbound rule and persists the ledger row.
pub fn block_outbound_ip(
    runtime: &mut ServiceRuntime,
    event_id: &str,
    pid: u32,
    image_name: &str,
    image_path: &str,
    remote_ip: &str,
    now: DateTime<Utc>,
) -> Result<ContainmentLedgerRecord> {
    enforce_runtime_target(pid, image_name, image_path)?;
    let receipt = runtime
        .engine
        .execute(ContainmentRequest {
            incident_id: event_id.to_string(),
            action: ContainmentAction::BlockOutboundIp,
            pid: Some(pid),
            image_name: Some(image_name.to_string()),
            image_path: Some(image_path.to_string()),
            remote_ip: Some(remote_ip.to_string()),
            file_path: None,
        })
        .map_err(|err| anyhow!(err.to_string()))?;
    persist_engine_receipt(
        &runtime.store,
        &runtime.engine,
        event_id,
        None,
        &receipt,
        Some(pid),
        Some(remote_ip),
        Some(image_path),
        now,
    )
}

fn should_execute_containment(decision: &GuardrailDecision, event: &TelemetryEvent) -> bool {
    if is_protected_target(event) {
        return false;
    }
    decision.fast_path_override && decision.action == ContainmentAction::SuspendProcessTree
}

fn is_protected_target(event: &TelemetryEvent) -> bool {
    is_protected_containment_target(event.process.pid, &event.process.image_name)
        || is_protected_os_process(&event.process.image_path)
}

fn enforce_runtime_target(pid: u32, image_name: &str, image_path: &str) -> Result<()> {
    if is_protected_containment_target(pid, image_name) || is_protected_os_process(image_path) {
        return Err(anyhow!(
            "containment refused for protected OS target pid={pid} image={image_name}"
        ));
    }
    Ok(())
}

fn execute_decision<P: ProcessController, F: FirewallController>(
    engine: &mut ContainmentEngine<P, F>,
    event: &TelemetryEvent,
    _decision: &GuardrailDecision,
) -> std::result::Result<RollbackReceipt, String> {
    engine
        .ransomware_fast_path_suspend(
            event.event_id.to_string(),
            event.process.pid,
            event.process.image_name.clone(),
            event.process.image_path.clone(),
        )
        .map_err(|err| err.to_string())
}

#[allow(clippy::too_many_arguments)]
fn persist_engine_receipt<P: ProcessController, F: FirewallController>(
    store: &BaselineStore,
    engine: &ContainmentEngine<P, F>,
    event_id: &str,
    alert_id: Option<i64>,
    receipt: &RollbackReceipt,
    target_pid: Option<u32>,
    target_ip: Option<&str>,
    target_path: Option<&str>,
    now: DateTime<Utc>,
) -> Result<ContainmentLedgerRecord> {
    let rollback_handle =
        serde_json::to_string(&receipt.details).context("failed to encode rollback handle")?;
    let (vault_id, firewall_rule, path) = match &receipt.details {
        RollbackDetails::Firewall { rule_name } => (None, Some(rule_name.as_str()), target_path),
        RollbackDetails::Quarantine {
            vault_id,
            original_path,
        } => {
            let manifest = engine
                .vault()
                .load_manifest(vault_id)
                .map_err(|err| anyhow!(err.to_string()))?;
            let vault_path = engine
                .vault()
                .root()
                .join(format!("{vault_id}.bin"))
                .to_string_lossy()
                .into_owned();
            store.insert_quarantine(&manifest.original_path, &vault_path, &manifest.sha256, now)?;
            (Some(vault_id.as_str()), None, Some(original_path.as_str()))
        }
        RollbackDetails::Suspended { .. } | RollbackDetails::Terminated { .. } => {
            (None, None, target_path)
        }
        RollbackDetails::Logged | RollbackDetails::Prompted => (None, None, target_path),
    };

    let persisted_pid = match &receipt.details {
        RollbackDetails::Suspended { root_pid, .. } => Some(*root_pid),
        RollbackDetails::Terminated { pid } => Some(*pid),
        _ => target_pid,
    };

    store.insert_containment_action(NewContainmentAction {
        action_id: &receipt.action_id,
        alert_id,
        event_id,
        action_kind: receipt.action,
        target_pid: persisted_pid,
        target_ip,
        target_path: path,
        vault_id,
        firewall_rule,
        timestamp: now,
        rollback_handle: &rollback_handle,
    })
}

fn feature_window(
    event: &TelemetryEvent,
    parent_image_name: Option<&str>,
    mutation_count_3s: u32,
    avg_entropy_3s: f32,
    seen_binary: bool,
    seen_domain: bool,
) -> FeatureWindow {
    let metrics = event.metrics_window_60s.clone().unwrap_or_default();
    let files_modified = if metrics.files_modified_count > 0 {
        metrics.files_modified_count as f32
    } else {
        mutation_count_3s as f32
    };
    let avg_entropy = if metrics.avg_written_file_entropy > 0.0 {
        metrics.avg_written_file_entropy
    } else {
        avg_entropy_3s
    };
    FeatureWindow {
        process: ProcessWindow {
            image_name: Some(event.process.image_name.clone()),
            image_path: Some(event.process.image_path.clone()),
            command_line: event.process.command_line.clone(),
            is_signed: Some(event.process.is_signed),
            signer_name: event.process.signer_name.clone(),
            integrity_level: event.process.integrity_level.map(integrity_label),
            lineage: event.process.lineage.clone(),
        },
        parent_image_name: parent_image_name.map(ToString::to_string),
        metrics_window_60s: Some(MetricsWindow {
            child_processes_spawned: metrics.child_processes_spawned as f32,
            files_modified_count: files_modified,
            files_renamed_count: metrics.files_renamed_count as f32,
            avg_written_file_entropy: avg_entropy,
            unique_external_ips: metrics.unique_external_ips as f32,
        }),
        network_detail: event.network_detail.as_ref().map(|detail| NetworkWindow {
            dns_domain: detail.dns_domain.clone(),
        }),
        seen_in_7day_baseline: Some(seen_binary),
        domain_seen_in_baseline: Some(seen_domain),
        dns_domain: event
            .network_detail
            .as_ref()
            .and_then(|detail| detail.dns_domain.clone()),
        ..FeatureWindow::default()
    }
}

fn integrity_label(level: IntegrityLevel) -> String {
    match level {
        IntegrityLevel::Untrusted => "untrusted".to_string(),
        IntegrityLevel::Low => "low".to_string(),
        IntegrityLevel::Medium => "medium".to_string(),
        IntegrityLevel::High => "high".to_string(),
        IntegrityLevel::System => "system".to_string(),
        IntegrityLevel::Unknown => "unknown".to_string(),
    }
}

#[cfg(all(test, not(windows)))]
mod tests {
    use super::*;
    use crate::runtime::ServiceRuntime;
    use chrono::TimeZone;
    use common::ProcessInfo;
    use containment::{MockProcess, ProcessController};
    use std::fs;
    use uuid::Uuid;

    struct FixedScorer(f32);

    impl RiskScorer for FixedScorer {
        fn score(
            &mut self,
            _features: &[f32; common::TIER1_FEATURE_COUNT],
        ) -> std::result::Result<f32, inference::tier1_onnx::ScorerError> {
            Ok(self.0)
        }
    }

    fn temp_vault() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("403-pipeline-{}", Uuid::new_v4().simple()))
    }

    fn sample_event(pid: u32, name: &str, path: &str, signed: bool) -> TelemetryEvent {
        TelemetryEvent {
            event_id: Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap(),
            timestamp_utc: Utc.with_ymd_and_hms(2026, 12, 19, 4, 0, 0).unwrap(),
            event_type: EventType::FileWriteBurst,
            process: ProcessInfo {
                pid,
                ppid: 1000,
                image_name: name.to_string(),
                image_path: path.to_string(),
                command_line: Some(name.to_string()),
                sha256: Some("c".repeat(64)),
                is_signed: signed,
                signer_name: None,
                integrity_level: Some(IntegrityLevel::Medium),
                lineage: vec!["explorer.exe".to_string(), name.to_string()],
            },
            metrics_window_60s: None,
            network_detail: None,
            script_detail: None,
        }
    }

    fn observation(mutations: u32, entropy: f32, now: DateTime<Utc>) -> PipelineObservation {
        PipelineObservation {
            parent_image_name: None,
            mutation_count_3s: mutations,
            avg_entropy_3s: entropy,
            opened_lsass_handle: false,
            now,
        }
    }

    fn seed_process(runtime: &mut ServiceRuntime, pid: u32, name: &str, path: &str) {
        runtime.engine.process_mut().insert(MockProcess {
            pid,
            parent_pid: 1000,
            image_name: name.to_string(),
            image_path: path.to_string(),
        });
    }

    #[test]
    fn invalid_scores_preserve_hits_without_learning_or_arming_containment() {
        let mut runtime = ServiceRuntime::open_in_memory(temp_vault()).unwrap();
        let event = sample_event(4242, "demo.exe", r"C:\Synthetic\demo.exe", false);
        seed_process(&mut runtime, 4242, "demo.exe", &event.process.image_path);
        for score in [f32::NAN, f32::INFINITY, -0.1, 1.1] {
            let outcome = process_event_with(
                &runtime.store,
                &mut FixedScorer(score),
                &mut runtime.engine,
                &event,
                observation(80, 7.9, event.timestamp_utc),
            )
            .unwrap();
            assert!(outcome.scoring_failed && !outcome.tier2_recommended);
            assert!(outcome.risk_score.is_finite());
            assert!(outcome.decision.triggered());
            assert_eq!(outcome.decision.action, ContainmentAction::LogOnly);
            assert!(!outcome.decision.fast_path_override);
            assert!(outcome
                .decision
                .hits
                .iter()
                .all(|hit| !hit.fast_path_override));
            assert!(outcome.containment.is_none());
            assert!(!outcome.alert_ids.is_empty());
        }
        assert!(!runtime.engine.process().is_suspended(4242));
        assert!(runtime
            .store
            .list_containment_actions(10)
            .unwrap()
            .is_empty());
        assert!(!runtime
            .store
            .binary_seen(event.process.sha256.as_ref().unwrap())
            .unwrap());
        for alert in runtime.store.list_alerts(20).unwrap() {
            assert_eq!(
                alert.tier1.unwrap().source,
                common::ipc::ScoreSource::ErrorFallback
            );
            assert_eq!(alert.action_taken, ContainmentAction::LogOnly);
            assert!(!alert.fast_path_override);
            assert!(alert.summary.contains("Tier 1 scoring failed, log only"));
        }
    }

    #[test]
    fn scorer_error_is_local_to_one_event_and_does_not_leak_diagnostics() {
        struct Once(bool);
        impl RiskScorer for Once {
            fn score(
                &mut self,
                _: &[f32; common::TIER1_FEATURE_COUNT],
            ) -> std::result::Result<f32, inference::tier1_onnx::ScorerError> {
                if std::mem::take(&mut self.0) {
                    Err(inference::tier1_onnx::ScorerError::Inference(
                        "private-fixture-path".into(),
                    ))
                } else {
                    Ok(0.1)
                }
            }
        }
        let mut runtime = ServiceRuntime::open_in_memory(temp_vault()).unwrap();
        let mut scorer = Once(true);
        let mut event = sample_event(4242, "demo.exe", r"C:\Synthetic\demo.exe", true);
        event.metrics_window_60s = Some(common::WindowMetrics60s {
            files_modified_count: 70,
            avg_written_file_entropy: 7.8,
            ..Default::default()
        });
        event.event_type = EventType::DnsQuery;
        event.network_detail = Some(common::NetworkDetail {
            remote_ip: None,
            remote_port: None,
            protocol: None,
            dns_domain: Some("offline.example".into()),
        });
        for failed in [true, false] {
            event.event_id = Uuid::new_v4();
            let outcome = process_event_with(
                &runtime.store,
                &mut scorer,
                &mut runtime.engine,
                &event,
                observation(0, 0.0, event.timestamp_utc),
            )
            .unwrap();
            assert_eq!(outcome.scoring_failed, failed);
            assert_eq!(
                runtime.store.domain_seen("offline.example").unwrap(),
                !failed
            );
            assert!(!outcome.tier2_recommended);
            assert_eq!(!outcome.alert_ids.is_empty(), failed);
            assert_eq!(
                runtime
                    .store
                    .binary_seen(event.process.sha256.as_ref().unwrap())
                    .unwrap(),
                !failed
            );
            assert!(!format!("{outcome:?}").contains("private-fixture-path"));
        }
        let alerts = runtime.store.list_alerts(10).unwrap();
        assert_eq!(alerts.len(), 1);
        assert!(alerts[0].summary.contains("fallback heuristic"));
        assert!(!alerts[0].summary.contains("private-fixture-path"));
    }

    #[test]
    fn disconnect_never_replays_guardrails_or_persists_an_action() {
        let mut runtime = ServiceRuntime::open_in_memory(temp_vault()).unwrap();
        let mut event = sample_event(4242, "demo.exe", r"C:\Synthetic\demo.exe", false);
        seed_process(&mut runtime, 4242, "demo.exe", &event.process.image_path);
        event.event_type = EventType::NetworkDisconnect;
        let result = process_event(
            &mut runtime,
            &event,
            observation(80, 7.9, event.timestamp_utc),
        )
        .unwrap();
        assert!(!result.decision.triggered());
        assert!(!result.tier2_recommended);
        assert!(runtime.store.list_alerts(10).unwrap().is_empty());
        assert!(runtime
            .store
            .list_containment_actions(10)
            .unwrap()
            .is_empty());
        assert!(!runtime.engine.process().is_suspended(4242));
    }

    #[test]
    fn ransomware_fast_path_suspends_during_learning_and_persists_ledger() {
        let vault = temp_vault();
        let mut runtime = ServiceRuntime::open_in_memory(&vault).unwrap();
        runtime
            .store
            .ensure_learning_mode_started(Utc.with_ymd_and_hms(2026, 12, 19, 4, 0, 0).unwrap())
            .unwrap();
        seed_process(
            &mut runtime,
            4242,
            "locker.exe",
            r"C:\Users\Public\locker.exe",
        );
        let event = sample_event(4242, "locker.exe", r"C:\Users\Public\locker.exe", false);
        let outcome = process_event(
            &mut runtime,
            &event,
            observation(64, 7.5, event.timestamp_utc),
        )
        .unwrap();
        assert!(outcome.decision.learning_mode);
        assert!(outcome.decision.fast_path_override);
        assert!(!outcome.tier2_recommended);
        assert!(!outcome.alert_ids.is_empty());
        assert!(runtime.engine.process().is_suspended(4242));
        let record = outcome.containment.expect("ledger row");
        assert_eq!(record.action_kind, ContainmentAction::SuspendProcessTree);
        assert_eq!(record.target_pid, Some(4242));
        assert_eq!(record.status, common::ContainmentLedgerStatus::Active);
        let listed = runtime.store.list_containment_actions(10).unwrap();
        assert_eq!(listed.len(), 1);
        let _ = fs::remove_dir_all(vault);
    }

    #[test]
    fn protected_lsass_and_csrss_are_not_contained() {
        for (pid, name, path) in [
            (512, "lsass.exe", r"C:\Windows\System32\lsass.exe"),
            (513, "csrss.exe", r"C:\Windows\System32\csrss.exe"),
        ] {
            let vault = temp_vault();
            let mut runtime = ServiceRuntime::open_in_memory(&vault).unwrap();
            seed_process(&mut runtime, pid, name, path);
            let event = sample_event(pid, name, path, true);
            let outcome = process_event(
                &mut runtime,
                &event,
                observation(80, 7.8, event.timestamp_utc),
            )
            .unwrap();
            assert!(outcome.decision.triggered());
            assert_eq!(outcome.decision.action, ContainmentAction::LogOnly);
            assert!(!outcome.decision.fast_path_override);
            assert!(!outcome.tier2_recommended);
            assert!(outcome.containment.is_none());
            assert!(outcome.containment_blocked.is_some());
            assert!(!runtime.engine.process().is_suspended(pid));
            assert!(runtime
                .store
                .list_containment_actions(10)
                .unwrap()
                .is_empty());
            let _ = fs::remove_dir_all(vault);
        }
    }

    #[test]
    fn high_tier1_score_sets_tier2_recommended() {
        let vault = temp_vault();
        let mut runtime = ServiceRuntime::open_in_memory(&vault).unwrap();
        runtime
            .store
            .ensure_learning_mode_started(Utc.with_ymd_and_hms(2026, 12, 19, 4, 0, 0).unwrap())
            .unwrap();
        let event = sample_event(4343, "tool.exe", r"C:\Apps\tool.exe", true);
        let mut scorer = FixedScorer(0.65);
        let outcome = process_event_with(
            &runtime.store,
            &mut scorer,
            &mut runtime.engine,
            &event,
            observation(0, 0.0, event.timestamp_utc),
        )
        .unwrap();
        assert!(outcome.risk_score >= ALERT_THRESHOLD);
        assert!(!outcome.decision.triggered());
        assert_eq!(outcome.alert_ids.len(), 1);
        assert_eq!(
            runtime.store.list_alerts(1).unwrap()[0]
                .tier1
                .unwrap()
                .value,
            0.65
        );
        assert!(outcome.tier2_recommended);
        assert_eq!(outcome.decision.action, ContainmentAction::LogOnly);
        assert!(!runtime.engine.process().is_suspended(4343));

        let mut low = FixedScorer(0.64);
        let benign = sample_event(100, "notepad.exe", r"C:\Windows\System32\notepad.exe", true);
        let low_outcome = process_event_with(
            &runtime.store,
            &mut low,
            &mut runtime.engine,
            &benign,
            observation(0, 0.0, benign.timestamp_utc),
        )
        .unwrap();
        assert!(!low_outcome.tier2_recommended);
        let _ = fs::remove_dir_all(vault);
    }

    #[test]
    fn heuristic_unsigned_temp_also_recommends_tier2() {
        let vault = temp_vault();
        let mut runtime = ServiceRuntime::open_in_memory(&vault).unwrap();
        let event = sample_event(4444, "dropper.exe", r"C:\Users\Public\dropper.exe", false);
        let outcome = process_event(
            &mut runtime,
            &event,
            observation(0, 0.0, event.timestamp_utc),
        )
        .unwrap();
        assert!(outcome.risk_score >= ALERT_THRESHOLD);
        assert!(outcome.tier2_recommended);
        let _ = fs::remove_dir_all(vault);
    }

    #[test]
    fn local_triage_is_bounded_and_drops_do_not_lose_alerts() {
        let vault = temp_vault();
        let mut runtime = ServiceRuntime::open_in_memory(&vault).unwrap();
        let mut rx = runtime.triage.subscribe().unwrap();
        assert!(runtime.triage.subscribe().is_none());
        let mut event = sample_event(4444, "tool.exe", r"C:\Users\Public\tool.exe", false);
        // Each start is a new program, which gets its own alert.
        event.event_type = common::EventType::ProcessStart;
        event.script_detail = Some(common::ScriptDetail {
            script_snippet_truncated: Some("private fixture".into()),
            obfuscation_score: None,
        });
        let obs = || observation(0, 0.0, event.timestamp_utc);
        let historical = process_historical_event(&mut runtime, &event, obs()).unwrap();
        assert!(!historical.tier2_recommended);
        assert!(!historical.alert_ids.is_empty());
        assert!(rx.try_recv().is_err());
        // Exited evidence still trains the baseline. Use a distinct active binary.
        event.process.sha256 = Some("d".repeat(64));
        for i in 1..=5 {
            event.event_id = Uuid::from_u128(i);
            let result = process_event(&mut runtime, &event, obs()).unwrap();
            assert!(!result.alert_ids.is_empty());
            assert!(result.tier2_recommended);
        }
        assert_eq!(runtime.triage.dropped(), 1);
        for i in 1..=4 {
            let item = rx.try_recv().unwrap();
            assert_eq!(item.event.event_id, Uuid::from_u128(i));
            assert!(item.event.script_detail.is_none());
            assert!(item.event.process.sha256.is_none());
            assert_eq!(item.triggered_rules, ["unsigned_user_writable_path"]);
            assert_eq!(item.seen_in_7day_baseline, i > 1);
        }
        event.process.command_line = Some("a".repeat(4097));
        assert!(!process_event(&mut runtime, &event, obs())
            .unwrap()
            .alert_ids
            .is_empty());
        assert!(rx.try_recv().is_err());
        assert_eq!(runtime.triage.dropped(), 2);
        drop(rx);
        event.process.command_line = None;
        process_event(&mut runtime, &event, obs()).unwrap();
        assert_eq!(runtime.triage.dropped(), 3);
        let mut replacement = runtime.triage.subscribe().unwrap();
        process_event(&mut runtime, &event, obs()).unwrap();
        assert!(replacement.try_recv().is_ok());
        let _ = fs::remove_dir_all(vault);
    }

    #[test]
    fn low_score_rule_hit_remains_eligible() {
        let vault = temp_vault();
        let mut runtime = ServiceRuntime::open_in_memory(&vault).unwrap();
        let event = sample_event(4444, "tool.exe", r"C:\Users\Public\tool.exe", false);
        let outcome = process_event_with(
            &runtime.store,
            &mut FixedScorer(0.01),
            &mut runtime.engine,
            &event,
            observation(0, 0.0, event.timestamp_utc),
        )
        .unwrap();
        assert!(outcome.decision.triggered());
        let row = runtime.store.list_alerts(1).unwrap().remove(0);
        assert_eq!(outcome.alert_ids, vec![row.id]);
        assert_eq!(row.tier1.unwrap().value, 0.01);
        assert!(outcome.tier2_recommended);
        let _ = fs::remove_dir_all(vault);
    }

    #[tokio::test(start_paused = true)]
    async fn review_is_ephemeral_and_scoped_to_the_original_alert() {
        use common::{IpcRequest, IpcResponse};
        use inference::{MockTier2Backend, Tier2Engine};
        let response = serde_json::json!({
            "verdict": "suspicious",
            "confidence": 0.8,
            "mitre_tactic": "execution",
            "recommended_action": "quarantine_file",
            "plain_english_summary": "Synthetic explanation",
            "key_indicators": ["private indicator"]
        })
        .to_string();
        fn list(runtime: &mut ServiceRuntime) -> Vec<common::AlertRecord> {
            let response = crate::handle_request(runtime, IpcRequest::ListAlerts { limit: 50 });
            let mut frame = Vec::new();
            common::write_frame(&mut frame, &response).unwrap();
            let payload = std::str::from_utf8(&frame[4..]).unwrap();
            assert!(!payload.contains("private indicator"));
            assert!(!payload.contains("quarantine_file"));
            let IpcResponse::Alerts { alerts } = common::read_frame(&mut frame.as_slice()).unwrap()
            else {
                panic!("expected alerts")
            };
            alerts
        }
        let vault = temp_vault();
        let mut runtime = ServiceRuntime::open_in_memory(&vault).unwrap();
        let task = runtime
            .triage
            .review_worker(move || Tier2Engine::new(MockTier2Backend::new(response.clone())))
            .unwrap();
        let handle = tokio::spawn(task);
        let mut event = sample_event(4444, "tool.exe", r"C:\Users\Public\tool.exe", false);
        event.event_type = common::EventType::ProcessStart;
        let obs = || observation(0, 0.0, event.timestamp_utc);
        process_event(&mut runtime, &event, obs()).unwrap();
        tokio::task::yield_now().await;
        // Polling status must neither leak model data nor consume the advisory.
        let status = crate::handle_request(&mut runtime, IpcRequest::GetStatus);
        let wire = serde_json::to_value(status).unwrap();
        assert_eq!(
            wire["review_health"]["outcomes"],
            serde_json::json!({
                "published": 1, "expired": 0, "unavailable": 0,
                "rejected": 0, "backpressure": 0
            })
        );
        let payload = wire.to_string();
        for private in [
            "Synthetic explanation",
            "private indicator",
            "quarantine_file",
            "tool.exe",
        ] {
            assert!(!payload.contains(private));
        }
        // Replay the same PID and event UUID without submitting another request.
        process_historical_event(&mut runtime, &event, obs()).unwrap();
        let rows = list(&mut runtime);
        assert_eq!(rows.len(), 2);
        assert!(rows[0].advisory.is_none());
        assert_eq!(
            rows[1].tier1.unwrap().source,
            common::ipc::ScoreSource::Heuristic
        );
        assert_eq!(
            rows[1].advisory.as_ref().unwrap().summary,
            "Synthetic explanation"
        );
        assert!(!format!("{:?}", rows[1]).contains("Synthetic explanation"));
        assert!(runtime
            .store
            .list_alerts(50)
            .unwrap()
            .iter()
            .all(|a| a.advisory.is_none()));
        assert!(runtime
            .store
            .list_containment_actions(10)
            .unwrap()
            .is_empty());
        tokio::time::advance(std::time::Duration::from_secs(300)).await;
        assert!(list(&mut runtime).iter().all(|a| a.advisory.is_none()));
        drop(runtime);
        handle.await.unwrap();
        let _ = fs::remove_dir_all(vault);
    }
}
