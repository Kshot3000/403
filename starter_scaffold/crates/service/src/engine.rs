//! Wires telemetry observations into the baseline store and guardrail engine.

use crate::baseline::{BaselineBinary, BaselineStore, NewAlert};
use crate::guardrails::{evaluate, GuardrailDecision, GuardrailObservation, GuardrailRule};
use anyhow::Result;
use chrono::{DateTime, Utc};
use common::TelemetryEvent;

/// Records baseline sightings, evaluates guardrails, and persists any alerts.
pub fn ingest_event(
    store: &BaselineStore,
    event: &TelemetryEvent,
    parent_image_name: Option<String>,
    mutation_count_3s: u32,
    avg_entropy_3s: f32,
    opened_lsass_handle: bool,
    now: DateTime<Utc>,
) -> Result<GuardrailDecision> {
    // Live starts omit SHA-256. Fill it before the baseline lookup so a
    // repeated image can be recognized. Missing files stay unhashed.
    let prepared = crate::image_hash::event_with_image_sha256(event);
    let event = prepared.as_ref();
    let observation = GuardrailObservation {
        process: event.process.clone(),
        parent_image_name,
        mutation_count_3s,
        avg_entropy_3s,
        opened_lsass_handle,
    };
    ingest_observation(
        store,
        event,
        observation,
        now,
        ObservationMode::Active,
        None,
    )
    .map(|(decision, _)| decision)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum ObservationMode {
    Active,
    Exited,
    /// Ended, and a newer program has its PID. Judged, but never learned from.
    Replaced,
    ScoringFailed,
}

pub(crate) fn ingest_observation(
    store: &BaselineStore,
    event: &TelemetryEvent,
    observation: GuardrailObservation,
    now: DateTime<Utc>,
    mode: ObservationMode,
    score: Option<common::ipc::AlertScore>,
) -> Result<(GuardrailDecision, Vec<i64>)> {
    // A failed evaluation must not teach the baseline that a new binary
    // or domain is familiar before the next successful score.
    if !matches!(
        mode,
        ObservationMode::ScoringFailed | ObservationMode::Replaced
    ) {
        store.ensure_learning_mode_started(now)?;
        store.prune_expired_baseline(now)?;

        if let Some(sha256) = event.process.sha256.as_deref() {
            store.observe_binary(
                &BaselineBinary {
                    sha256: sha256.to_string(),
                    image_path: event.process.image_path.clone(),
                    image_name: event.process.image_name.clone(),
                    is_signed: event.process.is_signed,
                    signer_name: event.process.signer_name.clone(),
                },
                now,
            )?;
        }
        if let Some(domain) = event
            .network_detail
            .as_ref()
            .and_then(|detail| detail.dns_domain.as_deref())
        {
            store.observe_domain(domain, now)?;
        }
    }
    let learning_mode = store.is_learning_mode(now)?;
    let mut decision = evaluate(&observation, learning_mode);
    // Apply the policy before persisting any alert or exposing an override.
    if mode != ObservationMode::Active {
        decision.action = common::ContainmentAction::LogOnly;
        decision.fast_path_override = false;
        for hit in &mut decision.hits {
            hit.fast_path_override = false;
            if mode == ObservationMode::ScoringFailed {
                hit.summary.push_str(" (Tier 1 scoring failed, log only)");
            }
        }
    }
    let mut ids = Vec::with_capacity(decision.hits.len());
    if decision.triggered() {
        for hit in &decision.hits {
            // Every event of a program repeats what its command line or file already
            // showed. A ransomware burst is news each time, as a freeze rests on it.
            if hit.rule != GuardrailRule::RansomwareFastPath
                && store.already_alerted(event, hit.rule.id(), &hit.summary)?
            {
                continue;
            }
            ids.push(store.insert_scored_alert(
                NewAlert {
                    event_id: &event.event_id.to_string(),
                    timestamp: event.timestamp_utc,
                    rule_id: hit.rule.id(),
                    severity: hit.rule.severity(),
                    pid: Some(event.process.pid),
                    image_name: Some(event.process.image_name.as_str()),
                    summary: &hit.summary,
                    action_taken: decision.action,
                    learning_mode,
                    fast_path_override: decision.fast_path_override,
                },
                score,
            )?);
        }
    }
    // Preserve newest-first ordering for the containment ledger.
    ids.reverse();
    Ok((decision, ids))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use common::{ContainmentAction, EventType, IntegrityLevel, ProcessInfo, TelemetryEvent};
    use uuid::Uuid;

    fn sample_event(path: &str, signed: bool, cmdline: Option<&str>) -> TelemetryEvent {
        TelemetryEvent {
            event_id: Uuid::parse_str("550e8400-e29b-41d4-a716-446655440000").unwrap(),
            timestamp_utc: Utc.with_ymd_and_hms(2026, 12, 19, 4, 0, 0).unwrap(),
            event_type: EventType::ProcessStart,
            process: ProcessInfo {
                pid: 4242,
                ppid: 1000,
                image_name: "dropper.exe".to_string(),
                image_path: path.to_string(),
                command_line: cmdline.map(ToString::to_string),
                sha256: Some("c".repeat(64)),
                is_signed: signed,
                signer_name: None,
                integrity_level: Some(IntegrityLevel::Medium),
                lineage: vec!["explorer.exe".to_string(), "dropper.exe".to_string()],
            },
            metrics_window_60s: None,
            network_detail: None,
            script_detail: None,
        }
    }

    #[test]
    fn learning_mode_logs_unsigned_temp_without_blocking() {
        let store = BaselineStore::open_in_memory().unwrap();
        let event = sample_event(r"C:\Users\Public\dropper.exe", false, Some("dropper.exe"));
        let now = event.timestamp_utc;
        let decision = ingest_event(&store, &event, None, 0, 0.0, false, now).unwrap();
        assert!(decision.learning_mode);
        assert_eq!(decision.action, ContainmentAction::LogOnly);
        assert_eq!(store.alert_count().unwrap(), 1);
        assert!(store.binary_seen(&"c".repeat(64)).unwrap());
    }

    #[test]
    fn ransomware_fast_path_suspends_during_learning_mode() {
        let store = BaselineStore::open_in_memory().unwrap();
        let event = sample_event(r"C:\Users\Public\locker.exe", false, Some("locker.exe"));
        let decision =
            ingest_event(&store, &event, None, 64, 7.5, false, event.timestamp_utc).unwrap();
        assert!(decision.fast_path_override);
        assert_eq!(decision.action, ContainmentAction::SuspendProcessTree);
        let alerts = store.list_alerts(10).unwrap();
        assert!(alerts.iter().any(|alert| alert.fast_path_override));
    }

    #[test]
    fn a_rule_alerts_once_per_process() {
        let store = BaselineStore::open_in_memory().unwrap();
        let mut event = sample_event(
            r"C:\Windows\reg.exe",
            true,
            Some(r"reg save hklm\sam s.dat"),
        );
        let ingest = |event: &TelemetryEvent| {
            ingest_event(&store, event, None, 0, 0.0, false, event.timestamp_utc).unwrap();
            store.alert_count().unwrap()
        };
        assert_eq!(ingest(&event), 1);
        event.event_type = EventType::FileWriteBurst;
        assert_eq!(ingest(&event), 1);
        // A new process that reuses the PID.
        event.event_type = EventType::ProcessStart;
        assert_eq!(ingest(&event), 2);
        // The same for a command that other rules judge.
        event.process.command_line = Some("cmd /c vssadmin delete shadows".into());
        assert_eq!(ingest(&event), 3);
        event.event_type = EventType::FileWriteBurst;
        assert_eq!(ingest(&event), 3);
    }
}
