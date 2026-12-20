//! Optional in-process handoff. No prompt building, inference or action authority.
use crate::pipeline::PipelineOutcome;
use common::{ProcessInfo, TelemetryEvent};
use tokio::sync::mpsc;

pub mod worker;

const CAPACITY: usize = 4;

/// Untrusted local data. The worker must sanitize fields before prompt assembly.
/// Deliberately neither Debug nor Serialize.
pub struct TriageCandidate {
    queued_at: tokio::time::Instant,
    pub event: TelemetryEvent,
    pub risk_score: f32,
    pub triggered_rules: Vec<&'static str>,
    pub seen_in_7day_baseline: bool,
}

#[derive(Default)]
pub struct TriageQueue {
    sender: Option<mpsc::Sender<TriageCandidate>>,
    dropped: u64,
}

impl TriageQueue {
    /// One consumer at a time. No channel or telemetry copies until subscribed.
    pub fn subscribe(&mut self) -> Option<mpsc::Receiver<TriageCandidate>> {
        if self.sender.as_ref().is_some_and(|tx| !tx.is_closed()) {
            return None;
        }
        let (tx, rx) = mpsc::channel(CAPACITY);
        self.sender = Some(tx);
        Some(rx)
    }

    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    pub(crate) fn offer(&mut self, event: &TelemetryEvent, outcome: &PipelineOutcome) {
        let Some(sender) = &self.sender else { return };
        let Ok(permit) = sender.try_reserve() else {
            self.dropped = self.dropped.saturating_add(1);
            return;
        };
        let p = &event.process;
        let network = event.network_detail.as_ref();
        // Reject oversized input intact. Truncation can change command meaning.
        if p.lineage.len() > 20
            || p.lineage.iter().any(|s| s.len() > 256)
            || p.image_name.len() > 256
            || p.image_path.len() > 1024
            || p.command_line.as_ref().is_some_and(|s| s.len() > 4096)
            || p.signer_name.as_ref().is_some_and(|s| s.len() > 256)
            || network.is_some_and(|n| {
                n.remote_ip.as_ref().is_some_and(|s| s.len() > 64)
                    || n.dns_domain.as_ref().is_some_and(|s| s.len() > 256)
            })
        {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        permit.send(TriageCandidate {
            queued_at: tokio::time::Instant::now(),
            event: TelemetryEvent {
                event_id: event.event_id,
                timestamp_utc: event.timestamp_utc,
                event_type: event.event_type,
                process: ProcessInfo {
                    pid: p.pid,
                    ppid: p.ppid,
                    image_name: p.image_name.clone(),
                    image_path: p.image_path.clone(),
                    command_line: p.command_line.clone(),
                    sha256: None,
                    is_signed: p.is_signed,
                    signer_name: p.signer_name.clone(),
                    integrity_level: p.integrity_level,
                    lineage: p.lineage.clone(),
                },
                metrics_window_60s: event.metrics_window_60s.clone(),
                network_detail: event.network_detail.clone(),
                script_detail: None,
            },
            risk_score: outcome.risk_score,
            triggered_rules: outcome
                .decision
                .hits
                .iter()
                .map(|hit| hit.rule.id())
                .collect(),
            seen_in_7day_baseline: outcome.seen_in_7day_baseline,
        });
    }
}
