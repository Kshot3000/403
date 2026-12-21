//! Opt in with `queue.review_worker(|| Tier2Engine::new(backend()))`.
//! The existing worker owns deadlines, cancellation, idle release and row binding.
//! Backends must release resources on Drop. No backend starts at service boot.
use super::{worker::LocalModel, TriageCandidate};
use crate::{alert_lineage::valid_name, guardrails::GuardrailRule};
use common::Tier2TriageVerdict;
use inference::{Tier2Backend, Tier2Engine, Tier2Request, Tier2Telemetry};

fn request(item: TriageCandidate) -> Option<Tier2Request> {
    let p = item.event.process;
    let metrics = item.event.metrics_window_60s.unwrap_or_default();
    if item.alert_ids.is_empty()
        || !(0.0..=1.0).contains(&item.risk_score)
        || !(0.0..=8.0).contains(&metrics.avg_written_file_entropy)
        || !valid_name(&p.image_name)
    {
        return None;
    }

    // Only names may cross into the prompt. Fall back to the current name if
    // a chain is incomplete or a parent could be a path. Never splice a chain.
    let mut lineage = p.image_name.clone();
    if p.lineage.last() == Some(&p.image_name) && p.lineage.iter().all(|s| valid_name(s)) {
        let chain = p.lineage.join(" / ");
        if chain.len() <= inference::PATH_CAP {
            lineage = chain;
        }
    }
    Some(Tier2Request {
        risk_score: item.risk_score,
        high_signal_heuristic: !item.triggered_rules.is_empty(),
        ransomware_fast_path: item
            .triggered_rules
            .contains(&GuardrailRule::RansomwareFastPath.id()),
        triggered_rules: item
            .triggered_rules
            .into_iter()
            .map(str::to_owned)
            .collect(),
        telemetry: Tier2Telemetry {
            lineage,
            image_path: "[withheld]".into(),
            command_line: "[withheld]".into(),
            signer: "[withheld]".into(),
            is_signed: p.is_signed,
            child_spawn_rate_60s: metrics.child_processes_spawned,
            files_modified_60s: metrics.files_modified_count,
            files_renamed_60s: metrics.files_renamed_count,
            avg_written_file_entropy: metrics.avg_written_file_entropy,
            unique_external_ips_60s: metrics.unique_external_ips,
            remote_ip: "[withheld]".into(),
            remote_port: 0,
            domain: "[withheld]".into(),
            seen_in_7day_baseline: item.seen_in_7day_baseline,
        },
    })
}

impl<B: Tier2Backend> LocalModel for Tier2Engine<B> {
    async fn evaluate(&mut self, item: TriageCandidate) -> Option<Tier2TriageVerdict> {
        let request = request(item)?;
        // The engine owns the alert gate, XML escaping and schema validation.
        // No backend error or diagnostic is forwarded to the desktop.
        let verdict = self.triage(&request).await.ok()??;
        let summary = &verdict.plain_english_summary;
        if summary.trim().is_empty() || summary.chars().any(|c| c.is_control() || matches!(c,
            '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}'))
        {
            return None;
        }
        Some(verdict)
    }
}
