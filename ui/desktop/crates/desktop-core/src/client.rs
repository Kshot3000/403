//! High-level desktop client over any [`IpcTransport`].

use crate::error::{DesktopError, Result};
use crate::protocol::{DesktopRequest, DesktopResponse, IncidentRecord, ModelStatus};
use crate::snapshot::DesktopSnapshot;
use crate::transport::IpcTransport;
use crate::tray::WindowMode;
use common::{
    AlertRecord, ContainmentAction, ContainmentLedgerRecord, ContainmentLedgerStatus,
    QuarantineRecord,
};

/// Desktop session: transport + last window mode.
pub struct DesktopClient<T: IpcTransport> {
    transport: T,
    window_mode: WindowMode,
    assessments_hidden: bool,
}

impl<T: IpcTransport> DesktopClient<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            window_mode: WindowMode::Visible,
            assessments_hidden: false,
        }
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }

    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    pub fn set_window_mode(&mut self, mode: WindowMode) {
        self.window_mode = mode;
    }

    pub(crate) fn set_assessments_hidden(&mut self, hidden: bool) {
        self.assessments_hidden = hidden;
    }

    pub fn window_mode(&self) -> WindowMode {
        self.window_mode
    }

    pub fn request(&mut self, request: DesktopRequest) -> Result<DesktopResponse> {
        let response = self.transport.roundtrip(&request)?;
        if let Some((action_id, expected)) = request.rollback_target() {
            match &response {
                DesktopResponse::ContainmentRolledBack { action }
                    if action.action_id == action_id
                        && action.status == ContainmentLedgerStatus::RolledBack
                        && action.rollback_error.is_none()
                        && matches!(
                            action.action_kind,
                            ContainmentAction::SuspendProcessTree
                                | ContainmentAction::BlockOutboundIp
                                | ContainmentAction::QuarantineFile
                        )
                        && expected.is_none_or(|kind| kind == action.action_kind) => {}
                DesktopResponse::RollbackRejected { error }
                    if error.action_id.as_deref() == Some(action_id) => {}
                _ => return Err(DesktopError::rollback_unconfirmed(action_id)),
            }
        }
        match &response {
            DesktopResponse::Error { message } => Err(DesktopError::Service(message.clone())),
            DesktopResponse::RollbackRejected { error } => {
                Err(DesktopError::Rollback(error.clone()))
            }
            _ => Ok(response),
        }
    }

    pub fn ping(&mut self) -> Result<String> {
        match self.request(DesktopRequest::Ping)? {
            DesktopResponse::Pong { service_name } => Ok(service_name),
            other => Err(DesktopError::Protocol(format!("unexpected ping {other:?}"))),
        }
    }

    pub fn snapshot(&mut self) -> DesktopSnapshot {
        match self.try_snapshot() {
            Ok(snapshot) => snapshot,
            Err(_) => {
                let mut snapshot = DesktopSnapshot::disconnected();
                snapshot.window_mode = self.window_mode;
                snapshot.assessments_hidden = self.assessments_hidden;
                snapshot.refresh_tray();
                snapshot
            }
        }
    }

    fn try_snapshot(&mut self) -> Result<DesktopSnapshot> {
        let (learning_mode, learning_remaining_secs, alert_count, service_name, review_health) =
            match self.request(DesktopRequest::GetStatus)? {
                DesktopResponse::Status {
                    service_name,
                    learning_mode,
                    learning_remaining_secs,
                    alert_count,
                    review_health,
                } => (
                    learning_mode,
                    learning_remaining_secs,
                    alert_count,
                    service_name,
                    review_health,
                ),
                other => {
                    return Err(DesktopError::Protocol(format!(
                        "unexpected status {other:?}"
                    )))
                }
            };

        let mut incidents = match self.request(DesktopRequest::ListIncidents { limit: 50 }) {
            Ok(DesktopResponse::Incidents { incidents }) => incidents,
            Ok(_) | Err(_) => self.incidents_from_alerts()?,
        };
        let quarantine = match self.request(DesktopRequest::ListQuarantine)? {
            DesktopResponse::Quarantine { entries } => entries,
            other => {
                return Err(DesktopError::Protocol(format!(
                    "unexpected quarantine {other:?}"
                )))
            }
        };
        let containment_actions =
            match self.request(DesktopRequest::ListContainmentActions { limit: 50 })? {
                DesktopResponse::ContainmentActions { actions } => actions,
                other => {
                    return Err(DesktopError::Protocol(format!(
                        "unexpected containment ledger {other:?}"
                    )))
                }
            };
        overlay_ledger(&mut incidents, &containment_actions);
        let model = match self.request(DesktopRequest::GetModelStatus) {
            Ok(DesktopResponse::ModelStatus { status }) => status,
            _ => ModelStatus::offline_fallback(),
        };

        // Probe last so an older service can still supply the baseline snapshot.
        // Never retain a previous result or use model filenames as evidence.
        let scoring_health = match self.request(DesktopRequest::GetScoringHealth) {
            Ok(DesktopResponse::ScoringHealth(health)) if health.consistent() => Some(health),
            // A legacy service can close the pipe on an unknown operation.
            // Only retain the other status fields if it still answers Ping.
            Err(err) if err.is_disconnect() => {
                if self.ping()? != service_name {
                    return Err(DesktopError::Disconnected);
                }
                None
            }
            _ => None,
        };
        // Both ListIncidents and the older ListAlerts projection pass here.
        // Strip both representations before any snapshot reaches the WebView.
        if self.assessments_hidden {
            for incident in &mut incidents {
                incident.alert.advisory = None;
                incident.tier2_verdict = None;
                incident.tier2_summary = None;
            }
        }
        let mut snapshot = DesktopSnapshot {
            assessments_hidden: self.assessments_hidden,
            scoring_health,
            review_health,
            product: "403".into(),
            ui_binary: common::UI_BINARY.into(),
            service_name,
            pipe_name: common::IPC_PIPE_NAME.into(),
            vault_dir: common::QUARANTINE_VAULT_DIR.into(),
            connected: true,
            learning_mode,
            learning_remaining_secs,
            alert_count,
            tray_state: crate::tray::TrayState::ScoringUnavailable,
            protection_label: String::new(),
            window_mode: self.window_mode,
            ram_budget_mb: self.window_mode.ram_budget_mb(),
            incidents,
            quarantine,
            containment_actions,
            model,
        };
        snapshot.refresh_tray();
        Ok(snapshot)
    }

    fn incidents_from_alerts(&mut self) -> Result<Vec<IncidentRecord>> {
        let alerts = match self.request(DesktopRequest::ListAlerts { limit: 50 })? {
            DesktopResponse::Alerts { alerts } => alerts,
            other => {
                return Err(DesktopError::Protocol(format!(
                    "unexpected alerts {other:?}"
                )))
            }
        };
        Ok(alerts.into_iter().map(incident_from_alert).collect())
    }

    pub fn list_containment_actions(&mut self, limit: u32) -> Result<Vec<ContainmentLedgerRecord>> {
        match self.request(DesktopRequest::ListContainmentActions { limit })? {
            DesktopResponse::ContainmentActions { actions } => Ok(actions),
            other => Err(DesktopError::Protocol(format!(
                "unexpected containment ledger {other:?}"
            ))),
        }
    }

    pub fn rollback_containment(&mut self, action_id: &str) -> Result<ContainmentLedgerRecord> {
        rolled_back(self.request(DesktopRequest::RollbackContainment {
            action_id: action_id.to_string(),
        })?)
    }

    pub fn resume_process(&mut self, action_id: &str) -> Result<ContainmentLedgerRecord> {
        rolled_back(self.request(DesktopRequest::ResumeProcess {
            action_id: action_id.to_string(),
        })?)
    }

    pub fn remove_firewall_rule(&mut self, action_id: &str) -> Result<ContainmentLedgerRecord> {
        rolled_back(self.request(DesktopRequest::RemoveFirewallRule {
            action_id: action_id.to_string(),
        })?)
    }

    pub fn restore_quarantine(&mut self, action_id: &str) -> Result<ContainmentLedgerRecord> {
        rolled_back(self.request(DesktopRequest::RestoreQuarantine {
            action_id: action_id.to_string(),
        })?)
    }
}

fn rolled_back(response: DesktopResponse) -> Result<ContainmentLedgerRecord> {
    match response {
        DesktopResponse::ContainmentRolledBack { action } => Ok(action),
        _ => Err(DesktopError::Protocol(
            "unexpected rollback response".into(),
        )),
    }
}

fn overlay_ledger(incidents: &mut [IncidentRecord], actions: &[ContainmentLedgerRecord]) {
    for incident in incidents {
        incident.suspended = false;
        incident.firewall_rule = None;
        incident.quarantine_id = None;
        for action in actions.iter().filter(|action| {
            action.status == ContainmentLedgerStatus::Active
                && action.alert_id == Some(incident.alert.id)
        }) {
            match action.action_kind {
                ContainmentAction::SuspendProcessTree => incident.suspended = true,
                ContainmentAction::BlockOutboundIp => {
                    incident.firewall_rule = action.firewall_rule.clone();
                }
                ContainmentAction::QuarantineFile => {
                    incident.quarantine_id = action
                        .vault_id
                        .as_deref()
                        .and_then(|id| id.parse::<i64>().ok());
                }
                ContainmentAction::LogOnly | ContainmentAction::PromptUser => {}
            }
        }
    }
}

/// Best-effort incident mapping when the service only returns [`AlertRecord`].
pub fn incident_from_alert(mut alert: AlertRecord) -> IncidentRecord {
    let risk_score = alert
        .tier1
        .map(|score| score.value)
        .filter(|value| (0.0..=1.0).contains(value));
    let pid = alert.pid;
    let suspended = alert.action_taken == ContainmentAction::SuspendProcessTree;
    let firewall_rule = if alert.action_taken == ContainmentAction::BlockOutboundIp {
        pid.map(|pid| format!("{}{pid}", common::FIREWALL_RULE_PREFIX))
    } else {
        None
    };
    let advisory = alert.advisory.take();
    IncidentRecord {
        tier2_verdict: advisory.as_ref().map(|note| {
            match note.verdict {
                common::VerdictLevel::Benign => "benign",
                common::VerdictLevel::Suspicious => "suspicious",
                common::VerdictLevel::Malicious => "malicious",
            }
            .to_owned()
        }),
        tier2_summary: advisory.map(|note| note.summary),
        risk_score,
        suspended,
        firewall_rule,
        quarantine_id: None,
        alert,
    }
}

/// Restore helper used by tests that exercise the real vault crate.
pub fn restore_from_vault(
    vault: &mut containment::QuarantineVault,
    vault_id: &str,
) -> containment::Result<containment::VaultManifest> {
    vault.restore(vault_id, false)
}

pub fn quarantine_inventory_paths(entries: &[QuarantineRecord]) -> Vec<String> {
    entries
        .iter()
        .map(|entry| entry.vault_path.clone())
        .collect()
}

#[cfg(test)]
mod advisory_tests {
    use super::*;

    #[test]
    fn risk_is_independent_of_severity_and_current_backend() {
        let mut alert = crate::mock::MockService::seeded().incidents[0]
            .alert
            .clone();
        alert.severity = "critical".into();
        alert.action_taken = ContainmentAction::LogOnly;
        for (value, expected) in [(0.012, Some(0.012)), (1.1, None)] {
            alert.tier1 = Some(common::ipc::AlertScore {
                value,
                source: common::ipc::ScoreSource::Heuristic,
            });
            let row = incident_from_alert(alert.clone());
            assert_eq!(row.risk_score, expected);
            assert_eq!(
                crate::tray::derive_tray_state(true, &[row], &[]),
                crate::tray::TrayState::TriageActive
            );
        }
    }

    #[test]
    fn optional_assessment_preserves_original_alert_and_actions() {
        let mut alert = crate::mock::MockService::seeded().incidents[0]
            .alert
            .clone();
        let legacy = serde_json::to_value(&alert).unwrap();
        assert!(legacy.get("advisory").is_none());
        assert!(legacy.get("tier1").is_none());
        let before = incident_from_alert(serde_json::from_value(legacy).unwrap());
        assert_eq!(before.risk_score, None);
        assert!(before.tier2_summary.is_none() && before.tier2_verdict.is_none());
        alert.advisory = Some(common::ipc::AlertAdvisory {
            verdict: common::VerdictLevel::Benign,
            summary: "Synthetic assessment".into(),
        });
        let after = incident_from_alert(alert);
        assert_eq!(after.tier2_summary.as_deref(), Some("Synthetic assessment"));
        assert_eq!(after.tier2_verdict.as_deref(), Some("benign"));
        assert_eq!(before.alert, after.alert);
        assert_eq!(before.suspended, after.suspended);
        assert_eq!(before.risk_score, after.risk_score);
    }
}
