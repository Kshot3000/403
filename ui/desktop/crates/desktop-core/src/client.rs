//! High-level desktop client over any [`IpcTransport`].

use crate::error::{DesktopError, Result};
use crate::protocol::{DesktopRequest, DesktopResponse, IncidentRecord, ModelStatus};
use crate::snapshot::DesktopSnapshot;
use crate::transport::IpcTransport;
use crate::tray::WindowMode;
use common::{AlertRecord, ContainmentAction, QuarantineRecord};

/// Desktop session: transport + last window mode.
pub struct DesktopClient<T: IpcTransport> {
    transport: T,
    window_mode: WindowMode,
}

impl<T: IpcTransport> DesktopClient<T> {
    pub fn new(transport: T) -> Self {
        Self {
            transport,
            window_mode: WindowMode::Visible,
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

    pub fn window_mode(&self) -> WindowMode {
        self.window_mode
    }

    pub fn request(&mut self, request: DesktopRequest) -> Result<DesktopResponse> {
        let response = self.transport.roundtrip(&request)?;
        if let DesktopResponse::Error { message } = &response {
            return Err(DesktopError::Service(message.clone()));
        }
        Ok(response)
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
                snapshot.refresh_tray();
                snapshot
            }
        }
    }

    fn try_snapshot(&mut self) -> Result<DesktopSnapshot> {
        let (learning_mode, learning_remaining_secs, alert_count, service_name) =
            match self.request(DesktopRequest::GetStatus)? {
                DesktopResponse::Status {
                    service_name,
                    learning_mode,
                    learning_remaining_secs,
                    alert_count,
                } => (
                    learning_mode,
                    learning_remaining_secs,
                    alert_count,
                    service_name,
                ),
                other => {
                    return Err(DesktopError::Protocol(format!(
                        "unexpected status {other:?}"
                    )))
                }
            };

        let incidents = match self.request(DesktopRequest::ListIncidents { limit: 50 }) {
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
        let model = match self.request(DesktopRequest::GetModelStatus) {
            Ok(DesktopResponse::ModelStatus { status }) => status,
            _ => ModelStatus {
                offline: true,
                cloud_calls: false,
                tier1_model: "tier1_classifier.onnx".into(),
                tier1_loaded: false,
                tier2_model: "Llama-3.2-3B-Instruct-Q4_K_M.gguf".into(),
                tier2_loaded: false,
                models_dir: r"C:\ProgramData\403\models".into(),
            },
        };

        let mut snapshot = DesktopSnapshot {
            product: "403".into(),
            ui_binary: common::UI_BINARY.into(),
            service_name,
            pipe_name: common::IPC_PIPE_NAME.into(),
            vault_dir: common::QUARANTINE_VAULT_DIR.into(),
            connected: true,
            learning_mode,
            learning_remaining_secs,
            alert_count,
            tray_state: crate::tray::TrayState::Protected,
            protection_label: String::new(),
            window_mode: self.window_mode,
            ram_budget_mb: self.window_mode.ram_budget_mb(),
            incidents,
            quarantine,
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

    pub fn resume_process(&mut self, pid: u32) -> Result<String> {
        rollback_detail(self.request(DesktopRequest::ResumeProcess { pid })?)
    }

    pub fn remove_firewall_rule(&mut self, pid: u32) -> Result<String> {
        rollback_detail(self.request(DesktopRequest::RemoveFirewallRule { pid })?)
    }

    pub fn restore_quarantine(&mut self, id: i64) -> Result<String> {
        rollback_detail(self.request(DesktopRequest::RestoreQuarantine { id })?)
    }
}

fn rollback_detail(response: DesktopResponse) -> Result<String> {
    match response {
        DesktopResponse::Rollback { detail, .. } => Ok(detail),
        other => Err(DesktopError::Protocol(format!(
            "unexpected rollback {other:?}"
        ))),
    }
}

/// Best-effort incident mapping when the service only returns [`AlertRecord`].
pub fn incident_from_alert(alert: AlertRecord) -> IncidentRecord {
    let risk_score = match alert.severity.to_ascii_lowercase().as_str() {
        "critical" => 0.95,
        "high" => 0.85,
        "medium" => 0.70,
        "low" => 0.40,
        other => other.parse::<f32>().unwrap_or(0.50).clamp(0.0, 1.0),
    };
    let pid = alert.pid;
    let suspended = alert.action_taken == ContainmentAction::SuspendProcessTree;
    let firewall_rule = if alert.action_taken == ContainmentAction::BlockOutboundIp {
        pid.map(|pid| format!("{}{pid}", common::FIREWALL_RULE_PREFIX))
    } else {
        None
    };
    IncidentRecord {
        tier2_summary: Some(alert.summary.clone()),
        tier2_verdict: None,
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
