//! Deterministic in-memory `403Service` used by Linux tests and the UI mock.

use crate::protocol::{DesktopRequest, DesktopResponse, IncidentRecord, ModelStatus};
use common::{
    is_protected_os_pid, AlertRecord, ContainmentAction, QuarantineRecord, FIREWALL_RULE_PREFIX,
    QUARANTINE_VAULT_DIR, SERVICE_NAME,
};

/// Seeded mock service state.
#[derive(Debug, Clone)]
pub struct MockService {
    pub connected: bool,
    pub learning_mode: bool,
    pub learning_remaining_secs: u64,
    pub incidents: Vec<IncidentRecord>,
    pub quarantine: Vec<QuarantineRecord>,
    pub firewall_rules: Vec<String>,
    pub suspended_pids: Vec<u32>,
}

impl Default for MockService {
    fn default() -> Self {
        Self::seeded()
    }
}

impl MockService {
    pub fn seeded() -> Self {
        let ransomware = AlertRecord {
            id: 1,
            event_id: "550e8400-e29b-41d4-a716-446655440001".into(),
            timestamp_utc: "2026-12-19T07:00:00Z".into(),
            rule_id: "ransomware_burst".into(),
            severity: "critical".into(),
            pid: Some(4242),
            image_name: Some("locker.exe".into()),
            summary: "Unsigned binary wrote high-entropy files in a short burst.".into(),
            action_taken: ContainmentAction::SuspendProcessTree,
            learning_mode: false,
            fast_path_override: true,
        };
        let powershell = AlertRecord {
            id: 2,
            event_id: "550e8400-e29b-41d4-a716-446655440002".into(),
            timestamp_utc: "2026-12-19T07:05:00Z".into(),
            rule_id: "encoded_powershell_entropy".into(),
            severity: "high".into(),
            pid: Some(5100),
            image_name: Some("powershell.exe".into()),
            summary: "Encoded PowerShell launched from a user-writable folder.".into(),
            action_taken: ContainmentAction::BlockOutboundIp,
            learning_mode: false,
            fast_path_override: false,
        };
        let dropper = AlertRecord {
            id: 3,
            event_id: "550e8400-e29b-41d4-a716-446655440003".into(),
            timestamp_utc: "2026-12-19T07:08:00Z".into(),
            rule_id: "unsigned_temp_binary".into(),
            severity: "high".into(),
            pid: Some(6200),
            image_name: Some("dropper.exe".into()),
            summary: "Unsigned dropper quarantined from a public folder.".into(),
            action_taken: ContainmentAction::QuarantineFile,
            learning_mode: false,
            fast_path_override: false,
        };

        Self {
            connected: true,
            learning_mode: true,
            learning_remaining_secs: 86_400,
            incidents: vec![
                IncidentRecord {
                    alert: ransomware,
                    risk_score: 0.94,
                    tier2_verdict: Some("malicious".into()),
                    tier2_summary: Some(
                        "A process wrote many high-entropy files in a few seconds.".into(),
                    ),
                    suspended: true,
                    firewall_rule: Some(format!("{FIREWALL_RULE_PREFIX}4242")),
                    quarantine_id: None,
                },
                IncidentRecord {
                    alert: powershell,
                    risk_score: 0.81,
                    tier2_verdict: Some("suspicious".into()),
                    tier2_summary: Some(
                        "Encoded PowerShell started and then reached an unfamiliar address.".into(),
                    ),
                    suspended: false,
                    firewall_rule: Some(format!("{FIREWALL_RULE_PREFIX}5100")),
                    quarantine_id: None,
                },
                IncidentRecord {
                    alert: dropper,
                    risk_score: 0.88,
                    tier2_verdict: Some("malicious".into()),
                    tier2_summary: Some(
                        "An unsigned file from a public folder was isolated in the vault.".into(),
                    ),
                    suspended: false,
                    firewall_rule: None,
                    quarantine_id: Some(11),
                },
            ],
            quarantine: vec![QuarantineRecord {
                id: 11,
                original_path: r"C:\Users\Public\dropper.exe".into(),
                vault_path: format!(r"{QUARANTINE_VAULT_DIR}\11.bin"),
                sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
                quarantined_at_utc: "2026-12-19T07:08:01Z".into(),
                restored: false,
            }],
            firewall_rules: vec![
                format!("{FIREWALL_RULE_PREFIX}4242"),
                format!("{FIREWALL_RULE_PREFIX}5100"),
            ],
            suspended_pids: vec![4242],
        }
    }

    pub fn handle(&mut self, request: DesktopRequest) -> DesktopResponse {
        match request {
            DesktopRequest::Ping => DesktopResponse::Pong {
                service_name: SERVICE_NAME.to_string(),
            },
            DesktopRequest::GetStatus => DesktopResponse::Status {
                service_name: SERVICE_NAME.to_string(),
                learning_mode: self.learning_mode,
                learning_remaining_secs: self.learning_remaining_secs,
                alert_count: self.incidents.len() as u64,
            },
            DesktopRequest::ListAlerts { limit } => DesktopResponse::Alerts {
                alerts: self
                    .incidents
                    .iter()
                    .take(limit.max(1) as usize)
                    .map(|incident| incident.alert.clone())
                    .collect(),
            },
            DesktopRequest::ListQuarantine => DesktopResponse::Quarantine {
                entries: self.quarantine.clone(),
            },
            DesktopRequest::ListIncidents { limit } => DesktopResponse::Incidents {
                incidents: self
                    .incidents
                    .iter()
                    .take(limit.max(1) as usize)
                    .cloned()
                    .collect(),
            },
            DesktopRequest::ResumeProcess { pid } => self.resume(pid),
            DesktopRequest::RemoveFirewallRule { pid } => self.remove_rule(pid),
            DesktopRequest::RestoreQuarantine { id } => self.restore(id),
            DesktopRequest::GetModelStatus => DesktopResponse::ModelStatus {
                status: ModelStatus {
                    offline: true,
                    cloud_calls: false,
                    tier1_model: "tier1_classifier.onnx".into(),
                    tier1_loaded: true,
                    tier2_model: "Llama-3.2-3B-Instruct-Q4_K_M.gguf".into(),
                    tier2_loaded: false,
                    models_dir: r"C:\ProgramData\403\models".into(),
                },
            },
        }
    }

    fn resume(&mut self, pid: u32) -> DesktopResponse {
        if is_protected_os_pid(pid) {
            return DesktopResponse::Error {
                message: format!("refusing to resume protected PID {pid}"),
            };
        }
        if !self.suspended_pids.contains(&pid) {
            return DesktopResponse::Error {
                message: format!("PID {pid} is not suspended"),
            };
        }
        self.suspended_pids.retain(|value| *value != pid);
        for incident in &mut self.incidents {
            if incident.alert.pid == Some(pid) {
                incident.suspended = false;
            }
        }
        DesktopResponse::Rollback {
            action: "resume_process".into(),
            detail: format!("resumed PID {pid}"),
        }
    }

    fn remove_rule(&mut self, pid: u32) -> DesktopResponse {
        let name = format!("{FIREWALL_RULE_PREFIX}{pid}");
        if !self.firewall_rules.iter().any(|rule| rule == &name) {
            return DesktopResponse::Error {
                message: format!("firewall rule {name} is not present"),
            };
        }
        self.firewall_rules.retain(|rule| rule != &name);
        for incident in &mut self.incidents {
            if incident.firewall_rule.as_deref() == Some(name.as_str()) {
                incident.firewall_rule = None;
            }
        }
        DesktopResponse::Rollback {
            action: "remove_firewall_rule".into(),
            detail: format!("removed {name}"),
        }
    }

    fn restore(&mut self, id: i64) -> DesktopResponse {
        let Some(entry) = self.quarantine.iter_mut().find(|entry| entry.id == id) else {
            return DesktopResponse::Error {
                message: format!("quarantine id {id} was not found"),
            };
        };
        if entry.restored {
            return DesktopResponse::Error {
                message: format!("quarantine id {id} is already restored"),
            };
        }
        entry.restored = true;
        let original = entry.original_path.clone();
        for incident in &mut self.incidents {
            if incident.quarantine_id == Some(id) {
                incident.quarantine_id = None;
            }
        }
        DesktopResponse::Rollback {
            action: "restore_quarantine".into(),
            detail: format!("restored {original} from {QUARANTINE_VAULT_DIR}"),
        }
    }
}
