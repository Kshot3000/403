//! Deterministic in-memory `403Service` used by Linux tests and the UI mock.

use crate::protocol::{DesktopRequest, DesktopResponse, IncidentRecord, ModelStatus};
use common::{
    is_protected_os_pid, AlertRecord, ContainmentAction, ContainmentLedgerRecord,
    ContainmentLedgerStatus, IpcRollbackError, QuarantineRecord, FIREWALL_RULE_PREFIX,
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
    pub containment_actions: Vec<ContainmentLedgerRecord>,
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
            rule_id: "ransomware_fast_path".into(),
            severity: "critical".into(),
            pid: Some(4242),
            image_name: Some("locker.exe".into()),
            lineage: vec![
                "explorer.exe".into(),
                "archive.exe".into(),
                "locker.exe".into(),
            ],
            summary: "Unsigned binary wrote high-entropy files in a short burst.".into(),
            action_taken: ContainmentAction::SuspendProcessTree,
            learning_mode: false,
            fast_path_override: true,
            advisory: None,
            tier1: None,
        };
        let powershell = AlertRecord {
            id: 2,
            event_id: "550e8400-e29b-41d4-a716-446655440002".into(),
            timestamp_utc: "2026-12-19T07:05:00Z".into(),
            rule_id: "encoded_powershell_entropy".into(),
            severity: "high".into(),
            pid: Some(5100),
            image_name: Some("powershell.exe".into()),
            lineage: vec![
                "explorer.exe".into(),
                "document.exe".into(),
                "powershell.exe".into(),
            ],
            summary: "Encoded PowerShell launched from a user-writable folder.".into(),
            action_taken: ContainmentAction::BlockOutboundIp,
            learning_mode: false,
            fast_path_override: false,
            advisory: None,
            tier1: None,
        };
        let dropper = AlertRecord {
            id: 3,
            event_id: "550e8400-e29b-41d4-a716-446655440003".into(),
            timestamp_utc: "2026-12-19T07:08:00Z".into(),
            rule_id: "unsigned_user_writable_path".into(),
            severity: "high".into(),
            pid: Some(6200),
            image_name: Some("dropper.exe".into()),
            lineage: vec![],
            summary: "Unsigned dropper quarantined from a public folder.".into(),
            action_taken: ContainmentAction::QuarantineFile,
            learning_mode: false,
            fast_path_override: false,
            advisory: None,
            tier1: None,
        };

        Self {
            connected: true,
            learning_mode: true,
            learning_remaining_secs: 86_400,
            incidents: vec![
                IncidentRecord {
                    alert: ransomware,
                    risk_score: Some(0.94),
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
                    risk_score: Some(0.81),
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
                    risk_score: Some(0.88),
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
            containment_actions: vec![
                ledger_record(
                    "act-suspend-4242",
                    Some(1),
                    "550e8400-e29b-41d4-a716-446655440001",
                    ContainmentAction::SuspendProcessTree,
                    Some(4242),
                    None,
                    Some(r"C:\Users\Public\locker.exe"),
                    None,
                    None,
                    "2026-12-19T07:00:00Z",
                    r#"{"kind":"suspended","pids":[4242],"root_pid":4242}"#,
                ),
                ledger_record(
                    "act-fw-4242",
                    Some(1),
                    "550e8400-e29b-41d4-a716-446655440001",
                    ContainmentAction::BlockOutboundIp,
                    Some(4242),
                    Some("203.0.113.10"),
                    Some(r"C:\Users\Public\locker.exe"),
                    None,
                    Some(&format!("{FIREWALL_RULE_PREFIX}4242")),
                    "2026-12-19T07:00:01Z",
                    r#"{"kind":"firewall","rule_name":"403-Block-4242"}"#,
                ),
                ledger_record(
                    "act-fw-5100",
                    Some(2),
                    "550e8400-e29b-41d4-a716-446655440002",
                    ContainmentAction::BlockOutboundIp,
                    Some(5100),
                    Some("198.51.100.24"),
                    Some(r"C:\Users\Public\powershell.exe"),
                    None,
                    Some(&format!("{FIREWALL_RULE_PREFIX}5100")),
                    "2026-12-19T07:05:00Z",
                    r#"{"kind":"firewall","rule_name":"403-Block-5100"}"#,
                ),
                ledger_record(
                    "act-q-11",
                    Some(3),
                    "550e8400-e29b-41d4-a716-446655440003",
                    ContainmentAction::QuarantineFile,
                    Some(6200),
                    None,
                    Some(r"C:\Users\Public\dropper.exe"),
                    Some("11"),
                    None,
                    "2026-12-19T07:08:01Z",
                    r#"{"kind":"quarantine","vault_id":"11"}"#,
                ),
            ],
            firewall_rules: vec![
                format!("{FIREWALL_RULE_PREFIX}4242"),
                format!("{FIREWALL_RULE_PREFIX}5100"),
            ],
            suspended_pids: vec![4242],
        }
    }

    pub fn handle(&mut self, request: DesktopRequest) -> DesktopResponse {
        match request {
            DesktopRequest::GetAlertTree { alert_id, event_id } => {
                use common::ipc::{AlertTree, ProcessBranch};
                let tree = self
                    .incidents
                    .iter()
                    .find(|i| i.alert.id == alert_id && i.alert.event_id == event_id)
                    .and_then(|row| row.alert.image_name.clone())
                    .map(|image_name| AlertTree {
                        nodes: vec![
                            ProcessBranch {
                                image_name,
                                parent: None,
                            },
                            ProcessBranch {
                                image_name: "helper.exe".into(),
                                parent: Some(0),
                            },
                            ProcessBranch {
                                image_name: "worker.exe".into(),
                                parent: Some(1),
                            },
                        ],
                        partial: false,
                    });
                DesktopResponse::AlertTree { tree }
            }
            DesktopRequest::Ping => DesktopResponse::Pong {
                service_name: SERVICE_NAME.to_string(),
            },
            DesktopRequest::GetScoringHealth => {
                DesktopResponse::ScoringHealth(crate::protocol::ScoringHealth {
                    backend: common::ipc::ScoringBackend::Heuristic,
                    heuristic_reason: Some(common::ipc::HeuristicReason::HeuristicOnly),
                    evaluations: 0,
                    scoring_failures: 0,
                    last_score_failed: None,
                })
            }
            DesktopRequest::GetStatus => DesktopResponse::Status {
                service_name: SERVICE_NAME.to_string(),
                learning_mode: self.learning_mode,
                learning_remaining_secs: self.learning_remaining_secs,
                alert_count: self.incidents.len() as u64,
                review_health: Some(common::ipc::ReviewHealth {
                    state: common::ipc::ReviewState::Off,
                    queued: 0,
                    admission_drops: 0,
                    outcomes: None,
                }),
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
            DesktopRequest::ListContainmentActions { limit } => {
                DesktopResponse::ContainmentActions {
                    actions: self
                        .containment_actions
                        .iter()
                        .take(limit.max(1) as usize)
                        .cloned()
                        .collect(),
                }
            }
            DesktopRequest::RollbackContainment { action_id } => self.rollback(&action_id, None),
            DesktopRequest::ResumeProcess { action_id } => {
                self.rollback(&action_id, Some(ContainmentAction::SuspendProcessTree))
            }
            DesktopRequest::RemoveFirewallRule { action_id } => {
                self.rollback(&action_id, Some(ContainmentAction::BlockOutboundIp))
            }
            DesktopRequest::RestoreQuarantine { action_id } => {
                self.rollback(&action_id, Some(ContainmentAction::QuarantineFile))
            }
            DesktopRequest::ListIncidents { limit } => DesktopResponse::Incidents {
                incidents: self
                    .incidents
                    .iter()
                    .take(limit.max(1) as usize)
                    .cloned()
                    .collect(),
            },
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

    fn rollback(
        &mut self,
        action_id: &str,
        expected: Option<ContainmentAction>,
    ) -> DesktopResponse {
        let Some(index) = self
            .containment_actions
            .iter()
            .position(|action| action.action_id == action_id)
        else {
            return rejected(
                action_id,
                "unknown_action",
                format!("unknown containment action id {action_id}"),
            );
        };

        let record = self.containment_actions[index].clone();
        if record.status == ContainmentLedgerStatus::RolledBack {
            return rejected(
                action_id,
                "already_rolled_back",
                format!("action {action_id} was already rolled back"),
            );
        }
        if let Some(expected) = expected {
            if record.action_kind != expected {
                return rejected(
                    action_id,
                    "kind_mismatch",
                    format!(
                        "action {action_id} is {:?}, expected {:?}",
                        record.action_kind, expected
                    ),
                );
            }
        }

        match record.action_kind {
            ContainmentAction::SuspendProcessTree => {
                if let Some(pid) = record.target_pid {
                    if is_protected_os_pid(pid) {
                        return rejected(
                            action_id,
                            "rollback_failed",
                            format!("refusing to resume protected PID {pid}"),
                        );
                    }
                    self.suspended_pids.retain(|value| *value != pid);
                    for incident in &mut self.incidents {
                        if incident.alert.pid == Some(pid) {
                            incident.suspended = false;
                        }
                    }
                }
            }
            ContainmentAction::BlockOutboundIp => {
                if let Some(rule) = record.firewall_rule.clone() {
                    self.firewall_rules.retain(|name| name != &rule);
                    for incident in &mut self.incidents {
                        if incident.firewall_rule.as_deref() == Some(rule.as_str()) {
                            incident.firewall_rule = None;
                        }
                    }
                }
            }
            ContainmentAction::QuarantineFile => {
                if let Some(vault_id) = record.vault_id.as_deref() {
                    if let Ok(id) = vault_id.parse::<i64>() {
                        if let Some(entry) = self.quarantine.iter_mut().find(|entry| entry.id == id)
                        {
                            entry.restored = true;
                        }
                        for incident in &mut self.incidents {
                            if incident.quarantine_id == Some(id) {
                                incident.quarantine_id = None;
                            }
                        }
                    }
                }
            }
            ContainmentAction::LogOnly | ContainmentAction::PromptUser => {}
        }

        let rolled_back = ContainmentLedgerRecord {
            status: ContainmentLedgerStatus::RolledBack,
            rollback_at_utc: Some("2026-12-19T07:10:00Z".into()),
            rollback_error: None,
            ..record
        };
        self.containment_actions[index] = rolled_back.clone();
        DesktopResponse::ContainmentRolledBack {
            action: rolled_back,
        }
    }
}

fn rejected(action_id: &str, code: &str, message: String) -> DesktopResponse {
    DesktopResponse::RollbackRejected {
        error: IpcRollbackError {
            action_id: Some(action_id.to_string()),
            code: code.to_string(),
            message,
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn ledger_record(
    action_id: &str,
    alert_id: Option<i64>,
    event_id: &str,
    action_kind: ContainmentAction,
    target_pid: Option<u32>,
    target_ip: Option<&str>,
    target_path: Option<&str>,
    vault_id: Option<&str>,
    firewall_rule: Option<&str>,
    timestamp_utc: &str,
    rollback_handle: &str,
) -> ContainmentLedgerRecord {
    ContainmentLedgerRecord {
        action_id: action_id.into(),
        alert_id,
        event_id: event_id.into(),
        action_kind,
        target_pid,
        target_ip: target_ip.map(ToString::to_string),
        target_path: target_path.map(ToString::to_string),
        vault_id: vault_id.map(ToString::to_string),
        firewall_rule: firewall_rule.map(ToString::to_string),
        timestamp_utc: timestamp_utc.into(),
        status: ContainmentLedgerStatus::Active,
        rollback_at_utc: None,
        rollback_error: None,
        rollback_handle: rollback_handle.into(),
    }
}
