//! Desktop IPC messages.
//!
//! The ten `403Service` ops reuse [`common::IpcRequest`] / [`common::IpcResponse`]
//! so the length-prefixed JSON codec on `\\.\pipe\403Ipc` stays byte-compatible.
//! `ListIncidents` and `GetModelStatus` are desktop-only extensions handled by
//! the mock transport and a named-pipe fallback.

use common::{
    AlertRecord, ContainmentAction, ContainmentLedgerRecord, IpcRequest, IpcResponse,
    IpcRollbackError, QuarantineRecord,
};
use serde::{Deserialize, Serialize};

/// UI -> service request, including ledger-keyed 1-click rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DesktopRequest {
    Ping,
    GetStatus,
    GetScoringHealth,
    GetAlertTree { alert_id: i64, event_id: String },
    ListAlerts { limit: u32 },
    ListQuarantine,
    ListContainmentActions { limit: u32 },
    RollbackContainment { action_id: String },
    ResumeProcess { action_id: String },
    RemoveFirewallRule { action_id: String },
    RestoreQuarantine { action_id: String },
    ListIncidents { limit: u32 },
    GetModelStatus,
}

impl DesktopRequest {
    /// Only reads may be replayed. Keep this exhaustive as the protocol grows.
    pub(crate) fn rollback_target(&self) -> Option<(&str, Option<ContainmentAction>)> {
        match self {
            Self::RollbackContainment { action_id } => Some((action_id, None)),
            Self::ResumeProcess { action_id } => {
                Some((action_id, Some(ContainmentAction::SuspendProcessTree)))
            }
            Self::RemoveFirewallRule { action_id } => {
                Some((action_id, Some(ContainmentAction::BlockOutboundIp)))
            }
            Self::RestoreQuarantine { action_id } => {
                Some((action_id, Some(ContainmentAction::QuarantineFile)))
            }
            Self::Ping
            | Self::GetStatus
            | Self::GetScoringHealth
            | Self::GetAlertTree { .. }
            | Self::ListAlerts { .. }
            | Self::ListQuarantine
            | Self::ListContainmentActions { .. }
            | Self::ListIncidents { .. }
            | Self::GetModelStatus => None,
        }
    }

    /// Convert a locked common request into the desktop envelope. AI guard
    /// requests have their own connection, in the `investigator` crate.
    pub fn from_common(request: IpcRequest) -> Option<Self> {
        Some(match request {
            IpcRequest::GetAlertTree { alert_id, event_id } => {
                Self::GetAlertTree { alert_id, event_id }
            }
            IpcRequest::Ping => Self::Ping,
            IpcRequest::GetScoringHealth => Self::GetScoringHealth,
            IpcRequest::GetStatus => Self::GetStatus,
            IpcRequest::ListAlerts { limit } => Self::ListAlerts { limit },
            IpcRequest::ListQuarantine => Self::ListQuarantine,
            IpcRequest::ListContainmentActions { limit } => Self::ListContainmentActions { limit },
            IpcRequest::RollbackContainment { action_id } => {
                Self::RollbackContainment { action_id }
            }
            IpcRequest::ResumeProcess { action_id } => Self::ResumeProcess { action_id },
            IpcRequest::RemoveFirewallRule { action_id } => Self::RemoveFirewallRule { action_id },
            IpcRequest::RestoreQuarantine { action_id } => Self::RestoreQuarantine { action_id },
            IpcRequest::GetGuard
            | IpcRequest::SetGuard { .. }
            | IpcRequest::GetCase { .. }
            | IpcRequest::ClaimCase { .. }
            | IpcRequest::CaseEvidence { .. }
            | IpcRequest::SubmitVerdict { .. }
            | IpcRequest::FailCase { .. }
            | IpcRequest::DecideCase { .. }
            | IpcRequest::ForgetRule { .. } => return None,
        })
    }

    /// Common subset understood by live `403Service`.
    pub fn as_common(&self) -> Option<IpcRequest> {
        match self {
            Self::GetAlertTree { alert_id, event_id } => Some(IpcRequest::GetAlertTree {
                alert_id: *alert_id,
                event_id: event_id.clone(),
            }),
            Self::Ping => Some(IpcRequest::Ping),
            Self::GetScoringHealth => Some(IpcRequest::GetScoringHealth),
            Self::GetStatus => Some(IpcRequest::GetStatus),
            Self::ListAlerts { limit } => Some(IpcRequest::ListAlerts { limit: *limit }),
            Self::ListQuarantine => Some(IpcRequest::ListQuarantine),
            Self::ListContainmentActions { limit } => {
                Some(IpcRequest::ListContainmentActions { limit: *limit })
            }
            Self::RollbackContainment { action_id } => Some(IpcRequest::RollbackContainment {
                action_id: action_id.clone(),
            }),
            Self::ResumeProcess { action_id } => Some(IpcRequest::ResumeProcess {
                action_id: action_id.clone(),
            }),
            Self::RemoveFirewallRule { action_id } => Some(IpcRequest::RemoveFirewallRule {
                action_id: action_id.clone(),
            }),
            Self::RestoreQuarantine { action_id } => Some(IpcRequest::RestoreQuarantine {
                action_id: action_id.clone(),
            }),
            Self::ListIncidents { .. } | Self::GetModelStatus => None,
        }
    }

    /// Desktop-only opcodes that live `403Service` does not implement.
    pub fn is_desktop_only(&self) -> bool {
        self.as_common().is_none()
    }
}

/// One incident row: Tier 1 score plus optional Tier 2 verdict.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IncidentRecord {
    pub alert: AlertRecord,
    pub risk_score: Option<f32>,
    pub tier2_verdict: Option<String>,
    pub tier2_summary: Option<String>,
    pub suspended: bool,
    pub firewall_rule: Option<String>,
    pub quarantine_id: Option<i64>,
}

/// Local model / offline posture shown in Settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelStatus {
    pub offline: bool,
    pub cloud_calls: bool,
    pub tier1_model: String,
    pub tier1_loaded: bool,
    pub tier2_model: String,
    pub tier2_loaded: bool,
    pub models_dir: String,
}

impl ModelStatus {
    /// Conservative offline defaults used when `403Service` has no model opcode.
    pub fn offline_fallback() -> Self {
        Self {
            offline: true,
            cloud_calls: false,
            tier1_model: "tier1_classifier.onnx".into(),
            tier1_loaded: false,
            tier2_model: "Llama-3.2-3B-Instruct-Q4_K_M.gguf".into(),
            tier2_loaded: false,
            models_dir: r"C:\ProgramData\403\models".into(),
        }
    }
}

/// Runtime totals supplied by the service. Never infer protection from them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoringHealth {
    pub backend: common::ipc::ScoringBackend,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub heuristic_reason: Option<common::ipc::HeuristicReason>,
    pub evaluations: u64,
    pub scoring_failures: u64,
    pub last_score_failed: Option<bool>,
}

impl ScoringHealth {
    pub(crate) fn consistent(&self) -> bool {
        (self.heuristic_reason.is_none() || self.backend == common::ipc::ScoringBackend::Heuristic)
            && self.scoring_failures <= self.evaluations
            && match self.last_score_failed {
                None => self.evaluations == 0,
                Some(true) => self.scoring_failures > 0,
                Some(false) => self.scoring_failures < self.evaluations,
            }
    }
}

/// Service -> UI response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DesktopResponse {
    AlertTree {
        tree: Option<common::ipc::AlertTree>,
    },
    ScoringHealth(ScoringHealth),
    Pong {
        service_name: String,
    },
    Status {
        service_name: String,
        learning_mode: bool,
        learning_remaining_secs: u64,
        alert_count: u64,
        #[serde(default)]
        review_health: Option<common::ipc::ReviewHealth>,
    },
    Alerts {
        alerts: Vec<AlertRecord>,
    },
    Quarantine {
        entries: Vec<QuarantineRecord>,
    },
    ContainmentActions {
        actions: Vec<ContainmentLedgerRecord>,
    },
    ContainmentRolledBack {
        action: ContainmentLedgerRecord,
    },
    RollbackRejected {
        error: IpcRollbackError,
    },
    Incidents {
        incidents: Vec<IncidentRecord>,
    },
    ModelStatus {
        status: ModelStatus,
    },
    Error {
        message: String,
    },
}

impl DesktopResponse {
    pub fn from_common(response: IpcResponse) -> Self {
        match response {
            IpcResponse::AlertTree { tree } => Self::AlertTree { tree },
            IpcResponse::Pong { service_name } => Self::Pong { service_name },
            IpcResponse::ScoringHealth {
                backend,
                heuristic_reason,
                evaluations,
                scoring_failures,
                last_score_failed,
            } => Self::ScoringHealth(ScoringHealth {
                backend,
                heuristic_reason,
                evaluations,
                scoring_failures,
                last_score_failed,
            }),
            IpcResponse::Status {
                service_name,
                learning_mode,
                learning_remaining_secs,
                alert_count,
                review_health,
            } => Self::Status {
                service_name,
                learning_mode,
                learning_remaining_secs,
                alert_count,
                review_health,
            },
            IpcResponse::Alerts { alerts } => Self::Alerts { alerts },
            IpcResponse::Quarantine { entries } => Self::Quarantine { entries },
            IpcResponse::ContainmentActions { actions } => Self::ContainmentActions { actions },
            IpcResponse::ContainmentRolledBack { action } => Self::ContainmentRolledBack { action },
            IpcResponse::RollbackRejected { error } => Self::RollbackRejected { error },
            IpcResponse::Error { message } => Self::Error { message },
            IpcResponse::Guard { .. }
            | IpcResponse::Case { .. }
            | IpcResponse::CaseClaimed { .. }
            | IpcResponse::Evidence { .. }
            | IpcResponse::GuardRejected { .. } => Self::Error {
                message: "403Service answered a different question".into(),
            },
        }
    }
}

/// Map a containment action to the 1-click rollback the UI should offer.
pub fn rollback_kind(action: ContainmentAction) -> Option<&'static str> {
    match action {
        ContainmentAction::SuspendProcessTree => Some("resume_process"),
        ContainmentAction::BlockOutboundIp => Some("remove_firewall_rule"),
        ContainmentAction::QuarantineFile => Some("restore_quarantine"),
        ContainmentAction::LogOnly | ContainmentAction::PromptUser => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::{
        read_frame, write_frame, ContainmentLedgerStatus, IpcRequest, IpcResponse,
        IpcRollbackError, SERVICE_NAME,
    };
    use std::io::Cursor;

    fn sample_ledger_record() -> ContainmentLedgerRecord {
        ContainmentLedgerRecord {
            action_id: "act-1".to_string(),
            alert_id: Some(7),
            event_id: "550e8400-e29b-41d4-a716-446655440000".to_string(),
            action_kind: ContainmentAction::SuspendProcessTree,
            target_pid: Some(4242),
            target_ip: None,
            target_path: Some(r"C:\Users\Public\locker.exe".to_string()),
            vault_id: None,
            firewall_rule: None,
            timestamp_utc: "2026-12-19T04:00:00Z".to_string(),
            status: ContainmentLedgerStatus::Active,
            rollback_at_utc: None,
            rollback_error: None,
            rollback_handle: r#"{"kind":"suspended","pids":[4242],"root_pid":4242}"#.to_string(),
        }
    }

    fn encode_decode_as_common_request(request: &DesktopRequest) -> IpcRequest {
        let mut buf = Vec::new();
        write_frame(&mut buf, request).unwrap();
        read_frame(&mut Cursor::new(buf)).unwrap()
    }

    fn encode_common_decode_as_desktop(response: &IpcResponse) -> DesktopResponse {
        let mut buf = Vec::new();
        write_frame(&mut buf, response).unwrap();
        read_frame(&mut Cursor::new(buf)).unwrap()
    }

    #[test]
    fn ten_service_ops_are_wire_compatible_with_common_requests() {
        let cases = [
            (
                DesktopRequest::GetScoringHealth,
                IpcRequest::GetScoringHealth,
            ),
            (DesktopRequest::Ping, IpcRequest::Ping),
            (DesktopRequest::GetStatus, IpcRequest::GetStatus),
            (
                DesktopRequest::ListAlerts { limit: 25 },
                IpcRequest::ListAlerts { limit: 25 },
            ),
            (DesktopRequest::ListQuarantine, IpcRequest::ListQuarantine),
            (
                DesktopRequest::ListContainmentActions { limit: 10 },
                IpcRequest::ListContainmentActions { limit: 10 },
            ),
            (
                DesktopRequest::RollbackContainment {
                    action_id: "act-1".into(),
                },
                IpcRequest::RollbackContainment {
                    action_id: "act-1".into(),
                },
            ),
            (
                DesktopRequest::ResumeProcess {
                    action_id: "act-1".into(),
                },
                IpcRequest::ResumeProcess {
                    action_id: "act-1".into(),
                },
            ),
            (
                DesktopRequest::RemoveFirewallRule {
                    action_id: "act-2".into(),
                },
                IpcRequest::RemoveFirewallRule {
                    action_id: "act-2".into(),
                },
            ),
            (
                DesktopRequest::RestoreQuarantine {
                    action_id: "act-3".into(),
                },
                IpcRequest::RestoreQuarantine {
                    action_id: "act-3".into(),
                },
            ),
        ];
        for (desktop, common) in cases {
            assert_eq!(desktop.as_common(), Some(common.clone()));
            assert_eq!(encode_decode_as_common_request(&desktop), common);
            assert_eq!(DesktopRequest::from_common(common), Some(desktop));
        }
    }

    #[test]
    fn desktop_only_ops_are_not_common_requests() {
        assert!(DesktopRequest::GetModelStatus.as_common().is_none());
        assert!(DesktopRequest::ListIncidents { limit: 5 }
            .as_common()
            .is_none());
        let mut buf = Vec::new();
        write_frame(&mut buf, &DesktopRequest::GetModelStatus).unwrap();
        let decoded: Result<IpcRequest, _> = read_frame(&mut Cursor::new(buf));
        assert!(decoded.is_err());
    }

    #[test]
    fn containment_responses_decode_from_common_wire_bytes() {
        let record = sample_ledger_record();
        let rolled_back = ContainmentLedgerRecord {
            status: ContainmentLedgerStatus::RolledBack,
            rollback_at_utc: Some("2026-12-19T04:01:00Z".to_string()),
            ..record.clone()
        };
        let rejected = IpcRollbackError {
            action_id: Some("act-1".to_string()),
            code: "already_rolled_back".to_string(),
            message: "action act-1 was already rolled back".to_string(),
        };

        assert_eq!(
            encode_common_decode_as_desktop(&IpcResponse::ContainmentActions {
                actions: vec![record.clone()],
            }),
            DesktopResponse::ContainmentActions {
                actions: vec![record],
            }
        );
        assert_eq!(
            encode_common_decode_as_desktop(&IpcResponse::ContainmentRolledBack {
                action: rolled_back.clone(),
            }),
            DesktopResponse::ContainmentRolledBack {
                action: rolled_back,
            }
        );
        assert_eq!(
            encode_common_decode_as_desktop(&IpcResponse::RollbackRejected {
                error: rejected.clone(),
            }),
            DesktopResponse::RollbackRejected { error: rejected }
        );
    }

    #[test]
    fn pong_maps_from_common_response() {
        let mapped = DesktopResponse::from_common(IpcResponse::Pong {
            service_name: SERVICE_NAME.to_string(),
        });
        assert_eq!(
            mapped,
            DesktopResponse::Pong {
                service_name: SERVICE_NAME.to_string(),
            }
        );
    }

    #[test]
    fn rollback_rejected_is_not_collapsed_into_generic_error() {
        let mapped = DesktopResponse::from_common(IpcResponse::RollbackRejected {
            error: IpcRollbackError {
                action_id: Some("missing".into()),
                code: "unknown_action".into(),
                message: "unknown containment action id missing".into(),
            },
        });
        match mapped {
            DesktopResponse::RollbackRejected { error } => {
                assert_eq!(error.code, "unknown_action");
                assert_eq!(error.action_id.as_deref(), Some("missing"));
            }
            other => panic!("expected structured rollback rejection, got {other:?}"),
        }
    }
}

#[test]
fn scoring_response_preserves_common_wire_shape() {
    for (evaluations, scoring_failures, last_score_failed) in
        [(0, 0, None), (1, 1, Some(true)), (2, 1, Some(false))]
    {
        let response = IpcResponse::ScoringHealth {
            backend: common::ipc::ScoringBackend::Onnx,
            heuristic_reason: None,
            evaluations,
            scoring_failures,
            last_score_failed,
        };
        let wire = serde_json::to_value(&response).unwrap();
        let mapped = DesktopResponse::from_common(response);
        assert_eq!(serde_json::to_value(&mapped).unwrap(), wire);
        assert_eq!(
            serde_json::from_value::<DesktopResponse>(wire).unwrap(),
            mapped
        );
    }
}

#[test]
fn heuristic_reason_is_optional_and_cannot_contradict_onnx() {
    use common::ipc::HeuristicReason;
    let mut wire = serde_json::json!({
        "op":"scoring_health","backend":"heuristic","evaluations":0,
        "scoring_failures":0,"last_score_failed":null
    });
    let decode = |value: &serde_json::Value| {
        let response: IpcResponse = serde_json::from_value(value.clone()).unwrap();
        let DesktopResponse::ScoringHealth(health) = DesktopResponse::from_common(response) else {
            panic!("expected scoring health");
        };
        health
    };
    assert_eq!(decode(&wire).heuristic_reason, None);
    for (name, expected) in [
        ("heuristic_only", HeuristicReason::HeuristicOnly),
        ("model_missing", HeuristicReason::ModelMissing),
        ("model_unavailable", HeuristicReason::ModelUnavailable),
        ("future_private_detail", HeuristicReason::Unknown),
    ] {
        wire["heuristic_reason"] = serde_json::json!(name);
        let health = decode(&wire);
        assert!(health.consistent());
        assert_eq!(health.heuristic_reason, Some(expected));
        assert!(!serde_json::to_string(&health)
            .unwrap()
            .contains("future_private_detail"));
    }
    wire["backend"] = serde_json::json!("onnx");
    assert!(!decode(&wire).consistent());
}
