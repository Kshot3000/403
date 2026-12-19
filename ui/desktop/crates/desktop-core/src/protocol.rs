//! Desktop IPC messages.
//!
//! Read-only ops reuse [`common::IpcRequest`] / [`common::IpcResponse`] so the
//! wire contract stays aligned with `crates/common`. Rollback and model-status
//! ops are desktop-side extensions. The mock transport handles them on Linux.
//! Live `403Service` on `main` currently implements the four common ops; the
//! named-pipe client still speaks the common codec for those requests.

use common::{AlertRecord, ContainmentAction, IpcRequest, IpcResponse, QuarantineRecord};
use serde::{Deserialize, Serialize};

/// UI -> service request, including 1-click rollback controls.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DesktopRequest {
    Ping,
    GetStatus,
    ListAlerts { limit: u32 },
    ListQuarantine,
    ListIncidents { limit: u32 },
    ResumeProcess { pid: u32 },
    RemoveFirewallRule { pid: u32 },
    RestoreQuarantine { id: i64 },
    GetModelStatus,
}

impl DesktopRequest {
    /// Convert a locked common request into the desktop envelope.
    ///
    /// Service rollback ops are keyed by ledger `action_id`, while the desktop
    /// envelope still uses pid / quarantine row id. Those common variants stay
    /// unmapped here so this crate keeps compiling when the service contract
    /// grows.
    pub fn from_common(request: IpcRequest) -> Option<Self> {
        match request {
            IpcRequest::Ping => Some(Self::Ping),
            IpcRequest::GetStatus => Some(Self::GetStatus),
            IpcRequest::ListAlerts { limit } => Some(Self::ListAlerts { limit }),
            IpcRequest::ListQuarantine => Some(Self::ListQuarantine),
            IpcRequest::ListContainmentActions { .. }
            | IpcRequest::RollbackContainment { .. }
            | IpcRequest::ResumeProcess { .. }
            | IpcRequest::RemoveFirewallRule { .. }
            | IpcRequest::RestoreQuarantine { .. } => None,
        }
    }

    /// Common subset understood by `403Service` on `main`.
    pub fn as_common(&self) -> Option<IpcRequest> {
        match self {
            Self::Ping => Some(IpcRequest::Ping),
            Self::GetStatus => Some(IpcRequest::GetStatus),
            Self::ListAlerts { limit } => Some(IpcRequest::ListAlerts { limit: *limit }),
            Self::ListQuarantine => Some(IpcRequest::ListQuarantine),
            _ => None,
        }
    }
}

/// One incident row: Tier 1 score plus optional Tier 2 verdict.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct IncidentRecord {
    pub alert: AlertRecord,
    pub risk_score: f32,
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

/// Service -> UI response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DesktopResponse {
    Pong {
        service_name: String,
    },
    Status {
        service_name: String,
        learning_mode: bool,
        learning_remaining_secs: u64,
        alert_count: u64,
    },
    Alerts {
        alerts: Vec<AlertRecord>,
    },
    Quarantine {
        entries: Vec<QuarantineRecord>,
    },
    Incidents {
        incidents: Vec<IncidentRecord>,
    },
    Rollback {
        action: String,
        detail: String,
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
            IpcResponse::Pong { service_name } => Self::Pong { service_name },
            IpcResponse::Status {
                service_name,
                learning_mode,
                learning_remaining_secs,
                alert_count,
            } => Self::Status {
                service_name,
                learning_mode,
                learning_remaining_secs,
                alert_count,
            },
            IpcResponse::Alerts { alerts } => Self::Alerts { alerts },
            IpcResponse::Quarantine { entries } => Self::Quarantine { entries },
            IpcResponse::ContainmentRolledBack { action } => Self::Rollback {
                action: format!("{:?}", action.action_kind),
                detail: action.action_id,
            },
            IpcResponse::RollbackRejected { error } => Self::Error {
                message: error.message,
            },
            IpcResponse::ContainmentActions { .. } => Self::Error {
                message: "containment ledger listing is not mapped in the desktop envelope yet"
                    .to_string(),
            },
            IpcResponse::Error { message } => Self::Error { message },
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
    use common::{read_frame, write_frame, IpcRequest, SERVICE_NAME};
    use std::io::Cursor;

    #[test]
    fn common_ping_is_wire_compatible() {
        let desktop = DesktopRequest::from_common(IpcRequest::Ping).unwrap();
        let mut buf = Vec::new();
        write_frame(&mut buf, &desktop).unwrap();
        let decoded: IpcRequest = read_frame(&mut Cursor::new(buf)).unwrap();
        assert_eq!(decoded, IpcRequest::Ping);
        assert!(DesktopRequest::from_common(IpcRequest::ResumeProcess {
            action_id: "act-1".into(),
        })
        .is_none());
    }

    #[test]
    fn desktop_resume_roundtrip_uses_common_framing() {
        let mut buf = Vec::new();
        write_frame(&mut buf, &DesktopRequest::ResumeProcess { pid: 4242 }).unwrap();
        let decoded: DesktopRequest = read_frame(&mut Cursor::new(buf)).unwrap();
        assert_eq!(decoded, DesktopRequest::ResumeProcess { pid: 4242 });
    }

    #[test]
    fn pong_maps_from_common_response() {
        let mapped = DesktopResponse::from_common(common::IpcResponse::Pong {
            service_name: SERVICE_NAME.to_string(),
        });
        assert_eq!(
            mapped,
            DesktopResponse::Pong {
                service_name: SERVICE_NAME.to_string(),
            }
        );
    }
}
