//! Length-prefixed JSON IPC framing and request/response messages.
//!
//! Frames are a little-endian `u32` payload length followed by a UTF-8 JSON
//! body. The same codec works over in-memory streams and Windows named pipes.

use crate::guard::{
    CaseClaim, CaseDecision, CaseFailure, CaseRecord, CaseVerdict, EvidenceFact, EvidenceKind,
    GuardRejection, GuardSettings, GuardStatus, Investigator,
};
use crate::ContainmentAction;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::io::{self, Read, Write};

/// Maximum accepted JSON payload size (1 MiB).
pub const IPC_MAX_FRAME_BYTES: u32 = 1_048_576;

/// Ephemeral display data only. Never interpret summary text as an action.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertAdvisory {
    pub verdict: crate::VerdictLevel,
    pub summary: String,
}

impl std::fmt::Debug for AlertAdvisory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AlertAdvisory([redacted])")
    }
}

/// Source used for this particular alert, independent of current service status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScoreSource {
    Onnx,
    Heuristic,
    ErrorFallback,
    FileModel,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertScore {
    pub value: f32,
    pub source: ScoreSource,
}

/// One persisted guardrail / baseline alert returned over IPC.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlertRecord {
    pub id: i64,
    pub event_id: String,
    pub timestamp_utc: String,
    pub rule_id: String,
    pub severity: String,
    pub pid: Option<u32>,
    pub image_name: Option<String>,
    pub summary: String,
    pub action_taken: ContainmentAction,
    pub learning_mode: bool,
    pub fast_path_override: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tier1: Option<AlertScore>,
    /// Observed ancestor names through the alert process. Absent on older services.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lineage: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory: Option<AlertAdvisory>,
}

/// Quarantine vault metadata row. File bytes live under [`crate::QUARANTINE_VAULT_DIR`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantineRecord {
    pub id: i64,
    pub original_path: String,
    pub vault_path: String,
    pub sha256: String,
    pub quarantined_at_utc: String,
    pub restored: bool,
}

/// Lifecycle of one persisted containment action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainmentLedgerStatus {
    Active,
    RolledBack,
}

/// One reversible containment action recorded for 1-click rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContainmentLedgerRecord {
    pub action_id: String,
    pub alert_id: Option<i64>,
    pub event_id: String,
    pub action_kind: ContainmentAction,
    pub target_pid: Option<u32>,
    pub target_ip: Option<String>,
    pub target_path: Option<String>,
    pub vault_id: Option<String>,
    pub firewall_rule: Option<String>,
    pub timestamp_utc: String,
    pub status: ContainmentLedgerStatus,
    pub rollback_at_utc: Option<String>,
    pub rollback_error: Option<String>,
    /// JSON rollback metadata (`RollbackDetails`) used to resume, unblock, or restore.
    pub rollback_handle: String,
}

/// Structured rollback / containment IPC failure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpcRollbackError {
    pub action_id: Option<String>,
    pub code: String,
    pub message: String,
}

/// UI -> service request.
///
/// Existing variants stay backward-compatible. New containment ops are additive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcRequest {
    Ping,
    GetStatus,
    /// Read-only. Older services may not support this operation.
    GetScoringHealth,
    GetAlertTree {
        alert_id: i64,
        event_id: String,
    },
    ListAlerts {
        limit: u32,
    },
    ListQuarantine,
    ListContainmentActions {
        limit: u32,
    },
    RollbackContainment {
        action_id: String,
    },
    ResumeProcess {
        action_id: String,
    },
    RemoveFirewallRule {
        action_id: String,
    },
    RestoreQuarantine {
        action_id: String,
    },
    /// AI guard settings, recent cases and learned rules.
    GetGuard,
    SetGuard {
        settings: GuardSettings,
    },
    /// One case with every fact that was collected for it.
    GetCase {
        case_id: u64,
    },
    /// Says that an investigator is running. With `take`, also asks for work.
    ClaimCase {
        investigator: Investigator,
        take: bool,
    },
    CaseEvidence {
        case_id: u64,
        claim: String,
        kind: EvidenceKind,
    },
    SubmitVerdict {
        case_id: u64,
        claim: String,
        verdict: CaseVerdict,
    },
    FailCase {
        case_id: u64,
        claim: String,
        failure: CaseFailure,
    },
    DecideCase {
        case_id: u64,
        decision: CaseDecision,
    },
    ForgetRule {
        rule_id: u64,
    },
}

/// Selected backend only. This is independent of the last evaluation result
/// and cannot establish whether endpoint protection is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScoringBackend {
    Onnx,
    Heuristic,
    Unknown,
}

/// Why the service selected the heuristic at startup. No paths or error text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeuristicReason {
    HeuristicOnly,
    ModelMissing,
    ModelUnavailable,
    #[serde(other)]
    Unknown,
}

/// Read-only graph projection. Parent indices refer to earlier entries only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessBranch {
    pub image_name: String,
    pub parent: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertTree {
    pub nodes: Vec<ProcessBranch>,
    pub partial: bool,
}

/// Aggregate review activity only. This says nothing about model residency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewState {
    Off,
    Waiting,
    Reviewing,
    Stopped,
    #[serde(other)]
    Unknown,
}

/// Per-worker totals. A published advisory may still be waiting for the UI.
/// These counters contain no alert identifiers, model text or runtime errors.
#[derive(Default, Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewOutcomes {
    pub published: u64,
    pub expired: u64,
    pub unavailable: u64,
    pub rejected: u64,
    pub backpressure: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewHealth {
    pub state: ReviewState,
    pub queued: usize,
    pub admission_drops: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcomes: Option<ReviewOutcomes>,
}

/// Service -> UI response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum IpcResponse {
    AlertTree {
        tree: Option<AlertTree>,
    },
    Pong {
        service_name: String,
    },
    Status {
        service_name: String,
        learning_mode: bool,
        learning_remaining_secs: u64,
        alert_count: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        review_health: Option<ReviewHealth>,
    },
    /// Runtime-local totals for completed evaluations. A null last result
    /// means no events have been scored since startup.
    ScoringHealth {
        backend: ScoringBackend,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        heuristic_reason: Option<HeuristicReason>,
        evaluations: u64,
        scoring_failures: u64,
        last_score_failed: Option<bool>,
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
    Guard {
        status: GuardStatus,
    },
    Case {
        case: CaseRecord,
    },
    CaseClaimed {
        claim: Option<CaseClaim>,
    },
    Evidence {
        facts: Vec<EvidenceFact>,
    },
    GuardRejected {
        error: GuardRejection,
    },
    Error {
        message: String,
    },
}

/// Writes one length-prefixed JSON frame.
pub fn write_frame<W: Write, T: Serialize>(writer: &mut W, value: &T) -> io::Result<()> {
    let payload = serde_json::to_vec(value).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("IPC JSON encode failed: {err}"),
        )
    })?;
    if payload.len() > IPC_MAX_FRAME_BYTES as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "IPC frame length {} exceeds max {}",
                payload.len(),
                IPC_MAX_FRAME_BYTES
            ),
        ));
    }
    let len = payload.len() as u32;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(&payload)?;
    writer.flush()?;
    Ok(())
}

/// Reads one length-prefixed JSON frame.
pub fn read_frame<R: Read, T: DeserializeOwned>(reader: &mut R) -> io::Result<T> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = u32::from_le_bytes(len_buf);
    if len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "IPC frame length must be greater than zero",
        ));
    }
    if len > IPC_MAX_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("IPC frame length {len} exceeds max {IPC_MAX_FRAME_BYTES}"),
        ));
    }
    let mut payload = vec![0u8; len as usize];
    reader.read_exact(&mut payload)?;
    serde_json::from_slice(&payload).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("IPC JSON decode failed: {err}"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SERVICE_NAME;
    use std::io::Cursor;

    #[test]
    fn request_response_roundtrip_over_memory_stream() {
        let mut buf = Vec::new();
        write_frame(&mut buf, &IpcRequest::Ping).unwrap();
        write_frame(
            &mut buf,
            &IpcResponse::Pong {
                service_name: SERVICE_NAME.to_string(),
            },
        )
        .unwrap();

        let mut cursor = Cursor::new(buf);
        let request: IpcRequest = read_frame(&mut cursor).unwrap();
        let response: IpcResponse = read_frame(&mut cursor).unwrap();
        assert_eq!(request, IpcRequest::Ping);
        assert_eq!(
            response,
            IpcResponse::Pong {
                service_name: SERVICE_NAME.to_string(),
            }
        );
    }

    #[test]
    fn list_alerts_request_roundtrip() {
        let mut buf = Vec::new();
        write_frame(&mut buf, &IpcRequest::ListAlerts { limit: 25 }).unwrap();
        let decoded: IpcRequest = read_frame(&mut Cursor::new(buf)).unwrap();
        assert_eq!(decoded, IpcRequest::ListAlerts { limit: 25 });
    }

    fn sample_ledger_record() -> ContainmentLedgerRecord {
        ContainmentLedgerRecord {
            action_id: "act-1".to_string(),
            alert_id: Some(7),
            event_id: "550e8400-e29b-41d4-a716-446655440000".to_string(),
            action_kind: crate::ContainmentAction::SuspendProcessTree,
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

    #[test]
    fn containment_ledger_record_roundtrip() {
        let record = sample_ledger_record();
        let encoded = serde_json::to_vec(&record).unwrap();
        let decoded: ContainmentLedgerRecord = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, record);
        assert_eq!(decoded.status, ContainmentLedgerStatus::Active);
    }

    #[test]
    fn containment_ipc_requests_roundtrip() {
        let requests = [
            IpcRequest::ListContainmentActions { limit: 10 },
            IpcRequest::RollbackContainment {
                action_id: "act-1".into(),
            },
            IpcRequest::ResumeProcess {
                action_id: "act-1".into(),
            },
            IpcRequest::RemoveFirewallRule {
                action_id: "act-2".into(),
            },
            IpcRequest::RestoreQuarantine {
                action_id: "act-3".into(),
            },
        ];
        for request in requests {
            let mut buf = Vec::new();
            write_frame(&mut buf, &request).unwrap();
            let decoded: IpcRequest = read_frame(&mut Cursor::new(buf)).unwrap();
            assert_eq!(decoded, request);
        }
    }

    #[test]
    fn containment_ipc_responses_roundtrip() {
        let record = sample_ledger_record();
        let responses = [
            IpcResponse::ContainmentActions {
                actions: vec![record.clone()],
            },
            IpcResponse::ContainmentRolledBack {
                action: ContainmentLedgerRecord {
                    status: ContainmentLedgerStatus::RolledBack,
                    rollback_at_utc: Some("2026-12-19T04:01:00Z".to_string()),
                    ..record
                },
            },
            IpcResponse::RollbackRejected {
                error: IpcRollbackError {
                    action_id: Some("act-1".to_string()),
                    code: "already_rolled_back".to_string(),
                    message: "action act-1 was already rolled back".to_string(),
                },
            },
        ];
        for response in responses {
            let mut buf = Vec::new();
            write_frame(&mut buf, &response).unwrap();
            let decoded: IpcResponse = read_frame(&mut Cursor::new(buf)).unwrap();
            assert_eq!(decoded, response);
        }
    }

    #[test]
    fn legacy_ipc_ops_remain_backward_compatible() {
        let ping: IpcRequest = serde_json::from_str(r#"{"op":"ping"}"#).unwrap();
        assert_eq!(ping, IpcRequest::Ping);
        let list: IpcRequest = serde_json::from_str(r#"{"op":"list_alerts","limit":25}"#).unwrap();
        assert_eq!(list, IpcRequest::ListAlerts { limit: 25 });
        let quarantine: IpcRequest = serde_json::from_str(r#"{"op":"list_quarantine"}"#).unwrap();
        assert_eq!(quarantine, IpcRequest::ListQuarantine);
    }

    #[test]
    fn rejects_zero_length_frame() {
        let mut cursor = Cursor::new(0u32.to_le_bytes().to_vec());
        let err = read_frame::<_, IpcRequest>(&mut cursor).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn rejects_oversize_frame_header() {
        let mut cursor = Cursor::new((IPC_MAX_FRAME_BYTES + 1).to_le_bytes().to_vec());
        let err = read_frame::<_, IpcRequest>(&mut cursor).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn rejects_truncated_payload() {
        let mut bytes = 8u32.to_le_bytes().to_vec();
        bytes.extend_from_slice(b"short");
        let err = read_frame::<_, IpcRequest>(&mut Cursor::new(bytes)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
    }
}
