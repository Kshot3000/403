//! Pure 403 desktop core: IPC client, mock transport, tray state, UI commands.
//!
//! This crate has no Tauri or WebKit dependency so `cargo test` and
//! `cargo clippy -- -D warnings` run on Linux. The Windows named-pipe client is
//! `#[cfg(windows)]`-gated. Canonical identifiers and frame codec come from
//! `starter_scaffold/crates/common`.

pub mod backend;
pub mod client;
pub mod commands;
pub mod error;
pub mod launch;
pub mod mock;
pub mod protocol;
pub mod snapshot;
pub mod transport;
pub mod tray;

pub use backend::DesktopBackend;
pub use client::{incident_from_alert, restore_from_vault, DesktopClient};
pub use commands::dispatch;
pub use error::{is_disconnect_io, DesktopError, Result};
pub use launch::{DesktopLaunchOptions, MOCK_ENV};
pub use mock::MockService;
pub use protocol::{rollback_kind, DesktopRequest, DesktopResponse, IncidentRecord, ModelStatus};
pub use snapshot::DesktopSnapshot;
pub use transport::{
    live_pipe_transport, roundtrip_over_memory, IpcTransport, LivePipeTransport, MockTransport,
    NamedPipeTransport, ReconnectPolicy, ReconnectingTransport,
};
pub use tray::{
    derive_tray_state, TrayState, WindowMode, ACTIVE_RAM_BUDGET_MB, TRAY_RAM_BUDGET_MB,
};

pub use common::{
    ContainmentLedgerRecord, ContainmentLedgerStatus, IpcRollbackError, FIREWALL_RULE_PREFIX,
    IPC_PIPE_NAME, QUARANTINE_VAULT_DIR, SERVICE_BINARY, SERVICE_NAME, UI_BINARY,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::MockTransport;
    use common::{read_frame, write_frame, ContainmentLedgerStatus, IpcRequest, IpcResponse};
    use std::io::Cursor;

    #[test]
    fn locked_identifiers_are_reexported() {
        assert_eq!(SERVICE_NAME, "403Service");
        assert_eq!(SERVICE_BINARY, "403d.exe");
        assert_eq!(UI_BINARY, "403.exe");
        assert_eq!(IPC_PIPE_NAME, r"\\.\pipe\403Ipc");
        assert_eq!(QUARANTINE_VAULT_DIR, r"C:\ProgramData\403\Vault");
        assert_eq!(FIREWALL_RULE_PREFIX, "403-Block-");
    }

    #[test]
    fn mock_snapshot_includes_tier_scores_verdicts_and_ledger() {
        let mut client = DesktopClient::new(MockTransport::new());
        let snapshot = client.snapshot();
        assert!(snapshot.connected);
        assert_eq!(snapshot.service_name, "403Service");
        assert_eq!(snapshot.pipe_name, r"\\.\pipe\403Ipc");
        assert!(!snapshot.incidents.is_empty());
        assert!(snapshot.incidents[0]
            .risk_score
            .is_some_and(|score| score >= 0.65));
        assert_eq!(
            snapshot.incidents[0].tier2_verdict.as_deref(),
            Some("malicious")
        );
        assert_eq!(snapshot.tray_state, TrayState::ActionRequired);
        assert!(snapshot.model.offline);
        assert!(!snapshot.model.cloud_calls);
        assert!(snapshot
            .containment_actions
            .iter()
            .any(|action| action.action_id == "act-suspend-4242"));
        assert!(snapshot.containment_actions.iter().any(|action| {
            action
                .firewall_rule
                .as_deref()
                .is_some_and(|rule| rule.starts_with("403-Block-"))
        }));
        assert!(snapshot
            .containment_actions
            .iter()
            .any(|action| action.vault_id.as_deref() == Some("11")));
    }

    #[test]
    fn one_click_resume_remove_rule_and_restore_by_action_id() {
        let mut client = DesktopClient::new(MockTransport::new());
        let resumed = client.resume_process("act-suspend-4242").unwrap();
        assert_eq!(resumed.status, ContainmentLedgerStatus::RolledBack);
        assert!(!client
            .snapshot()
            .incidents
            .iter()
            .any(|incident| incident.alert.pid == Some(4242) && incident.suspended));

        client.remove_firewall_rule("act-fw-5100").unwrap();
        assert!(!client
            .transport()
            .service()
            .firewall_rules
            .iter()
            .any(|rule| rule == "403-Block-5100"));

        client.restore_quarantine("act-q-11").unwrap();
        let snapshot = client.snapshot();
        assert!(snapshot.quarantine.iter().all(|entry| entry.restored));
        assert!(snapshot
            .quarantine
            .iter()
            .all(|entry| entry.vault_path.starts_with(r"C:\ProgramData\403\Vault")));
    }

    #[test]
    fn rollback_errors_stay_structured() {
        let mut client = DesktopClient::new(MockTransport::new());
        let unknown = client.rollback_containment("missing").unwrap_err();
        match unknown {
            DesktopError::Rollback(error) => {
                assert_eq!(error.code, "unknown_action");
                assert_eq!(error.action_id.as_deref(), Some("missing"));
            }
            other => panic!("expected structured rollback error, got {other}"),
        }

        client.resume_process("act-suspend-4242").unwrap();
        let again = client.rollback_containment("act-suspend-4242").unwrap_err();
        match again {
            DesktopError::Rollback(error) => {
                assert_eq!(error.code, "already_rolled_back");
                assert!(error.message.contains("already rolled back"));
            }
            other => panic!("expected already_rolled_back, got {other}"),
        }

        let mismatch = client.resume_process("act-fw-5100").unwrap_err();
        match mismatch {
            DesktopError::Rollback(error) => assert_eq!(error.code, "kind_mismatch"),
            other => panic!("expected kind_mismatch, got {other}"),
        }
    }

    #[test]
    fn disconnected_snapshot_is_not_protected() {
        let mut client = DesktopClient::new(MockTransport::disconnected());
        let snapshot = client.snapshot();
        assert!(!snapshot.connected);
        assert_eq!(snapshot.tray_state, TrayState::Disconnected);
        assert_eq!(snapshot.protection_label, "Not connected");
    }

    #[test]
    fn minimize_to_tray_switches_ram_budget() {
        let mut client = DesktopClient::new(MockTransport::new());
        dispatch(&mut client, "minimize_to_tray", serde_json::json!({})).unwrap();
        let snapshot = client.snapshot();
        assert_eq!(snapshot.window_mode, WindowMode::HiddenToTray);
        assert_eq!(snapshot.ram_budget_mb, 15);
        dispatch(&mut client, "restore_from_tray", serde_json::json!({})).unwrap();
        assert_eq!(client.snapshot().ram_budget_mb, 80);
    }

    #[test]
    fn command_dispatch_restore_updates_quarantine_state() {
        let mut client = DesktopClient::new(MockTransport::new());
        let value = dispatch(
            &mut client,
            "restore_quarantine",
            serde_json::json!({ "action_id": "act-q-11" }),
        )
        .unwrap();
        let restored = value["snapshot"]["quarantine"][0]["restored"]
            .as_bool()
            .unwrap();
        assert!(restored);
        assert_eq!(value["action"]["action_id"], "act-q-11");
    }

    #[test]
    fn command_dispatch_lists_containment_ledger() {
        let mut client = DesktopClient::new(MockTransport::new());
        let value = dispatch(
            &mut client,
            "list_containment_actions",
            serde_json::json!({ "limit": 10 }),
        )
        .unwrap();
        let actions = value.as_array().unwrap();
        assert!(actions
            .iter()
            .any(|action| action["action_id"] == "act-fw-5100"));
    }

    #[test]
    fn common_framing_roundtrip_for_list_alerts_and_rollback() {
        let mut buf = Vec::new();
        write_frame(&mut buf, &IpcRequest::ListAlerts { limit: 25 }).unwrap();
        let decoded: IpcRequest = read_frame(&mut Cursor::new(buf)).unwrap();
        assert_eq!(decoded, IpcRequest::ListAlerts { limit: 25 });
        let desktop = DesktopRequest::from_common(decoded);
        assert_eq!(desktop, Some(DesktopRequest::ListAlerts { limit: 25 }));

        let mut rollback = Vec::new();
        write_frame(
            &mut rollback,
            &DesktopRequest::RollbackContainment {
                action_id: "act-q-11".into(),
            },
        )
        .unwrap();
        let decoded: IpcRequest = read_frame(&mut Cursor::new(rollback)).unwrap();
        assert_eq!(
            decoded,
            IpcRequest::RollbackContainment {
                action_id: "act-q-11".into(),
            }
        );
    }

    #[test]
    fn common_containment_response_bytes_decode_as_desktop_response() {
        let action = MockService::seeded().containment_actions[0].clone();
        let mut buf = Vec::new();
        write_frame(
            &mut buf,
            &IpcResponse::ContainmentActions {
                actions: vec![action.clone()],
            },
        )
        .unwrap();
        let decoded: DesktopResponse = read_frame(&mut Cursor::new(buf)).unwrap();
        assert_eq!(
            decoded,
            DesktopResponse::ContainmentActions {
                actions: vec![action],
            }
        );
    }

    #[test]
    fn named_pipe_connect_is_windows_only_on_linux() {
        #[cfg(not(windows))]
        {
            let err = NamedPipeTransport::connect().unwrap_err();
            assert!(err.to_string().contains("Windows"));
        }
    }

    #[test]
    fn vault_restore_roundtrip_uses_containment_crate() {
        use containment::QuarantineVault;
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("403-ui-vault-{stamp}"));
        let mut vault = QuarantineVault::open(&root).unwrap();
        let source = root
            .parent()
            .unwrap()
            .join(format!("403-ui-src-{stamp}.bin"));
        fs::write(&source, b"ui-restore-bytes").unwrap();
        let manifest = vault.quarantine_file("ui-incident", &source).unwrap();
        assert!(!source.exists());
        let restored = restore_from_vault(&mut vault, &manifest.vault_id).unwrap();
        assert!(restored.restored);
        assert_eq!(fs::read(&source).unwrap(), b"ui-restore-bytes");
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_file(&source);
    }
}
