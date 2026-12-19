//! Pure 403 desktop core: IPC client, mock transport, tray state, UI commands.
//!
//! This crate has no Tauri or WebKit dependency so `cargo test` and
//! `cargo clippy -- -D warnings` run on Linux. The Windows named-pipe client is
//! `#[cfg(windows)]`-gated. Canonical identifiers and frame codec come from
//! `starter_scaffold/crates/common`.

pub mod client;
pub mod commands;
pub mod error;
pub mod mock;
pub mod protocol;
pub mod snapshot;
pub mod transport;
pub mod tray;

pub use client::{incident_from_alert, restore_from_vault, DesktopClient};
pub use commands::dispatch;
pub use error::{DesktopError, Result};
pub use mock::MockService;
pub use protocol::{rollback_kind, DesktopRequest, DesktopResponse, IncidentRecord, ModelStatus};
pub use snapshot::DesktopSnapshot;
pub use transport::{roundtrip_over_memory, IpcTransport, MockTransport, NamedPipeTransport};
pub use tray::{
    derive_tray_state, TrayState, WindowMode, ACTIVE_RAM_BUDGET_MB, TRAY_RAM_BUDGET_MB,
};

pub use common::{
    FIREWALL_RULE_PREFIX, IPC_PIPE_NAME, QUARANTINE_VAULT_DIR, SERVICE_BINARY, SERVICE_NAME,
    UI_BINARY,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::MockTransport;
    use common::{read_frame, write_frame, IpcRequest};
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
    fn mock_snapshot_includes_tier_scores_and_verdicts() {
        let mut client = DesktopClient::new(MockTransport::new());
        let snapshot = client.snapshot();
        assert!(snapshot.connected);
        assert_eq!(snapshot.service_name, "403Service");
        assert_eq!(snapshot.pipe_name, r"\\.\pipe\403Ipc");
        assert!(!snapshot.incidents.is_empty());
        assert!(snapshot.incidents[0].risk_score >= 0.65);
        assert_eq!(
            snapshot.incidents[0].tier2_verdict.as_deref(),
            Some("malicious")
        );
        assert_eq!(snapshot.tray_state, TrayState::ActionRequired);
        assert!(snapshot.model.offline);
        assert!(!snapshot.model.cloud_calls);
    }

    #[test]
    fn one_click_resume_remove_rule_and_restore() {
        let mut client = DesktopClient::new(MockTransport::new());
        client.resume_process(4242).unwrap();
        assert!(!client
            .snapshot()
            .incidents
            .iter()
            .any(|incident| incident.alert.pid == Some(4242) && incident.suspended));

        client.remove_firewall_rule(5100).unwrap();
        assert!(!client
            .transport()
            .service()
            .firewall_rules
            .iter()
            .any(|rule| rule == "403-Block-5100"));

        client.restore_quarantine(11).unwrap();
        let snapshot = client.snapshot();
        assert!(snapshot.quarantine.iter().all(|entry| entry.restored));
        assert!(snapshot
            .quarantine
            .iter()
            .all(|entry| entry.vault_path.starts_with(r"C:\ProgramData\403\Vault")));
    }

    #[test]
    fn protected_pid_resume_is_rejected() {
        let mut client = DesktopClient::new(MockTransport::new());
        let err = client.resume_process(4).unwrap_err();
        assert!(err.to_string().contains("protected"));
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
            serde_json::json!({ "id": 11 }),
        )
        .unwrap();
        let restored = value["snapshot"]["quarantine"][0]["restored"]
            .as_bool()
            .unwrap();
        assert!(restored);
    }

    #[test]
    fn common_framing_roundtrip_for_list_alerts() {
        let mut buf = Vec::new();
        write_frame(&mut buf, &IpcRequest::ListAlerts { limit: 25 }).unwrap();
        let decoded: IpcRequest = read_frame(&mut Cursor::new(buf)).unwrap();
        assert_eq!(decoded, IpcRequest::ListAlerts { limit: 25 });
        let desktop = DesktopRequest::from_common(decoded).unwrap();
        assert_eq!(desktop, DesktopRequest::ListAlerts { limit: 25 });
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
