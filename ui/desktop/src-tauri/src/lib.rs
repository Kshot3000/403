//! 403 desktop library. Command dispatch lives in `desktop-core` so Linux CI
//! can test it without the Tauri runtime or WebKit2GTK.

pub use desktop_core::{
    dispatch, DesktopBackend, DesktopClient, DesktopLaunchOptions, DesktopSnapshot, MockTransport,
    TrayState, WindowMode, UI_BINARY,
};

/// Canonical invoke command names exposed to the React console.
pub const UI_COMMANDS: &[&str] = &[
    "get_snapshot",
    "list_containment_actions",
    "rollback_containment",
    "resume_process",
    "remove_firewall_rule",
    "restore_quarantine",
    "minimize_to_tray",
    "restore_from_tray",
];

pub mod chat;
pub mod guard;
#[cfg(feature = "tauri-runtime")]
pub mod runtime;

#[cfg(test)]
mod tests {
    use super::*;
    use desktop_core::MockTransport;

    #[test]
    fn ui_binary_name_is_403_exe() {
        assert_eq!(UI_BINARY, "403.exe");
        assert!(UI_COMMANDS.contains(&"restore_quarantine"));
        assert!(UI_COMMANDS.contains(&"list_containment_actions"));
        assert!(UI_COMMANDS.contains(&"rollback_containment"));
    }

    #[test]
    fn live_backend_stays_disconnected_without_mock_opt_in() {
        let options = DesktopLaunchOptions::parse(["403.exe"], None);
        let mut backend = DesktopBackend::from_options(&options);
        let snapshot = backend.snapshot();
        assert!(!backend.is_mock());
        assert!(!snapshot.connected);
        assert_eq!(snapshot.tray_state, TrayState::Disconnected);
        assert!(snapshot.incidents.is_empty());
    }

    #[test]
    fn dispatch_get_snapshot_without_tauri_runtime() {
        let mut client = DesktopClient::new(MockTransport::new());
        let value = dispatch(&mut client, "get_snapshot", serde_json::json!({})).unwrap();
        assert_eq!(value["ui_binary"], "403.exe");
        assert_eq!(value["pipe_name"], r"\\.\pipe\403Ipc");
        assert!(value["containment_actions"].as_array().unwrap().len() >= 3);
    }

    #[test]
    fn dispatch_rollback_uses_action_id() {
        let mut client = DesktopClient::new(MockTransport::new());
        let value = dispatch(
            &mut client,
            "resume_process",
            serde_json::json!({ "action_id": "act-suspend-4242" }),
        )
        .unwrap();
        assert_eq!(value["action"]["status"], "rolled_back");
    }
}
