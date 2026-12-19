//! 403 desktop library. Command dispatch lives in `desktop-core` so Linux CI
//! can test it without the Tauri runtime or WebKit2GTK.

pub use desktop_core::{
    dispatch, DesktopClient, DesktopSnapshot, MockTransport, TrayState, WindowMode, UI_BINARY,
};

/// Canonical invoke command names exposed to the React console.
pub const UI_COMMANDS: &[&str] = &[
    "get_snapshot",
    "resume_process",
    "remove_firewall_rule",
    "restore_quarantine",
    "minimize_to_tray",
    "restore_from_tray",
];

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
    }

    #[test]
    fn dispatch_get_snapshot_without_tauri_runtime() {
        let mut client = DesktopClient::new(MockTransport::new());
        let value = dispatch(&mut client, "get_snapshot", serde_json::json!({})).unwrap();
        assert_eq!(value["ui_binary"], "403.exe");
        assert_eq!(value["pipe_name"], r"\\.\pipe\403Ipc");
    }
}
