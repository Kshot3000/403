//! Live vs mock desktop backends.
//!
//! Live mode always uses a reconnecting named-pipe session. Mock mode is
//! explicit and never selected as a silent fallback when `403Service` is down.

use crate::client::DesktopClient;
use crate::commands::dispatch;
use crate::error::Result;
use crate::launch::DesktopLaunchOptions;
use crate::snapshot::DesktopSnapshot;
use crate::transport::{live_pipe_transport, LivePipeTransport, MockTransport};
use crate::tray::TrayState;
use serde_json::Value;

/// Desktop session selected at process start.
pub enum DesktopBackend {
    /// Explicit `--mock` / `FOUR03_DESKTOP_MOCK=1` preview data.
    Mock(DesktopClient<MockTransport>),
    /// Live `\\.\pipe\403Ipc` with lazy connect and automatic reconnect.
    Live(DesktopClient<LivePipeTransport>),
}

impl DesktopBackend {
    /// Build the backend for the given launch options.
    pub fn from_options(options: &DesktopLaunchOptions) -> Self {
        if options.mock {
            Self::mock()
        } else {
            Self::live()
        }
    }

    /// Seeded in-memory `403Service` used only after explicit opt-in.
    pub fn mock() -> Self {
        Self::Mock(DesktopClient::new(MockTransport::new()))
    }

    /// Reconnecting live transport. Starts disconnected until the pipe opens.
    pub fn live() -> Self {
        Self::Live(DesktopClient::new(live_pipe_transport()))
    }

    /// True when this process opted into mock IPC.
    pub fn is_mock(&self) -> bool {
        matches!(self, Self::Mock(_))
    }

    pub fn dispatch(&mut self, command: &str, payload: Value) -> Result<Value> {
        match self {
            Self::Mock(client) => dispatch(client, command, payload),
            Self::Live(client) => dispatch(client, command, payload),
        }
    }

    pub fn snapshot(&mut self) -> DesktopSnapshot {
        match self {
            Self::Mock(client) => client.snapshot(),
            Self::Live(client) => client.snapshot(),
        }
    }

    pub fn tray_state(&mut self) -> TrayState {
        self.snapshot().tray_state
    }

    pub fn set_start_in_tray(&mut self, start_in_tray: bool) {
        if !start_in_tray {
            return;
        }
        let _ = self.dispatch("minimize_to_tray", Value::Null);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::launch::DesktopLaunchOptions;
    use crate::tray::{TrayState, WindowMode};

    #[test]
    fn live_mode_without_service_is_disconnected_and_has_no_fake_alerts() {
        let mut backend =
            DesktopBackend::from_options(&DesktopLaunchOptions::parse(["403.exe"], None));
        assert!(!backend.is_mock());
        let snapshot = backend.snapshot();
        assert!(!snapshot.connected);
        assert_eq!(snapshot.tray_state, TrayState::Disconnected);
        assert_eq!(snapshot.protection_label, "Not connected");
        assert!(snapshot.incidents.is_empty());
        assert!(snapshot.quarantine.is_empty());
        assert!(snapshot.containment_actions.is_empty());
        assert_eq!(snapshot.service_name, "403Service");
        assert_eq!(snapshot.pipe_name, r"\\.\pipe\403Ipc");
    }

    #[test]
    fn mock_mode_opt_in_keeps_seeded_preview_alerts() {
        let mut backend =
            DesktopBackend::from_options(&DesktopLaunchOptions::parse(["403.exe", "--mock"], None));
        assert!(backend.is_mock());
        let snapshot = backend.snapshot();
        assert!(snapshot.connected);
        assert!(!snapshot.incidents.is_empty());
        assert_eq!(snapshot.tray_state, TrayState::ActionRequired);
    }

    #[test]
    fn env_opt_in_selects_mock_without_cli_flag() {
        let options = DesktopLaunchOptions::parse(["403.exe"], Some("1"));
        let mut backend = DesktopBackend::from_options(&options);
        assert!(backend.is_mock());
        assert!(backend.snapshot().connected);
    }

    #[test]
    fn tray_start_sets_hidden_budget() {
        let mut backend = DesktopBackend::mock();
        backend.set_start_in_tray(true);
        let snapshot = backend.snapshot();
        assert_eq!(snapshot.window_mode, WindowMode::HiddenToTray);
        assert_eq!(snapshot.ram_budget_mb, 15);
    }
}
