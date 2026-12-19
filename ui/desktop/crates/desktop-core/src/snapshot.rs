//! Aggregated desktop snapshot consumed by the React console.

use crate::protocol::{IncidentRecord, ModelStatus};
use crate::tray::{derive_tray_state, TrayState, WindowMode};
use common::{QuarantineRecord, IPC_PIPE_NAME, QUARANTINE_VAULT_DIR, SERVICE_NAME, UI_BINARY};
use serde::{Deserialize, Serialize};

/// One UI refresh payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DesktopSnapshot {
    pub product: String,
    pub ui_binary: String,
    pub service_name: String,
    pub pipe_name: String,
    pub vault_dir: String,
    pub connected: bool,
    pub learning_mode: bool,
    pub learning_remaining_secs: u64,
    pub alert_count: u64,
    pub tray_state: TrayState,
    pub protection_label: String,
    pub window_mode: WindowMode,
    pub ram_budget_mb: u32,
    pub incidents: Vec<IncidentRecord>,
    pub quarantine: Vec<QuarantineRecord>,
    pub model: ModelStatus,
}

impl DesktopSnapshot {
    pub fn disconnected() -> Self {
        Self {
            product: "403".into(),
            ui_binary: UI_BINARY.into(),
            service_name: SERVICE_NAME.into(),
            pipe_name: IPC_PIPE_NAME.into(),
            vault_dir: QUARANTINE_VAULT_DIR.into(),
            connected: false,
            learning_mode: false,
            learning_remaining_secs: 0,
            alert_count: 0,
            tray_state: TrayState::Disconnected,
            protection_label: TrayState::Disconnected.protection_label().into(),
            window_mode: WindowMode::Visible,
            ram_budget_mb: WindowMode::Visible.ram_budget_mb(),
            incidents: Vec::new(),
            quarantine: Vec::new(),
            model: ModelStatus {
                offline: true,
                cloud_calls: false,
                tier1_model: "tier1_classifier.onnx".into(),
                tier1_loaded: false,
                tier2_model: "Llama-3.2-3B-Instruct-Q4_K_M.gguf".into(),
                tier2_loaded: false,
                models_dir: r"C:\ProgramData\403\models".into(),
            },
        }
    }

    pub fn refresh_tray(&mut self) {
        self.tray_state = derive_tray_state(self.connected, &self.incidents);
        self.protection_label = self.tray_state.protection_label().into();
        self.ram_budget_mb = self.window_mode.ram_budget_mb();
    }
}
