//! Aggregated desktop snapshot consumed by the React console.

use crate::protocol::{IncidentRecord, ModelStatus};
use crate::tray::{derive_tray_state, TrayState, WindowMode};
use common::{
    ContainmentLedgerRecord, QuarantineRecord, IPC_PIPE_NAME, QUARANTINE_VAULT_DIR, SERVICE_NAME,
    UI_BINARY,
};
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
    /// Desktop session preference only. Never forwarded to the service.
    #[serde(default)]
    pub assessments_hidden: bool,
    pub learning_mode: bool,
    pub learning_remaining_secs: u64,
    pub alert_count: u64,
    #[serde(default)]
    pub review_health: Option<common::ipc::ReviewHealth>,
    pub tray_state: TrayState,
    pub protection_label: String,
    pub window_mode: WindowMode,
    pub ram_budget_mb: u32,
    pub incidents: Vec<IncidentRecord>,
    pub quarantine: Vec<QuarantineRecord>,
    pub containment_actions: Vec<ContainmentLedgerRecord>,
    #[serde(default)]
    pub scoring_health: Option<crate::protocol::ScoringHealth>,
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
            assessments_hidden: false,
            learning_mode: false,
            learning_remaining_secs: 0,
            alert_count: 0,
            review_health: None,
            tray_state: TrayState::Disconnected,
            protection_label: TrayState::Disconnected.protection_label().into(),
            window_mode: WindowMode::Visible,
            ram_budget_mb: WindowMode::Visible.ram_budget_mb(),
            incidents: Vec::new(),
            quarantine: Vec::new(),
            containment_actions: Vec::new(),
            scoring_health: None,
            model: ModelStatus::offline_fallback(),
        }
    }

    pub fn refresh_tray(&mut self) {
        use common::ipc::ScoringBackend;
        let activity =
            derive_tray_state(self.connected, &self.incidents, &self.containment_actions);
        // A failed evaluation can itself produce an alert. Keep the failure
        // visible unless the user has an outstanding containment decision.
        // Require counts the JavaScript console can represent exactly.
        let health = self.scoring_health.as_ref().filter(|h| {
            h.consistent() && h.backend != ScoringBackend::Unknown && h.evaluations < (1_u64 << 53)
        });
        self.tray_state = match (activity, health) {
            (TrayState::Disconnected | TrayState::ActionRequired, _) => activity,
            (_, Some(sample)) if sample.last_score_failed == Some(true) => TrayState::ScoreFailed,
            (TrayState::TriageActive, _) => TrayState::TriageActive,
            (_, None) => TrayState::ScoringUnavailable,
            (_, Some(sample)) if sample.evaluations == 0 => TrayState::AwaitingScore,
            (_, Some(_)) => TrayState::ScoreSucceeded,
        };
        self.protection_label = self.tray_state.protection_label().into();
        self.ram_budget_mb = self.window_mode.ram_budget_mb();
    }
}
