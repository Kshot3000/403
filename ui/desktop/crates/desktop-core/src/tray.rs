//! System tray state and minimize-to-tray RAM budget targets.

use crate::protocol::IncidentRecord;
use common::{ContainmentLedgerRecord, ContainmentLedgerStatus};
use serde::{Deserialize, Serialize};

/// Active window budget from the master spec.
pub const ACTIVE_RAM_BUDGET_MB: u32 = 80;
/// Minimized-to-tray budget from the master spec.
pub const TRAY_RAM_BUDGET_MB: u32 = 15;

/// Report observed activity only. Neither connectivity nor scoring proves protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrayState {
    Disconnected,
    ScoringUnavailable,
    AwaitingScore,
    ScoreFailed,
    ScoreSucceeded,
    TriageActive,
    ActionRequired,
}

impl TrayState {
    pub fn tooltip(self) -> &'static str {
        match self {
            Self::Disconnected => "403 — Not connected",
            Self::ScoringUnavailable => "403 — Scoring status unavailable",
            Self::AwaitingScore => "403 — Waiting for first score",
            Self::ScoreFailed => "403 — Last score failed (log-only fallback)",
            Self::ScoreSucceeded => "403 — Last score succeeded",
            Self::TriageActive => "403 — Triage active",
            Self::ActionRequired => "403 — Action required",
        }
    }

    pub fn protection_label(self) -> &'static str {
        match self {
            Self::Disconnected => "Not connected",
            Self::ScoringUnavailable => "Scoring status unavailable",
            Self::AwaitingScore => "Waiting for first score",
            Self::ScoreFailed => "Last score failed",
            Self::ScoreSucceeded => "Last score succeeded",
            Self::TriageActive => "At Risk",
            Self::ActionRequired => "Action Required",
        }
    }
}

/// Window visibility for the minimize-to-tray architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowMode {
    Visible,
    HiddenToTray,
}

impl WindowMode {
    pub fn ram_budget_mb(self) -> u32 {
        match self {
            Self::Visible => ACTIVE_RAM_BUDGET_MB,
            Self::HiddenToTray => TRAY_RAM_BUDGET_MB,
        }
    }
}

/// Derive tray state from connectivity and open containment.
pub fn derive_tray_state(
    connected: bool,
    incidents: &[IncidentRecord],
    containment_actions: &[ContainmentLedgerRecord],
) -> TrayState {
    if !connected {
        return TrayState::Disconnected;
    }
    let action_required = incidents.iter().any(|incident| {
        incident.suspended || incident.firewall_rule.is_some() || incident.quarantine_id.is_some()
    }) || containment_actions
        .iter()
        .any(|action| action.status == ContainmentLedgerStatus::Active);
    if action_required {
        return TrayState::ActionRequired;
    }
    // Guardrail severity is independent of score availability.
    let triage = incidents.iter().any(|incident| {
        incident.risk_score.is_some_and(|score| score >= 0.65)
            || matches!(
                incident.alert.severity.to_ascii_lowercase().as_str(),
                "critical" | "high" | "medium"
            )
    });
    if triage {
        return TrayState::TriageActive;
    }
    TrayState::ScoringUnavailable
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock::MockService;

    #[test]
    fn budgets_match_master_spec() {
        assert_eq!(WindowMode::Visible.ram_budget_mb(), 80);
        assert_eq!(WindowMode::HiddenToTray.ram_budget_mb(), 15);
    }

    #[test]
    fn seeded_mock_requires_action() {
        let mock = MockService::seeded();
        assert_eq!(
            derive_tray_state(true, &mock.incidents, &mock.containment_actions),
            TrayState::ActionRequired
        );
        assert_eq!(
            derive_tray_state(false, &mock.incidents, &mock.containment_actions),
            TrayState::Disconnected
        );
    }

    #[test]
    fn empty_feed_alone_cannot_confirm_scoring() {
        assert_eq!(
            derive_tray_state(true, &[], &[]),
            TrayState::ScoringUnavailable
        );
    }
}
