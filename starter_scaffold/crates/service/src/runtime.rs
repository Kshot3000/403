//! Shared service runtime: baseline store, Tier 1 scorer, and containment engine.
//!
//! Linux CI uses the recording containment backends. Windows builds wire the
//! real `#[cfg(windows)]` process, firewall, and vault controllers.

use crate::baseline::BaselineStore;
use crate::guard::Guard;
use anyhow::{Context, Result};
use containment::default_vault_root;
#[cfg(windows)]
use containment::{ContainmentEngine, QuarantineVault};
use inference::Tier1Scorer;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[cfg(windows)]
use containment::{WindowsFirewallController, WindowsProcessController};

/// Linux tests and non-Windows builds use deterministic recording controllers.
#[cfg(not(windows))]
pub type PlatformContainmentEngine = containment::RecordingContainmentEngine;

/// Production Windows engine: NtSuspendProcess, INetFwPolicy2, AES-256-GCM vault.
#[cfg(windows)]
pub type PlatformContainmentEngine =
    ContainmentEngine<WindowsProcessController, WindowsFirewallController>;

/// Bounded per-runtime accounting. Access uses the existing runtime lock.
#[derive(Default)]
pub struct ScoringHealth {
    pub(crate) evaluations: u64,
    pub(crate) scoring_failures: u64,
    pub(crate) last_score_failed: Option<bool>,
}

impl ScoringHealth {
    pub(crate) fn record(&mut self, failed: bool) {
        self.evaluations = self.evaluations.saturating_add(1);
        if failed {
            self.scoring_failures = self.scoring_failures.saturating_add(1);
        }
        self.last_score_failed = Some(failed);
    }
}

/// In-process state shared by the telemetry loop and `\\.\pipe\403Ipc`.
pub struct ServiceRuntime {
    pub store: BaselineStore,
    pub scorer: Tier1Scorer,
    pub scoring_health: ScoringHealth,
    pub triage: crate::triage::TriageQueue,
    pub lineages: crate::alert_lineage::AlertLineages,
    pub engine: PlatformContainmentEngine,
    pub guard: Guard,
}

/// Shared runtime handle used by the IPC dispatcher and event loop.
pub type SharedRuntime = Arc<Mutex<ServiceRuntime>>;

impl ServiceRuntime {
    /// Opens the SQLite baseline, loads the Tier 1 scorer, and opens the vault.
    pub fn open(db_path: impl AsRef<Path>, vault_root: impl AsRef<Path>) -> Result<Self> {
        let guard_folder = db_path.as_ref().with_file_name("guard");
        let store = BaselineStore::open(db_path)?;
        // Protection must start even when the AI guard's own file is damaged.
        let guard = match Guard::open(&guard_folder) {
            Ok(guard) => guard,
            Err(err) => {
                tracing::error!(error = %err, "The AI guard's memory could not be opened");
                Guard::in_memory()?
            }
        };
        let engine = open_engine(vault_root.as_ref())?;
        let mut runtime = Self {
            store,
            scoring_health: ScoringHealth::default(),
            triage: Default::default(),
            lineages: Default::default(),
            scorer: Tier1Scorer::load_default(),
            engine,
            guard,
        };
        runtime.rehydrate_engine_ledger()?;
        crate::guard::recover(&mut runtime, chrono::Utc::now())?;
        Ok(runtime)
    }

    /// In-memory runtime for Linux unit tests.
    pub fn open_in_memory(vault_root: impl AsRef<Path>) -> Result<Self> {
        let store = BaselineStore::open_in_memory()?;
        let engine = open_engine(vault_root.as_ref())?;
        Ok(Self {
            store,
            scoring_health: ScoringHealth::default(),
            triage: Default::default(),
            lineages: Default::default(),
            scorer: Tier1Scorer::fallback(),
            engine,
            guard: Guard::in_memory()?,
        })
    }

    pub fn vault_root(&self) -> &Path {
        self.engine.vault().root()
    }

    /// Reloads active SQLite receipts into the in-memory containment ledger.
    pub fn rehydrate_engine_ledger(&mut self) -> Result<()> {
        for record in self.store.list_active_containment_actions()? {
            if self.engine.receipt(&record.action_id).is_some() {
                continue;
            }
            let receipt = receipt_from_record(&record)?;
            self.engine.remember_receipt(receipt);
        }
        Ok(())
    }
}

/// Default vault directory for this process.
pub fn runtime_vault_root() -> PathBuf {
    default_vault_root()
}

fn open_engine(vault_root: &Path) -> Result<PlatformContainmentEngine> {
    #[cfg(windows)]
    {
        Ok(ContainmentEngine::new(
            WindowsProcessController::new(),
            WindowsFirewallController::new(),
            QuarantineVault::open(vault_root).with_context(|| {
                format!("failed to open quarantine vault {}", vault_root.display())
            })?,
        ))
    }
    #[cfg(not(windows))]
    {
        PlatformContainmentEngine::recording(vault_root).with_context(|| {
            format!(
                "failed to open recording containment engine at {}",
                vault_root.display()
            )
        })
    }
}

pub(crate) fn receipt_from_record(
    record: &common::ContainmentLedgerRecord,
) -> Result<containment::RollbackReceipt> {
    let details = serde_json::from_str(&record.rollback_handle)
        .with_context(|| format!("invalid rollback handle for {}", record.action_id))?;
    let executed_at = chrono::DateTime::parse_from_rfc3339(&record.timestamp_utc)
        .map(|dt| dt.with_timezone(&chrono::Utc))
        .with_context(|| format!("invalid containment timestamp {}", record.timestamp_utc))?;
    Ok(containment::RollbackReceipt {
        action_id: record.action_id.clone(),
        incident_id: record.event_id.clone(),
        action: record.action_kind,
        executed_at,
        rolled_back: record.status == common::ContainmentLedgerStatus::RolledBack,
        details,
    })
}
