//! Shared service runtime: baseline store, Tier 1 scorer, Authenticode cache,
//! and containment engine.
//!
//! Linux CI uses the recording containment backends. Windows builds wire the
//! real `#[cfg(windows)]` process, firewall, and vault controllers.

use crate::authenticode::AuthenticodeCache;
use crate::baseline::BaselineStore;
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

/// In-process state shared by the telemetry loop and `\\.\pipe\403Ipc`.
pub struct ServiceRuntime {
    pub store: BaselineStore,
    pub scorer: Tier1Scorer,
    pub engine: PlatformContainmentEngine,
    pub authenticode: AuthenticodeCache,
}

/// Shared runtime handle used by the IPC dispatcher and event loop.
pub type SharedRuntime = Arc<Mutex<ServiceRuntime>>;

impl ServiceRuntime {
    /// Opens the SQLite baseline, loads the Tier 1 scorer, and opens the vault.
    pub fn open(db_path: impl AsRef<Path>, vault_root: impl AsRef<Path>) -> Result<Self> {
        let store = BaselineStore::open(db_path)?;
        let engine = open_engine(vault_root.as_ref())?;
        let mut runtime = Self {
            store,
            scorer: Tier1Scorer::load_default(),
            engine,
            authenticode: AuthenticodeCache::platform_default(),
        };
        runtime.rehydrate_engine_ledger()?;
        Ok(runtime)
    }

    /// In-memory runtime for Linux unit tests.
    pub fn open_in_memory(vault_root: impl AsRef<Path>) -> Result<Self> {
        let store = BaselineStore::open_in_memory()?;
        let engine = open_engine(vault_root.as_ref())?;
        Ok(Self {
            store,
            scorer: Tier1Scorer::fallback(),
            engine,
            authenticode: AuthenticodeCache::platform_default(),
        })
    }

    /// Replace the Authenticode cache without changing the other runtime handles.
    pub fn with_authenticode_cache(mut self, authenticode: AuthenticodeCache) -> Self {
        self.authenticode = authenticode;
        self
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
