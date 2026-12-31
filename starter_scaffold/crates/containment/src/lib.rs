//! Reversible endpoint containment for Project 403.
//!
//! The engine accepts only the locked [`common::ContainmentAction`] enums,
//! enforces the protected OS allowlist, and records a rollback receipt for
//! every executed action. Win32 / NTAPI / COM / DACL backends compile only
//! on Windows; Linux CI uses deterministic recording controllers.

pub mod allowlist;
pub mod engine;
pub mod error;
pub mod firewall;
pub mod process;
pub mod vault;
mod vault_key;

pub use allowlist::{enforce_file_allowlist, enforce_process_allowlist};
pub use engine::{
    ContainmentEngine, ContainmentRequest, RecordingContainmentEngine, RollbackDetails,
    RollbackReceipt,
};
pub use error::{ContainmentError, Result};
pub use firewall::{
    firewall_rule_name, sanitize_ip_for_rule, FirewallController, RecordingFirewallController,
};
pub use process::{MockProcess, ProcessController, RecordingProcessController};
pub use vault::{default_vault_root, restrict_to_system, QuarantineVault, VaultManifest};

#[cfg(windows)]
pub use firewall::WindowsFirewallController;
#[cfg(windows)]
pub use process::WindowsProcessController;
