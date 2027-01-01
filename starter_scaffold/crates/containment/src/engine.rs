//! Containment engine and rollback ledger.

use crate::allowlist::{enforce_file_allowlist, enforce_process_allowlist};
use crate::error::{ContainmentError, Result};
use crate::firewall::{validate_rule_name, FirewallController, RecordingFirewallController};
use crate::process::{ProcessController, ProcessIdentity, RecordingProcessController};
use crate::vault::QuarantineVault;
use chrono::{DateTime, Utc};
use common::ContainmentAction;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use uuid::Uuid;

/// Engine input. Fields required depend on [`ContainmentAction`].
#[derive(Debug, Clone)]
pub struct ContainmentRequest {
    pub incident_id: String,
    pub action: ContainmentAction,
    pub pid: Option<u32>,
    pub image_name: Option<String>,
    pub image_path: Option<String>,
    pub remote_ip: Option<String>,
    pub file_path: Option<String>,
}

/// Structured rollback payload recorded after a successful action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RollbackDetails {
    Logged,
    Prompted,
    Suspended {
        pids: Vec<u32>,
        root_pid: u32,
        /// Lets a restarted service find the frozen processes again. Missing
        /// in actions stored by older versions.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        frozen: Vec<ProcessIdentity>,
    },
    Firewall {
        rule_name: String,
    },
    Quarantine {
        vault_id: String,
        original_path: String,
    },
    Terminated {
        pid: u32,
    },
}

/// Receipt stored in the rollback ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackReceipt {
    pub action_id: String,
    pub incident_id: String,
    pub action: ContainmentAction,
    pub executed_at: DateTime<Utc>,
    pub rolled_back: bool,
    pub details: RollbackDetails,
}

/// Executes locked containment actions and records 1-click rollback receipts.
pub struct ContainmentEngine<P, F> {
    process: P,
    firewall: F,
    vault: QuarantineVault,
    ledger: HashMap<String, RollbackReceipt>,
}

/// Linux-test engine wired to recording controllers.
pub type RecordingContainmentEngine =
    ContainmentEngine<RecordingProcessController, RecordingFirewallController>;

impl<P: ProcessController, F: FirewallController> ContainmentEngine<P, F> {
    pub fn new(process: P, firewall: F, vault: QuarantineVault) -> Self {
        Self {
            process,
            firewall,
            vault,
            ledger: HashMap::new(),
        }
    }

    pub fn process(&self) -> &P {
        &self.process
    }

    pub fn process_mut(&mut self) -> &mut P {
        &mut self.process
    }

    pub fn firewall(&self) -> &F {
        &self.firewall
    }

    pub fn vault(&self) -> &QuarantineVault {
        &self.vault
    }

    pub fn vault_mut(&mut self) -> &mut QuarantineVault {
        &mut self.vault
    }

    pub fn receipt(&self, action_id: &str) -> Option<&RollbackReceipt> {
        self.ledger.get(action_id)
    }

    /// Rehydrates a persisted rollback receipt so 1-click rollback survives restart.
    pub fn remember_receipt(&mut self, receipt: RollbackReceipt) {
        self.ledger.insert(receipt.action_id.clone(), receipt);
    }

    /// Execute one locked [`ContainmentAction`].
    pub fn execute(&mut self, request: ContainmentRequest) -> Result<RollbackReceipt> {
        match request.action {
            ContainmentAction::LogOnly | ContainmentAction::PromptUser => {
                let details = details_for_passive(request.action);
                self.record(request, details)
            }
            ContainmentAction::SuspendProcessTree => self.suspend(request, false),
            ContainmentAction::BlockOutboundIp => self.block(request),
            ContainmentAction::QuarantineFile => self.quarantine(request),
        }
    }

    /// Ransomware fast-path: suspend immediately without waiting on Tier 2.
    pub fn ransomware_fast_path_suspend(
        &mut self,
        incident_id: impl Into<String>,
        pid: u32,
        image_name: impl Into<String>,
        image_path: impl Into<String>,
    ) -> Result<RollbackReceipt> {
        let request = ContainmentRequest {
            incident_id: incident_id.into(),
            action: ContainmentAction::SuspendProcessTree,
            pid: Some(pid),
            image_name: Some(image_name.into()),
            image_path: Some(image_path.into()),
            remote_ip: None,
            file_path: None,
        };
        self.suspend(request, true)
    }

    /// Terminate only after suspension, unless `confirmed_escalation` is set.
    pub fn terminate(
        &mut self,
        incident_id: impl Into<String>,
        pid: u32,
        image_name: Option<&str>,
        image_path: Option<&str>,
        confirmed_escalation: bool,
    ) -> Result<RollbackReceipt> {
        enforce_process_allowlist(Some(pid), image_name, image_path)?;
        if !self.process.is_suspended(pid) {
            if !confirmed_escalation {
                return Err(ContainmentError::DirectTerminateDenied { pid });
            }
            self.process.suspend_process_tree(pid)?;
        }
        self.process.terminate_suspended_process(pid)?;
        let receipt = RollbackReceipt {
            action_id: Uuid::new_v4().to_string(),
            incident_id: incident_id.into(),
            action: ContainmentAction::SuspendProcessTree,
            executed_at: Utc::now(),
            rolled_back: false,
            details: RollbackDetails::Terminated { pid },
        };
        self.ledger
            .insert(receipt.action_id.clone(), receipt.clone());
        Ok(receipt)
    }

    /// Remove every tracked `403-Block-<PID>` rule for `pid`.
    pub fn cleanup_firewall_rules_for_pid(&mut self, pid: u32) -> Result<Vec<String>> {
        enforce_process_allowlist(Some(pid), None, None)?;
        self.firewall.remove_rules_for_pid(pid)
    }

    /// 1-click rollback: resume PIDs, remove firewall rules, restore files.
    pub fn rollback(&mut self, action_id: &str) -> Result<RollbackReceipt> {
        let mut receipt = self
            .ledger
            .get(action_id)
            .cloned()
            .ok_or_else(|| ContainmentError::UnknownActionId(action_id.to_string()))?;
        if receipt.rolled_back {
            return Err(ContainmentError::AlreadyRolledBack(action_id.to_string()));
        }
        match &receipt.details {
            RollbackDetails::Logged | RollbackDetails::Prompted => {}
            RollbackDetails::Suspended {
                root_pid, frozen, ..
            } => {
                self.process.adopt_frozen(*root_pid, frozen);
                self.process.resume_process_tree(*root_pid)?;
            }
            RollbackDetails::Firewall { rule_name } => {
                validate_rule_name(rule_name)?;
                self.firewall.remove_rule(rule_name)?;
            }
            RollbackDetails::Quarantine { vault_id, .. } => {
                self.vault.restore(vault_id, false)?;
            }
            RollbackDetails::Terminated { .. } => {
                return Err(ContainmentError::Platform(
                    "terminated processes cannot be resumed".into(),
                ));
            }
        }
        receipt.rolled_back = true;
        self.ledger.insert(action_id.to_string(), receipt.clone());
        Ok(receipt)
    }

    fn suspend(&mut self, request: ContainmentRequest, fast_path: bool) -> Result<RollbackReceipt> {
        let pid = request.pid.ok_or(ContainmentError::MissingField("pid"))?;
        enforce_process_allowlist(
            Some(pid),
            request.image_name.as_deref(),
            request.image_path.as_deref(),
        )?;
        // The program may have ended while its events waited, and Windows can give
        // its PID to another one.
        let name = request.image_name.as_deref().unwrap_or("");
        if !name.is_empty() && !self.process.still_runs(pid, name) {
            return Err(ContainmentError::Platform(format!(
                "pid {pid} no longer runs {name}"
            )));
        }
        let pids = if fast_path {
            self.process.ransomware_fast_path_suspend(pid)?
        } else {
            self.process.suspend_process_tree(pid)?
        };
        if pids.is_empty() {
            // The first freeze already has a ledger entry that can undo it.
            return Err(ContainmentError::Platform(format!(
                "pid {pid} is already suspended"
            )));
        }
        let frozen = self.process.frozen_under(pid);
        self.record(
            request,
            RollbackDetails::Suspended {
                pids,
                root_pid: pid,
                frozen,
            },
        )
    }

    fn block(&mut self, request: ContainmentRequest) -> Result<RollbackReceipt> {
        let pid = request.pid.ok_or(ContainmentError::MissingField("pid"))?;
        let ip = request
            .remote_ip
            .as_deref()
            .ok_or(ContainmentError::MissingField("remote_ip"))?;
        enforce_process_allowlist(
            Some(pid),
            request.image_name.as_deref(),
            request.image_path.as_deref(),
        )?;
        let rule_name = self.firewall.block_outbound_ip(pid, ip)?;
        self.record(request, RollbackDetails::Firewall { rule_name })
    }

    fn quarantine(&mut self, request: ContainmentRequest) -> Result<RollbackReceipt> {
        let file_path = request
            .file_path
            .clone()
            .ok_or(ContainmentError::MissingField("file_path"))?;
        enforce_file_allowlist(&file_path)?;
        if request.pid.is_some() || request.image_name.is_some() || request.image_path.is_some() {
            enforce_process_allowlist(
                request.pid,
                request.image_name.as_deref(),
                request.image_path.as_deref(),
            )?;
        }
        if let Some(pid) = request.pid {
            if !self.process.is_suspended(pid) {
                return Err(ContainmentError::DirectTerminateDenied { pid });
            }
        }
        let manifest = self
            .vault
            .quarantine_file(&request.incident_id, PathBuf::from(&file_path))?;
        self.record(
            request,
            RollbackDetails::Quarantine {
                vault_id: manifest.vault_id,
                original_path: manifest.original_path,
            },
        )
    }

    fn record(
        &mut self,
        request: ContainmentRequest,
        details: RollbackDetails,
    ) -> Result<RollbackReceipt> {
        let receipt = RollbackReceipt {
            action_id: Uuid::new_v4().to_string(),
            incident_id: request.incident_id,
            action: request.action,
            executed_at: Utc::now(),
            rolled_back: false,
            details,
        };
        self.ledger
            .insert(receipt.action_id.clone(), receipt.clone());
        Ok(receipt)
    }
}

impl RecordingContainmentEngine {
    /// Test engine with recording controllers and a vault at `vault_root`.
    pub fn recording(vault_root: impl Into<PathBuf>) -> Result<Self> {
        Ok(Self::new(
            RecordingProcessController::new(),
            RecordingFirewallController::new(),
            QuarantineVault::open(vault_root.into())?,
        ))
    }
}

fn details_for_passive(action: ContainmentAction) -> RollbackDetails {
    match action {
        ContainmentAction::PromptUser => RollbackDetails::Prompted,
        _ => RollbackDetails::Logged,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::MockProcess;
    use std::fs;

    fn engine() -> (PathBuf, RecordingContainmentEngine) {
        let root = std::env::temp_dir().join(format!("403-engine-{}", Uuid::new_v4().simple()));
        let engine = RecordingContainmentEngine::recording(&root).unwrap();
        (root, engine)
    }

    fn suspend_request(pid: u32, name: &str) -> ContainmentRequest {
        ContainmentRequest {
            incident_id: "inc".into(),
            action: ContainmentAction::SuspendProcessTree,
            pid: Some(pid),
            image_name: Some(name.into()),
            image_path: Some(format!(r"C:\Users\Public\{name}")),
            remote_ip: None,
            file_path: None,
        }
    }

    #[test]
    fn allowlist_blocks_suspend_of_lsass_and_pid_four() {
        let (root, mut engine) = engine();
        let err = engine
            .execute(suspend_request(50, "lsass.exe"))
            .unwrap_err();
        assert!(matches!(err, ContainmentError::ProtectedTarget { .. }));
        let err = engine
            .execute(suspend_request(4, "locker.exe"))
            .unwrap_err();
        assert!(matches!(err, ContainmentError::ProtectedTarget { .. }));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn suspend_and_rollback_roundtrip() {
        let (root, mut engine) = engine();
        engine.process_mut().insert(MockProcess {
            pid: 77,
            parent_pid: 1,
            image_name: "locker.exe".into(),
            image_path: r"C:\Users\Public\locker.exe".into(),
        });
        let receipt = engine.execute(suspend_request(77, "locker.exe")).unwrap();
        assert!(engine.process().is_suspended(77));
        engine.rollback(&receipt.action_id).unwrap();
        assert!(!engine.process().is_suspended(77));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn firewall_rollback_rejects_tampered_rule_name() {
        let (root, mut engine) = engine();
        engine.remember_receipt(RollbackReceipt {
            action_id: "tampered".into(),
            incident_id: "inc".into(),
            action: ContainmentAction::BlockOutboundIp,
            executed_at: Utc::now(),
            rolled_back: false,
            details: RollbackDetails::Firewall {
                rule_name: "403-Block-77-198.51.100.9;calc".into(),
            },
        });
        let err = engine.rollback("tampered").unwrap_err();
        assert!(matches!(err, ContainmentError::InvalidRuleName(_)));
        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn a_freeze_can_be_undone_after_a_service_restart() {
        let locker = |parent| MockProcess {
            pid: 4242,
            parent_pid: parent,
            image_name: "locker.exe".into(),
            image_path: r"C:\Users\Public\locker.exe".into(),
        };
        let (root, mut before) = engine();
        before.process_mut().insert(locker(1000));
        let receipt = before
            .ransomware_fast_path_suspend("e", 4242, "locker.exe", r"C:\Users\Public\locker.exe")
            .unwrap();
        let stored = serde_json::to_string(&receipt).unwrap();

        let resumed_by_new_run = |reused: bool| {
            let (root, mut after) = engine();
            after.process_mut().insert(locker(1000));
            if reused {
                after.process_mut().insert(locker(1));
            }
            after.remember_receipt(serde_json::from_str(&stored).unwrap());
            after.rollback(&receipt.action_id).unwrap();
            let _ = fs::remove_dir_all(root);
            after.process().operations.last().cloned().unwrap()
        };
        assert_eq!(resumed_by_new_run(false), "resume_tree:4242:4242");
        // Another process has taken the PID since.
        assert_eq!(resumed_by_new_run(true), "resume_tree:4242:");
        let _ = fs::remove_dir_all(root);
    }
}
