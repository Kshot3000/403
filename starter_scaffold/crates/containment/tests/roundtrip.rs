//! Integration coverage for allowlist, fast-path suspend, vault, firewall, and rollback.

use common::{ContainmentAction, FIREWALL_RULE_PREFIX, QUARANTINE_VAULT_DIR};
use containment::{
    firewall_rule_name, ContainmentEngine, ContainmentError, ContainmentRequest, MockProcess,
    ProcessController, RecordingContainmentEngine, RecordingFirewallController,
    RecordingProcessController, RollbackDetails,
};
use std::fs;
use std::path::PathBuf;
use uuid::Uuid;

fn temp_root(prefix: &str) -> PathBuf {
    std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4().simple()))
}

fn engine() -> (PathBuf, RecordingContainmentEngine) {
    let root = temp_root("403-ws4");
    let mut engine = RecordingContainmentEngine::recording(&root).unwrap();
    engine.process_mut().insert(MockProcess {
        pid: 4242,
        parent_pid: 1000,
        image_name: "locker.exe".into(),
        image_path: r"C:\Users\Public\locker.exe".into(),
    });
    engine.process_mut().insert(MockProcess {
        pid: 4243,
        parent_pid: 4242,
        image_name: "helper.exe".into(),
        image_path: r"C:\Users\Public\helper.exe".into(),
    });
    (root, engine)
}

fn request(action: ContainmentAction) -> ContainmentRequest {
    ContainmentRequest {
        incident_id: "incident-ws4".into(),
        action,
        pid: Some(4242),
        image_name: Some("locker.exe".into()),
        image_path: Some(r"C:\Users\Public\locker.exe".into()),
        remote_ip: Some("203.0.113.50".into()),
        file_path: None,
    }
}

#[test]
fn allowlist_enforcement_covers_names_paths_and_kernel_pids() {
    let (root, mut engine) = engine();
    for (pid, name, path) in [
        (10, "System", "System"),
        (11, "smss.exe", r"C:\Windows\System32\smss.exe"),
        (12, "csrss.exe", r"C:/Windows/System32/csrss.exe"),
        (13, "wininit.exe", r"\\?\C:\Windows\System32\wininit.exe"),
        (14, "services.exe", r"C:\Windows\System32\SERVICES.EXE"),
        (15, "lsass.exe", r"C:\Windows\System32\lsass.exe"),
        (16, "winlogon.exe", r"C:\Windows\System32\winlogon.exe"),
        (0, "locker.exe", r"C:\Users\Public\locker.exe"),
        (4, "locker.exe", r"C:\Users\Public\locker.exe"),
    ] {
        let mut req = request(ContainmentAction::SuspendProcessTree);
        req.pid = Some(pid);
        req.image_name = Some(name.into());
        req.image_path = Some(path.into());
        let err = engine.execute(req).unwrap_err();
        assert!(
            matches!(err, ContainmentError::ProtectedTarget { .. }),
            "expected allowlist rejection for {name} pid={pid}"
        );
    }
    let _ = fs::remove_dir_all(root);
}

#[test]
fn ransomware_fast_path_suspends_without_waiting_on_tier2() {
    let (root, mut engine) = engine();
    let receipt = engine
        .ransomware_fast_path_suspend(
            "ransom-1",
            4242,
            "locker.exe",
            r"C:\Users\Public\locker.exe",
        )
        .unwrap();
    assert_eq!(receipt.action, ContainmentAction::SuspendProcessTree);
    match receipt.details {
        RollbackDetails::Suspended {
            ref pids, root_pid, ..
        } => {
            assert_eq!(root_pid, 4242);
            assert_eq!(pids, &vec![4242, 4243]);
        }
        other => panic!("unexpected details {other:?}"),
    }
    assert!(engine.process().is_suspended(4242));
    assert!(engine.process().is_suspended(4243));
    engine.rollback(&receipt.action_id).unwrap();
    assert!(!engine.process().is_suspended(4242));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn aes_gcm_quarantine_restore_and_tamper_detection() {
    let (root, mut engine) = engine();
    engine
        .execute(request(ContainmentAction::SuspendProcessTree))
        .unwrap();

    let source = temp_root("403-drop").with_extension("bin");
    fs::write(&source, b"dropped-locker").unwrap();
    let mut req = request(ContainmentAction::QuarantineFile);
    req.file_path = Some(source.to_string_lossy().to_string());
    let receipt = engine.execute(req).unwrap();
    assert!(!source.exists());

    let vault_id = match &receipt.details {
        RollbackDetails::Quarantine { vault_id, .. } => vault_id.clone(),
        other => panic!("unexpected details {other:?}"),
    };
    let manifest = engine.vault().load_manifest(&vault_id).unwrap();
    assert_eq!(manifest.incident_id, "incident-ws4");
    assert_eq!(manifest.original_path, source.to_string_lossy());
    assert!(!manifest.nonce.is_empty());
    assert!(!manifest.restored);

    engine.rollback(&receipt.action_id).unwrap();
    assert_eq!(fs::read(&source).unwrap(), b"dropped-locker");
    assert!(engine.vault().load_manifest(&vault_id).unwrap().restored);

    // Fresh quarantine, then tamper with ciphertext.
    engine
        .execute(request(ContainmentAction::SuspendProcessTree))
        .unwrap();
    fs::write(&source, b"dropped-locker").unwrap();
    let mut req = request(ContainmentAction::QuarantineFile);
    req.file_path = Some(source.to_string_lossy().to_string());
    let receipt = engine.execute(req).unwrap();
    let vault_id = match &receipt.details {
        RollbackDetails::Quarantine { vault_id, .. } => vault_id.clone(),
        other => panic!("unexpected details {other:?}"),
    };
    let mut payload = engine.vault().payload_bytes(&vault_id).unwrap();
    payload[0] ^= 0x5a;
    engine
        .vault_mut()
        .overwrite_payload(&vault_id, &payload)
        .unwrap();
    let err = engine.rollback(&receipt.action_id).unwrap_err();
    assert!(matches!(err, ContainmentError::TamperedPayload));

    let _ = fs::remove_file(&source);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn firewall_rule_naming_and_rollback() {
    assert_eq!(FIREWALL_RULE_PREFIX, "403-Block-");
    assert_eq!(
        firewall_rule_name(4242, Some("203.0.113.50")).unwrap(),
        "403-Block-4242-203.0.113.50"
    );
    assert!(QUARANTINE_VAULT_DIR.ends_with(r"403\Vault"));

    let (root, mut engine) = engine();
    let receipt = engine
        .execute(request(ContainmentAction::BlockOutboundIp))
        .unwrap();
    let rule_name = match &receipt.details {
        RollbackDetails::Firewall { rule_name } => rule_name.clone(),
        other => panic!("unexpected details {other:?}"),
    };
    assert_eq!(rule_name, "403-Block-4242-203.0.113.50");
    assert!(engine.firewall().rules.contains_key(&rule_name));
    engine.rollback(&receipt.action_id).unwrap();
    assert!(!engine.firewall().rules.contains_key(&rule_name));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn full_action_to_rollback_roundtrips() {
    let (root, mut engine) = engine();

    let log = engine.execute(request(ContainmentAction::LogOnly)).unwrap();
    engine.rollback(&log.action_id).unwrap();

    let prompt = engine
        .execute(request(ContainmentAction::PromptUser))
        .unwrap();
    engine.rollback(&prompt.action_id).unwrap();

    let suspend = engine
        .execute(request(ContainmentAction::SuspendProcessTree))
        .unwrap();
    assert!(engine.process().is_suspended(4242));
    engine.rollback(&suspend.action_id).unwrap();
    assert!(!engine.process().is_suspended(4242));

    let block = engine
        .execute(request(ContainmentAction::BlockOutboundIp))
        .unwrap();
    engine.rollback(&block.action_id).unwrap();

    let source = temp_root("403-round").with_extension("bin");
    fs::write(&source, b"roundtrip").unwrap();
    engine
        .execute(request(ContainmentAction::SuspendProcessTree))
        .unwrap();
    let mut quarantine = request(ContainmentAction::QuarantineFile);
    quarantine.file_path = Some(source.to_string_lossy().to_string());
    let receipt = engine.execute(quarantine).unwrap();
    engine.rollback(&receipt.action_id).unwrap();
    assert_eq!(fs::read(&source).unwrap(), b"roundtrip");

    let _ = fs::remove_file(&source);
    let _ = fs::remove_dir_all(root);
}

#[test]
fn terminate_requires_suspend_or_confirmed_escalation() {
    let (root, mut engine) = engine();
    let err = engine
        .terminate(
            "inc",
            4242,
            Some("locker.exe"),
            Some(r"C:\Users\Public\locker.exe"),
            false,
        )
        .unwrap_err();
    assert!(matches!(
        err,
        ContainmentError::DirectTerminateDenied { pid: 4242 }
    ));

    engine
        .terminate(
            "inc",
            4242,
            Some("locker.exe"),
            Some(r"C:\Users\Public\locker.exe"),
            true,
        )
        .unwrap();
    assert!(engine.process().terminated().contains(&4242));

    let err = engine
        .terminate("inc", 4, Some("System"), Some("System"), true)
        .unwrap_err();
    assert!(matches!(err, ContainmentError::ProtectedTarget { .. }));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn recording_controllers_are_constructible_without_windows() {
    let _process = RecordingProcessController::new();
    let _firewall = RecordingFirewallController::new();
    let root = temp_root("403-ctors");
    let _engine = ContainmentEngine::<RecordingProcessController, RecordingFirewallController>::new(
        RecordingProcessController::new(),
        RecordingFirewallController::new(),
        containment::QuarantineVault::open(&root).unwrap(),
    );
    let _ = fs::remove_dir_all(root);
}
