//! Strict `403-Block-<PID>` validation, per-PID cleanup, and 1-click rollback.

use common::{ContainmentAction, FIREWALL_RULE_PREFIX};
use containment::firewall::{parse_rule_name, validate_rule_name};
use containment::{
    firewall_rule_name, ContainmentError, ContainmentRequest, FirewallController, MockProcess,
    RecordingContainmentEngine, RecordingFirewallController, RollbackDetails,
};
use std::fs;
use std::path::PathBuf;
use uuid::Uuid;

fn temp_root(prefix: &str) -> PathBuf {
    std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4().simple()))
}

fn engine() -> (PathBuf, RecordingContainmentEngine) {
    let root = temp_root("403-fw");
    let mut engine = RecordingContainmentEngine::recording(&root).unwrap();
    engine.process_mut().insert(MockProcess {
        pid: 4242,
        parent_pid: 1000,
        image_name: "locker.exe".into(),
        image_path: r"C:\Users\Public\locker.exe".into(),
    });
    (root, engine)
}

fn block_request(pid: u32, ip: &str) -> ContainmentRequest {
    ContainmentRequest {
        incident_id: "incident-fw".into(),
        action: ContainmentAction::BlockOutboundIp,
        pid: Some(pid),
        image_name: Some("locker.exe".into()),
        image_path: Some(r"C:\Users\Public\locker.exe".into()),
        remote_ip: Some(ip.into()),
        file_path: None,
    }
}

#[test]
fn canonical_names_round_trip_through_the_parser() {
    assert_eq!(FIREWALL_RULE_PREFIX, "403-Block-");
    let ipv4 = firewall_rule_name(4242, Some("203.0.113.50")).unwrap();
    let parsed = parse_rule_name(&ipv4).unwrap();
    assert_eq!(parsed.pid, 4242);
    assert_eq!(parsed.ip.as_deref(), Some("203.0.113.50"));

    let ipv6 = firewall_rule_name(5100, Some("2001:db8::24")).unwrap();
    assert_eq!(ipv6, "403-Block-5100-2001-db8--24");
    assert_eq!(
        parse_rule_name(&ipv6).unwrap().ip.as_deref(),
        Some("2001:db8::24")
    );
    assert!(validate_rule_name("403-Block-5100").is_ok());
}

#[test]
fn rejects_rule_names_outside_the_closed_grammar() {
    for name in [
        "Core Networking",
        "403-Block-4242-203.0.113.50 && netsh",
        "403-Block-4242-",
        "403-Block-04242-203.0.113.50",
        "403-Block-4242-203.0.113.50/32",
    ] {
        let err = validate_rule_name(name).unwrap_err();
        assert!(
            matches!(err, ContainmentError::InvalidRuleName(_)),
            "expected InvalidRuleName for {name}"
        );
    }
}

#[test]
fn cleanup_removes_only_the_target_pid_rules() {
    let mut fw = RecordingFirewallController::new();
    fw.block_outbound_ip(4242, "203.0.113.50").unwrap();
    fw.block_outbound_ip(4242, "198.51.100.9").unwrap();
    fw.block_outbound_ip(5100, "203.0.113.50").unwrap();

    let removed = fw.remove_rules_for_pid(4242).unwrap();
    assert_eq!(
        removed,
        vec![
            "403-Block-4242-198.51.100.9".to_string(),
            "403-Block-4242-203.0.113.50".to_string()
        ]
    );
    assert!(fw.rules_for_pid(4242).is_empty());
    assert_eq!(
        fw.list_rule_names(),
        vec!["403-Block-5100-203.0.113.50".to_string()]
    );
}

#[test]
fn engine_rollback_and_pid_cleanup_share_the_same_grammar() {
    let (root, mut engine) = engine();
    let first = engine.execute(block_request(4242, "203.0.113.50")).unwrap();
    let second = engine.execute(block_request(4242, "198.51.100.9")).unwrap();
    let first_rule = match &first.details {
        RollbackDetails::Firewall { rule_name } => rule_name.clone(),
        other => panic!("unexpected details {other:?}"),
    };
    assert_eq!(first_rule, "403-Block-4242-203.0.113.50");
    assert_eq!(engine.firewall().list_rule_names().len(), 2);

    engine.rollback(&first.action_id).unwrap();
    assert!(!engine.firewall().rules.contains_key(&first_rule));
    assert_eq!(engine.firewall().list_rule_names().len(), 1);

    let cleaned = engine.cleanup_firewall_rules_for_pid(4242).unwrap();
    assert_eq!(cleaned, vec!["403-Block-4242-198.51.100.9".to_string()]);
    assert!(engine.firewall().list_rule_names().is_empty());
    engine.rollback(&second.action_id).unwrap();

    let err = engine.cleanup_firewall_rules_for_pid(4).unwrap_err();
    assert!(matches!(err, ContainmentError::ProtectedTarget { .. }));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn duplicate_blocks_do_not_create_a_second_rule() {
    let (root, mut engine) = engine();
    let first = engine.execute(block_request(4242, "203.0.113.50")).unwrap();
    let second = engine
        .execute(block_request(4242, " 203.0.113.50 "))
        .unwrap();
    match (&first.details, &second.details) {
        (
            RollbackDetails::Firewall {
                rule_name: left, ..
            },
            RollbackDetails::Firewall {
                rule_name: right, ..
            },
        ) => assert_eq!(left, right),
        other => panic!("unexpected details {other:?}"),
    }
    assert_eq!(engine.firewall().list_rule_names().len(), 1);
    engine.rollback(&first.action_id).unwrap();
    engine.rollback(&second.action_id).unwrap();
    assert!(engine.firewall().list_rule_names().is_empty());
    let _ = fs::remove_dir_all(root);
}
