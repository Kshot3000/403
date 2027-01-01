//! Process-tree identity pinning, scoped resume, and allowlist checks.

use containment::process::{
    identities_match, plan_suspend_tree, walk_process_tree, ProcessIdentity,
};
use containment::{ContainmentError, MockProcess, ProcessController, RecordingProcessController};

fn proc(pid: u32, parent: u32, name: &str) -> MockProcess {
    MockProcess {
        pid,
        parent_pid: parent,
        image_name: name.to_string(),
        image_path: format!(r"C:\Users\Public\{name}"),
    }
}

fn identity(pid: u32, parent: u32, name: &str, path: &str) -> ProcessIdentity {
    ProcessIdentity {
        pid,
        parent_pid: parent,
        image_name: name.to_string(),
        image_path: path.to_string(),
        start_token: pid as u64,
    }
}

#[test]
fn scoped_resume_leaves_the_other_incident_frozen() {
    let mut ctl = RecordingProcessController::new();
    ctl.insert(proc(4242, 1000, "locker.exe"));
    ctl.insert(proc(4243, 4242, "helper.exe"));
    ctl.insert(proc(5100, 1000, "beacon.exe"));

    ctl.ransomware_fast_path_suspend(4242).unwrap();
    ctl.suspend_process_tree(5100).unwrap();
    assert!(ctl.is_suspended(4242));
    assert!(ctl.is_suspended(5100));

    let resumed = ctl.resume_process_tree(4242).unwrap();
    assert_eq!(resumed, vec![4242, 4243]);
    assert!(!ctl.is_suspended(4242));
    assert!(!ctl.is_suspended(4243));
    assert!(ctl.is_suspended(5100));
}

#[test]
fn reused_pid_cannot_inherit_a_prior_suspend() {
    let mut ctl = RecordingProcessController::new();
    ctl.insert(proc(4242, 1000, "locker.exe"));
    ctl.suspend_process_tree(4242).unwrap();
    ctl.insert(proc(4242, 1000, "notepad.exe"));

    let err = ctl.terminate_suspended_process(4242).unwrap_err();
    assert!(matches!(err, ContainmentError::Platform(_)));
    assert!(!ctl.terminated().contains(&4242));

    let resumed = ctl.resume_process_tree(4242).unwrap();
    assert!(resumed.is_empty());
    assert!(!ctl.is_suspended(4242));
}

#[test]
fn planner_refuses_protected_root_and_walks_only_live_children() {
    let snapshot = vec![
        identity(4, 0, "System", "System"),
        identity(100, 4, "locker.exe", r"C:\Users\Public\locker.exe"),
        identity(101, 100, "child.exe", r"C:\Users\Public\child.exe"),
        identity(200, 4, "other.exe", r"C:\Users\Public\other.exe"),
    ];
    assert!(plan_suspend_tree(4, &snapshot).is_err());
    assert_eq!(walk_process_tree(100, &snapshot), vec![100, 101]);
    let planned = plan_suspend_tree(100, &snapshot).unwrap();
    assert_eq!(
        planned.iter().map(|item| item.pid).collect::<Vec<_>>(),
        vec![100, 101]
    );
}

#[test]
fn a_reused_parent_pid_does_not_bring_in_unrelated_programs() {
    let at = |pid, parent, name: &str, path: &str, start| ProcessIdentity {
        start_token: start,
        ..identity(pid, parent, name, path)
    };
    // Explorer and the agent were started by programs that are gone. The locker
    // later got the PID that both still name as their parent.
    let snapshot = vec![
        at(100, 50, "locker.exe", r"C:\Users\Public\locker.exe", 90),
        at(101, 100, "child.exe", r"C:\Users\Public\child.exe", 91),
        at(200, 100, "explorer.exe", r"C:\Windows\explorer.exe", 10),
        at(201, 200, "game.exe", r"C:\Games\game.exe", 95),
        at(300, 100, "agent.exe", r"C:\Agent\agent.exe", 11),
        at(301, 300, "build.exe", r"C:\Agent\build.exe", 96),
    ];
    let planned = plan_suspend_tree(100, &snapshot).unwrap();
    let pids: Vec<u32> = planned.iter().map(|item| item.pid).collect();
    assert_eq!(pids, vec![100, 101]);
}

#[test]
fn a_freeze_passes_over_the_desktop_and_what_it_opened() {
    let snapshot = vec![
        identity(100, 50, "locker.exe", r"C:\Users\Public\locker.exe"),
        identity(101, 100, "explorer.exe", r"C:\Windows\explorer.exe"),
        identity(102, 101, "game.exe", r"C:\Games\game.exe"),
        identity(103, 100, "explorer.exe", r"C:\Users\Public\explorer.exe"),
    ];
    let planned = plan_suspend_tree(100, &snapshot).unwrap();
    let pids: Vec<u32> = planned.iter().map(|item| item.pid).collect();
    assert_eq!(pids, vec![100, 103]);
}

#[test]
fn identity_pin_accepts_normalized_paths_and_rejects_reuse() {
    let original = identity(77, 1, "locker.exe", r"\\?\C:\Users\Public\locker.exe");
    let same = identity(77, 1, "LOCKER.EXE", r"C:/Users/Public/locker.exe");
    let mut reused = original.clone();
    reused.start_token = 99;
    assert!(identities_match(&original, &same));
    assert!(!identities_match(&original, &reused));
}
