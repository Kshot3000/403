//! Process-tree suspend / resume / terminate controller.
//!
//! Production Windows builds call `NtSuspendProcess` / `NtResumeProcess`.
//! Linux tests use [`RecordingProcessController`].
//!
//! Every mutating path pins a process lifetime (PID + image + start token)
//! so a reused PID cannot be suspended, resumed, or terminated as if it were
//! the original incident. Resume is scoped to the requested tree.

use crate::allowlist::enforce_process_allowlist;
use crate::error::{ContainmentError, Result};
use common::{is_protected_containment_target, keeps_windows_usable, process_file_name};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};

/// Suspend, resume, and terminate process trees.
pub trait ProcessController {
    /// Freeze `pid` and its descendants. Used by the ransomware fast-path
    /// without waiting on Tier 2 inference.
    fn suspend_process_tree(&mut self, pid: u32) -> Result<Vec<u32>>;

    /// Resume a previously suspended tree.
    fn resume_process_tree(&mut self, pid: u32) -> Result<Vec<u32>>;

    /// Terminate a PID only after it has been suspended.
    fn terminate_suspended_process(&mut self, pid: u32) -> Result<()>;

    fn is_suspended(&self, pid: u32) -> bool;

    /// False when `pid` now belongs to another program than `image_name`.
    fn still_runs(&self, _pid: u32, _image_name: &str) -> bool {
        true
    }

    /// Identities this controller froze under `root`, to be stored with the
    /// action so that it can still be undone after a service restart.
    fn frozen_under(&self, root: u32) -> Vec<ProcessIdentity>;

    /// Takes back processes that an earlier run of the service froze.
    /// Processes this controller already tracks are left alone.
    fn adopt_frozen(&mut self, root: u32, identities: &[ProcessIdentity]);

    /// True when the owner resumed this process and it is still the same
    /// process. A new process that reuses the PID, or a restart of the same
    /// program, is never treated as released.
    fn is_released(&mut self, pid: u32) -> bool;

    /// Judge these processes again. Used when 403 itself let them continue, so
    /// that only the owner's word can switch off the ransomware rule.
    fn forget_released(&mut self, pids: &[u32]);

    /// Immediate ransomware fast-path: suspend now, do not wait on Tier 2.
    fn ransomware_fast_path_suspend(&mut self, pid: u32) -> Result<Vec<u32>> {
        self.suspend_process_tree(pid)
    }
}

/// In-memory process record used by the recording controller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MockProcess {
    pub pid: u32,
    pub parent_pid: u32,
    pub image_name: String,
    pub image_path: String,
}

/// Snapshot identity used to walk trees and pin a PID lifetime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub parent_pid: u32,
    pub image_name: String,
    pub image_path: String,
    /// Process creation token. Zero means the token was unavailable.
    pub start_token: u64,
}

/// One frozen process, bound to the tree root that suspended it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SuspendedTarget {
    identity: ProcessIdentity,
    root_pid: u32,
}

/// Deterministic cross-platform controller that records every operation.
#[derive(Debug, Default)]
pub struct RecordingProcessController {
    processes: HashMap<u32, MockProcess>,
    children: HashMap<u32, Vec<u32>>,
    generations: HashMap<u32, u64>,
    next_generation: u64,
    suspended: HashSet<u32>,
    suspended_targets: HashMap<u32, SuspendedTarget>,
    released: HashMap<u32, ProcessIdentity>,
    terminated: HashSet<u32>,
    pub operations: Vec<String>,
}

impl RecordingProcessController {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, process: MockProcess) {
        if let Some(previous) = self.processes.get(&process.pid) {
            if let Some(kids) = self.children.get_mut(&previous.parent_pid) {
                kids.retain(|child| *child != process.pid);
            }
        }
        if process.parent_pid != 0 && process.parent_pid != process.pid {
            let kids = self.children.entry(process.parent_pid).or_default();
            if !kids.contains(&process.pid) {
                kids.push(process.pid);
            }
        }
        self.next_generation = self.next_generation.saturating_add(1);
        self.generations.insert(process.pid, self.next_generation);
        self.processes.insert(process.pid, process);
    }

    pub fn terminated(&self) -> &HashSet<u32> {
        &self.terminated
    }

    pub fn suspended_pids(&self) -> &HashSet<u32> {
        &self.suspended
    }

    fn snapshot(&self) -> Vec<ProcessIdentity> {
        let mut identities: Vec<ProcessIdentity> = self
            .processes
            .values()
            .map(|proc| ProcessIdentity {
                pid: proc.pid,
                parent_pid: proc.parent_pid,
                image_name: proc.image_name.clone(),
                image_path: proc.image_path.clone(),
                start_token: self.generations.get(&proc.pid).copied().unwrap_or(0),
            })
            .collect();
        identities.sort_by_key(|identity| identity.pid);
        identities
    }

    fn live_identity(&self, pid: u32) -> ProcessIdentity {
        self.snapshot()
            .into_iter()
            .find(|identity| identity.pid == pid)
            .unwrap_or(ProcessIdentity {
                pid,
                parent_pid: 0,
                image_name: format!("pid-{pid}"),
                image_path: String::new(),
                start_token: 0,
            })
    }

    fn mark_suspended(&mut self, identity: ProcessIdentity, root_pid: u32) {
        self.suspended.insert(identity.pid);
        self.suspended_targets
            .insert(identity.pid, SuspendedTarget { identity, root_pid });
    }

    fn clear_suspended(&mut self, pid: u32) {
        self.suspended.remove(&pid);
        self.suspended_targets.remove(&pid);
    }
}

impl ProcessController for RecordingProcessController {
    fn suspend_process_tree(&mut self, pid: u32) -> Result<Vec<u32>> {
        let snapshot = self.snapshot();
        let planned = if snapshot.iter().any(|identity| identity.pid == pid) {
            plan_suspend_tree(pid, &snapshot)?
        } else {
            let identity = self.live_identity(pid);
            enforce_identity_allowlist(&identity)?;
            vec![identity]
        };
        let mut frozen = Vec::new();
        for identity in planned {
            self.mark_suspended(identity.clone(), pid);
            frozen.push(identity.pid);
        }
        self.operations
            .push(format!("suspend_tree:{pid}:{}", join_pids(&frozen)));
        Ok(frozen)
    }

    fn resume_process_tree(&mut self, pid: u32) -> Result<Vec<u32>> {
        let snapshot = self.snapshot();
        let planned = plan_resume_pids(pid, &snapshot, &self.suspended_targets);
        let mut resumed = Vec::new();
        for member in planned {
            let Some(recorded) = self.suspended_targets.get(&member).cloned() else {
                continue;
            };
            if let Some(live) = snapshot.iter().find(|identity| identity.pid == member) {
                if !identities_match(&recorded.identity, live) {
                    // PID was reused. Drop the stale freeze record and leave
                    // the replacement process untouched.
                    self.clear_suspended(member);
                    continue;
                }
            }
            self.clear_suspended(member);
            self.released.insert(member, recorded.identity);
            resumed.push(member);
        }
        self.operations
            .push(format!("resume_tree:{pid}:{}", join_pids(&resumed)));
        Ok(resumed)
    }

    fn terminate_suspended_process(&mut self, pid: u32) -> Result<()> {
        let live = self.live_identity(pid);
        enforce_identity_allowlist(&live)?;
        if !self.suspended.contains(&pid) {
            return Err(ContainmentError::NotSuspended { pid });
        }
        if let Some(recorded) = self.suspended_targets.get(&pid) {
            if self.processes.contains_key(&pid) && !identities_match(&recorded.identity, &live) {
                return Err(ContainmentError::Platform(format!(
                    "pid {pid} identity changed after suspend"
                )));
            }
        }
        self.clear_suspended(pid);
        self.terminated.insert(pid);
        self.operations.push(format!("terminate:{pid}"));
        Ok(())
    }

    fn is_suspended(&self, pid: u32) -> bool {
        self.suspended.contains(&pid)
    }

    fn frozen_under(&self, root: u32) -> Vec<ProcessIdentity> {
        frozen_under(root, &self.suspended_targets)
    }

    fn adopt_frozen(&mut self, root: u32, identities: &[ProcessIdentity]) {
        adopt_frozen(root, identities, &mut self.suspended_targets);
        self.suspended = self.suspended_targets.keys().copied().collect();
    }

    fn is_released(&mut self, pid: u32) -> bool {
        let live = self.live_identity(pid);
        self.released
            .get(&pid)
            .is_some_and(|released| identities_match(released, &live))
    }

    fn forget_released(&mut self, pids: &[u32]) {
        self.released.retain(|pid, _| !pids.contains(pid));
    }
}

fn frozen_under(root: u32, targets: &HashMap<u32, SuspendedTarget>) -> Vec<ProcessIdentity> {
    let mut found: Vec<_> = targets
        .values()
        .filter(|target| target.root_pid == root)
        .map(|target| target.identity.clone())
        .collect();
    found.sort_by_key(|identity| identity.pid);
    found
}

/// Without a start token a reused PID could pass for the frozen process.
fn adopt_frozen(
    root: u32,
    identities: &[ProcessIdentity],
    targets: &mut HashMap<u32, SuspendedTarget>,
) {
    for identity in identities
        .iter()
        .filter(|identity| identity.start_token != 0)
    {
        targets
            .entry(identity.pid)
            .or_insert_with(|| SuspendedTarget {
                identity: identity.clone(),
                root_pid: root,
            });
    }
}

fn join_pids(pids: &[u32]) -> String {
    pids.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn enforce_identity_allowlist(identity: &ProcessIdentity) -> Result<()> {
    enforce_process_allowlist(
        Some(identity.pid),
        Some(&identity.image_name),
        if identity.image_path.is_empty() {
            None
        } else {
            Some(&identity.image_path)
        },
    )
}

fn is_protected_identity(identity: &ProcessIdentity) -> bool {
    is_protected_containment_target(identity.pid, &identity.image_name)
        || (!identity.image_path.is_empty()
            && is_protected_containment_target(identity.pid, &identity.image_path))
}

/// Returns true when `live` is the same process lifetime as `expected`.
pub fn identities_match(expected: &ProcessIdentity, live: &ProcessIdentity) -> bool {
    if expected.pid != live.pid {
        return false;
    }
    if expected.start_token != 0
        && live.start_token != 0
        && expected.start_token != live.start_token
    {
        return false;
    }
    let expected_name = identity_file_name(expected);
    let live_name = identity_file_name(live);
    if !expected_name.is_empty()
        && !live_name.is_empty()
        && !expected_name.eq_ignore_ascii_case(&live_name)
    {
        return false;
    }
    if !expected.image_path.is_empty()
        && !live.image_path.is_empty()
        && !paths_equal(&expected.image_path, &live.image_path)
    {
        return false;
    }
    true
}

fn identity_file_name(identity: &ProcessIdentity) -> String {
    if !identity.image_name.is_empty() {
        process_file_name(&identity.image_name).to_string()
    } else {
        process_file_name(&identity.image_path).to_string()
    }
}

fn paths_equal(left: &str, right: &str) -> bool {
    normalize_path(left) == normalize_path(right)
}

fn normalize_path(path: &str) -> String {
    let trimmed = path.trim();
    let without_prefix = trimmed
        .strip_prefix(r"\\?\")
        .or_else(|| trimmed.strip_prefix("//?/"))
        .unwrap_or(trimmed);
    without_prefix.replace('/', "\\").to_ascii_lowercase()
}

/// Breadth-first process-tree walk with cycle protection and stable child order.
///
/// Windows never clears the parent PID of a program whose parent exited, and
/// gives that PID to a new program later. So an older "child" is unrelated.
pub fn walk_process_tree(root: u32, snapshot: &[ProcessIdentity]) -> Vec<u32> {
    let starts: HashMap<u32, u64> = snapshot
        .iter()
        .map(|identity| (identity.pid, identity.start_token))
        .collect();
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for identity in snapshot {
        let parent_start = starts.get(&identity.parent_pid).copied().unwrap_or(0);
        let older = identity.start_token != 0 && identity.start_token < parent_start;
        if identity.parent_pid != 0 && identity.parent_pid != identity.pid && !older {
            children
                .entry(identity.parent_pid)
                .or_default()
                .push(identity.pid);
        }
    }
    for kids in children.values_mut() {
        kids.sort_unstable();
        kids.dedup();
    }

    let mut ordered = Vec::new();
    let mut seen = HashSet::new();
    let mut queue = VecDeque::from([root]);
    while let Some(pid) = queue.pop_front() {
        if !seen.insert(pid) {
            continue;
        }
        ordered.push(pid);
        if let Some(kids) = children.get(&pid) {
            queue.extend(kids.iter().copied());
        }
    }
    ordered
}

/// Plan a suspend: refuse a protected root and skip protected descendants.
pub fn plan_suspend_tree(root: u32, snapshot: &[ProcessIdentity]) -> Result<Vec<ProcessIdentity>> {
    let root_identity = snapshot
        .iter()
        .find(|identity| identity.pid == root)
        .cloned()
        .ok_or_else(|| ContainmentError::Platform(format!("pid {root} was not found")))?;
    enforce_identity_allowlist(&root_identity)?;

    // Whatever these started, such as the programs Explorer opens, is not the
    // work of the program to freeze.
    let related: Vec<ProcessIdentity> = snapshot
        .iter()
        .filter(|entry| entry.pid == root || !keeps_windows_usable(&entry.image_path))
        .cloned()
        .collect();
    let mut planned = Vec::new();
    for pid in walk_process_tree(root, &related) {
        let Some(identity) = snapshot.iter().find(|entry| entry.pid == pid) else {
            continue;
        };
        if is_protected_identity(identity) {
            continue;
        }
        planned.push(identity.clone());
    }
    Ok(planned)
}

/// Resume only PIDs frozen under `root`, never an unrelated suspended tree.
fn plan_resume_pids(
    root: u32,
    snapshot: &[ProcessIdentity],
    suspended: &HashMap<u32, SuspendedTarget>,
) -> Vec<u32> {
    let mut planned = HashSet::new();
    for (pid, target) in suspended {
        if target.root_pid == root || *pid == root {
            planned.insert(*pid);
        }
    }
    if snapshot.iter().any(|identity| identity.pid == root) {
        for member in walk_process_tree(root, snapshot) {
            if suspended.contains_key(&member) {
                planned.insert(member);
            }
        }
    }
    let mut ordered: Vec<u32> = planned.into_iter().collect();
    ordered.sort_unstable();
    ordered
}

/// Windows `NtSuspendProcess` / `NtResumeProcess` backend.
#[cfg(windows)]
pub struct WindowsProcessController {
    suspended: HashMap<u32, SuspendedTarget>,
    released: HashMap<u32, ProcessIdentity>,
}

#[cfg(windows)]
impl WindowsProcessController {
    pub fn new() -> Self {
        Self {
            suspended: HashMap::new(),
            released: HashMap::new(),
        }
    }
}

#[cfg(windows)]
impl Default for WindowsProcessController {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(windows)]
impl ProcessController for WindowsProcessController {
    fn suspend_process_tree(&mut self, pid: u32) -> Result<Vec<u32>> {
        windows_imp::suspend_tree(pid, &mut self.suspended)
    }

    fn resume_process_tree(&mut self, pid: u32) -> Result<Vec<u32>> {
        windows_imp::resume_tree(pid, &mut self.suspended, &mut self.released)
    }

    fn terminate_suspended_process(&mut self, pid: u32) -> Result<()> {
        let Some(recorded) = self.suspended.get(&pid).cloned() else {
            return Err(ContainmentError::NotSuspended { pid });
        };
        windows_imp::terminate_pid(pid, &recorded.identity)?;
        self.suspended.remove(&pid);
        Ok(())
    }

    fn is_suspended(&self, pid: u32) -> bool {
        self.suspended.contains_key(&pid)
    }

    fn still_runs(&self, pid: u32, image_name: &str) -> bool {
        windows_imp::still_runs(pid, image_name)
    }

    fn frozen_under(&self, root: u32) -> Vec<ProcessIdentity> {
        frozen_under(root, &self.suspended)
    }

    fn adopt_frozen(&mut self, root: u32, identities: &[ProcessIdentity]) {
        adopt_frozen(root, identities, &mut self.suspended);
    }

    fn is_released(&mut self, pid: u32) -> bool {
        let Some(released) = self.released.get(&pid) else {
            return false;
        };
        let same = windows_imp::is_same_process(released);
        if !same {
            self.released.remove(&pid);
        }
        same
    }

    fn forget_released(&mut self, pids: &[u32]) {
        self.released.retain(|pid, _| !pids.contains(pid));
    }

    fn ransomware_fast_path_suspend(&mut self, pid: u32) -> Result<Vec<u32>> {
        // Fast-path: freeze immediately; do not wait on Tier 2.
        windows_imp::suspend_tree(pid, &mut self.suspended)
    }
}

#[cfg(windows)]
mod windows_imp {
    use super::*;
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
        PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME,
        PROCESS_TERMINATE,
    };

    #[link(name = "ntdll")]
    extern "system" {
        fn NtSuspendProcess(process_handle: HANDLE) -> i32;
        fn NtResumeProcess(process_handle: HANDLE) -> i32;
    }

    pub fn suspend_tree(
        root: u32,
        suspended: &mut HashMap<u32, SuspendedTarget>,
    ) -> Result<Vec<u32>> {
        let planned = plan_suspend_tree(root, &pinned_tree(root, &snapshot_processes()?)?)?;
        let mut frozen = Vec::new();
        for planned_identity in planned {
            match suspend_one(root, &planned_identity, suspended) {
                Ok(Some(pid)) => frozen.push(pid),
                Ok(None) => {}
                Err(err) if planned_identity.pid == root => return Err(err),
                // A child can exit first. The root is already frozen and must
                // still be recorded, or it could not be resumed.
                Err(_) => {}
            }
        }
        Ok(frozen)
    }

    /// The possible members of the tree, with the path and start of each, which
    /// a snapshot lacks. What 403 can't open, it can't freeze either.
    fn pinned_tree(root: u32, snapshot: &[ProcessIdentity]) -> Result<Vec<ProcessIdentity>> {
        let ours = std::env::current_exe().ok();
        let ours = ours.as_deref().and_then(std::path::Path::parent);
        let mut members = Vec::new();
        for pid in walk_process_tree(root, snapshot) {
            let Some(found) = snapshot.iter().find(|entry| entry.pid == pid) else {
                continue;
            };
            match pin_live_identity(found) {
                Ok(live) if pid == root => members.push(live),
                // 403 has to stay able to undo a freeze.
                Ok(live)
                    if live.start_token != 0
                        && std::path::Path::new(&live.image_path).parent() != ours =>
                {
                    members.push(live)
                }
                Err(err) if pid == root => return Err(err),
                _ => {}
            }
        }
        Ok(members)
    }

    pub fn still_runs(pid: u32, image_name: &str) -> bool {
        let expected = ProcessIdentity {
            pid,
            parent_pid: 0,
            image_name: image_name.to_string(),
            image_path: String::new(),
            start_token: 0,
        };
        // When it can't be opened, the freeze itself reports why.
        pin_live_identity(&expected).map_or(true, |live| {
            live.image_path.is_empty() || identities_match(&expected, &live)
        })
    }

    /// Returns the PID when this call froze it, and `None` when it is protected
    /// or already frozen. Windows counts suspensions, so freezing a process
    /// twice would leave it frozen after one resume.
    fn suspend_one(
        root: u32,
        planned: &ProcessIdentity,
        suspended: &mut HashMap<u32, SuspendedTarget>,
    ) -> Result<Option<u32>> {
        let live = pin_live_identity(planned)?;
        if is_protected_identity(&live) {
            if live.pid == root {
                enforce_identity_allowlist(&live)?;
            }
            return Ok(None);
        }
        if !identities_match(planned, &live) {
            return Err(ContainmentError::Platform(format!(
                "pid {} identity changed before suspend",
                live.pid
            )));
        }
        let already = suspended.get(&live.pid).is_some_and(|target| {
            live.start_token != 0 && target.identity.start_token == live.start_token
        });
        if already {
            return Ok(None);
        }
        nt_suspend_verified(&live)?;
        let pid = live.pid;
        suspended.insert(
            pid,
            SuspendedTarget {
                identity: live,
                root_pid: root,
            },
        );
        Ok(Some(pid))
    }

    pub fn resume_tree(
        root: u32,
        suspended: &mut HashMap<u32, SuspendedTarget>,
        released: &mut HashMap<u32, ProcessIdentity>,
    ) -> Result<Vec<u32>> {
        let snapshot = snapshot_processes().unwrap_or_default();
        let planned = plan_resume_pids(root, &snapshot, suspended);
        let mut resumed = Vec::new();
        for pid in planned {
            let Some(recorded) = suspended.get(&pid).cloned() else {
                continue;
            };
            match pin_live_identity(&recorded.identity) {
                Ok(live) if identities_match(&recorded.identity, &live) => {
                    nt_resume_verified(&live)?;
                    suspended.remove(&pid);
                    released.insert(pid, live);
                    resumed.push(pid);
                }
                Ok(_) => {
                    // Replacement process inherited the PID. Do not resume it.
                    suspended.remove(&pid);
                }
                Err(_) => {
                    // Original process already exited.
                    suspended.remove(&pid);
                }
            }
        }
        Ok(resumed)
    }

    pub fn terminate_pid(pid: u32, recorded: &ProcessIdentity) -> Result<()> {
        let live = pin_live_identity(recorded)?;
        enforce_identity_allowlist(&live)?;
        if !identities_match(recorded, &live) {
            return Err(ContainmentError::Platform(format!(
                "pid {pid} identity changed after suspend"
            )));
        }
        unsafe {
            let handle = OpenProcess(
                PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                pid,
            )
            .map_err(|err| ContainmentError::Platform(format!("OpenProcess({pid}): {err}")))?;
            let pinned = read_live_identity(pid, handle, recorded.parent_pid);
            let result = match pinned {
                Ok(current) if identities_match(recorded, &current) => {
                    enforce_identity_allowlist(&current)?;
                    TerminateProcess(handle, 1).map_err(|err| {
                        ContainmentError::Platform(format!("TerminateProcess({pid}): {err}"))
                    })
                }
                Ok(_) => Err(ContainmentError::Platform(format!(
                    "pid {pid} identity changed after suspend"
                ))),
                Err(err) => Err(err),
            };
            let _ = CloseHandle(handle);
            result
        }
    }

    /// Requires a creation time, so a reused PID can never pass.
    pub fn is_same_process(expected: &ProcessIdentity) -> bool {
        expected.start_token != 0
            && pin_live_identity(expected).is_ok_and(|live| {
                live.start_token == expected.start_token && identities_match(expected, &live)
            })
    }

    fn nt_suspend_verified(expected: &ProcessIdentity) -> Result<()> {
        with_verified_suspend_handle(expected, |handle| unsafe {
            let status = NtSuspendProcess(handle);
            if status < 0 {
                Err(ContainmentError::Platform(format!(
                    "NtSuspendProcess({}) NTSTATUS {status:#x}",
                    expected.pid
                )))
            } else {
                Ok(())
            }
        })
    }

    fn nt_resume_verified(expected: &ProcessIdentity) -> Result<()> {
        with_verified_suspend_handle(expected, |handle| unsafe {
            let status = NtResumeProcess(handle);
            if status < 0 {
                Err(ContainmentError::Platform(format!(
                    "NtResumeProcess({}) NTSTATUS {status:#x}",
                    expected.pid
                )))
            } else {
                Ok(())
            }
        })
    }

    fn with_verified_suspend_handle(
        expected: &ProcessIdentity,
        op: impl FnOnce(HANDLE) -> Result<()>,
    ) -> Result<()> {
        unsafe {
            let handle = OpenProcess(
                PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                expected.pid,
            )
            .map_err(|err| {
                ContainmentError::Platform(format!("OpenProcess({}): {err}", expected.pid))
            })?;
            let result = match read_live_identity(expected.pid, handle, expected.parent_pid) {
                Ok(live) if identities_match(expected, &live) => op(handle),
                Ok(_) => Err(ContainmentError::Platform(format!(
                    "pid {} identity changed before suspend or resume",
                    expected.pid
                ))),
                Err(err) => Err(err),
            };
            let _ = CloseHandle(handle);
            result
        }
    }

    fn pin_live_identity(expected: &ProcessIdentity) -> Result<ProcessIdentity> {
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, expected.pid)
                .map_err(|err| {
                    ContainmentError::Platform(format!("OpenProcess({}): {err}", expected.pid))
                })?;
            let live = read_live_identity(expected.pid, handle, expected.parent_pid);
            let _ = CloseHandle(handle);
            live
        }
    }

    fn read_live_identity(pid: u32, handle: HANDLE, parent_pid: u32) -> Result<ProcessIdentity> {
        let image_path = query_image_path(handle).unwrap_or_default();
        let image_name = if image_path.is_empty() {
            format!("pid-{pid}")
        } else {
            process_file_name(&image_path).to_string()
        };
        Ok(ProcessIdentity {
            pid,
            parent_pid,
            image_name,
            image_path,
            start_token: query_start_token(handle).unwrap_or(0),
        })
    }

    fn query_image_path(handle: HANDLE) -> Result<String> {
        unsafe {
            let mut buf = [0u16; 512];
            let mut size = buf.len() as u32;
            QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_WIN32,
                windows::core::PWSTR(buf.as_mut_ptr()),
                &mut size,
            )
            .map_err(|err| {
                ContainmentError::Platform(format!("QueryFullProcessImageNameW: {err}"))
            })?;
            if size == 0 {
                return Err(ContainmentError::Platform(
                    "QueryFullProcessImageNameW returned an empty path".into(),
                ));
            }
            Ok(String::from_utf16_lossy(&buf[..size as usize]))
        }
    }

    fn query_start_token(handle: HANDLE) -> Result<u64> {
        unsafe {
            let mut creation = FILETIME::default();
            let mut exit = FILETIME::default();
            let mut kernel = FILETIME::default();
            let mut user = FILETIME::default();
            GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user)
                .map_err(|err| ContainmentError::Platform(format!("GetProcessTimes: {err}")))?;
            Ok(((creation.dwHighDateTime as u64) << 32) | u64::from(creation.dwLowDateTime))
        }
    }

    fn snapshot_processes() -> Result<Vec<ProcessIdentity>> {
        unsafe {
            let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).map_err(|err| {
                ContainmentError::Platform(format!("CreateToolhelp32Snapshot: {err}"))
            })?;
            let mut entry = PROCESSENTRY32W {
                dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            let mut processes = Vec::new();
            if Process32FirstW(snapshot, &mut entry).is_ok() {
                loop {
                    processes.push(ProcessIdentity {
                        pid: entry.th32ProcessID,
                        parent_pid: entry.th32ParentProcessID,
                        image_name: utf16_file_name(&entry.szExeFile),
                        image_path: String::new(),
                        start_token: 0,
                    });
                    if Process32NextW(snapshot, &mut entry).is_err() {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snapshot);
            Ok(processes)
        }
    }

    fn utf16_file_name(buf: &[u16]) -> String {
        let len = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
        let os = OsString::from_wide(&buf[..len]);
        process_file_name(&os.to_string_lossy()).to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc(pid: u32, parent: u32, name: &str) -> MockProcess {
        MockProcess {
            pid,
            parent_pid: parent,
            image_name: name.to_string(),
            image_path: format!(r"C:\Users\Public\{name}"),
        }
    }

    fn identity(pid: u32, parent: u32, name: &str, path: &str, token: u64) -> ProcessIdentity {
        ProcessIdentity {
            pid,
            parent_pid: parent,
            image_name: name.to_string(),
            image_path: path.to_string(),
            start_token: token,
        }
    }

    #[test]
    fn suspend_resume_and_terminate_require_prior_suspend() {
        let mut ctl = RecordingProcessController::new();
        ctl.insert(proc(100, 1, "locker.exe"));
        ctl.insert(proc(101, 100, "child.exe"));

        assert!(matches!(
            ctl.terminate_suspended_process(100),
            Err(ContainmentError::NotSuspended { pid: 100 })
        ));
        let frozen = ctl.suspend_process_tree(100).unwrap();
        assert_eq!(frozen, vec![100, 101]);
        assert!(ctl.is_suspended(100));
        assert!(ctl.terminate_suspended_process(100).is_ok());
        assert!(ctl.terminated().contains(&100));

        let resumed = ctl.resume_process_tree(100).unwrap();
        assert_eq!(resumed, vec![101]);
        assert!(matches!(
            ctl.terminate_suspended_process(101),
            Err(ContainmentError::NotSuspended { pid: 101 })
        ));
    }

    #[test]
    fn ransomware_fast_path_suspends_immediately() {
        let mut ctl = RecordingProcessController::new();
        ctl.insert(proc(200, 1, "locker.exe"));
        let frozen = ctl.ransomware_fast_path_suspend(200).unwrap();
        assert_eq!(frozen, vec![200]);
        assert!(ctl
            .operations
            .iter()
            .any(|op| op.starts_with("suspend_tree:200")));
    }

    #[test]
    fn refuses_protected_root_and_skips_protected_children() {
        let mut ctl = RecordingProcessController::new();
        ctl.insert(MockProcess {
            pid: 4,
            parent_pid: 0,
            image_name: "System".into(),
            image_path: "System".into(),
        });
        assert!(ctl.suspend_process_tree(4).is_err());

        ctl.insert(proc(300, 1, "parent.exe"));
        ctl.insert(MockProcess {
            pid: 304,
            parent_pid: 300,
            image_name: "lsass.exe".into(),
            image_path: r"C:\Windows\System32\lsass.exe".into(),
        });
        let frozen = ctl.suspend_process_tree(300).unwrap();
        assert_eq!(frozen, vec![300]);
        assert!(!ctl.is_suspended(304));
    }

    #[test]
    fn resume_does_not_thaw_an_unrelated_suspended_tree() {
        let mut ctl = RecordingProcessController::new();
        ctl.insert(proc(400, 1, "locker.exe"));
        ctl.insert(proc(401, 400, "helper.exe"));
        ctl.insert(proc(500, 1, "beacon.exe"));

        assert_eq!(ctl.suspend_process_tree(400).unwrap(), vec![400, 401]);
        assert_eq!(ctl.suspend_process_tree(500).unwrap(), vec![500]);

        let resumed = ctl.resume_process_tree(400).unwrap();
        assert_eq!(resumed, vec![400, 401]);
        assert!(!ctl.is_suspended(400));
        assert!(!ctl.is_suspended(401));
        assert!(ctl.is_suspended(500));
    }

    #[test]
    fn release_lasts_only_for_the_resumed_process() {
        let mut ctl = RecordingProcessController::new();
        ctl.insert(proc(400, 1, "backup.exe"));
        assert!(!ctl.is_released(400));
        ctl.suspend_process_tree(400).unwrap();
        assert!(!ctl.is_released(400));
        ctl.resume_process_tree(400).unwrap();
        assert!(ctl.is_released(400));

        // The same program started again under the same PID.
        ctl.insert(proc(400, 1, "backup.exe"));
        assert!(!ctl.is_released(400));
    }

    #[test]
    fn pid_reuse_does_not_resume_or_terminate_the_replacement() {
        let mut ctl = RecordingProcessController::new();
        ctl.insert(proc(600, 1, "locker.exe"));
        ctl.suspend_process_tree(600).unwrap();

        ctl.insert(proc(600, 1, "notepad.exe"));
        let resumed = ctl.resume_process_tree(600).unwrap();
        assert!(resumed.is_empty());
        assert!(!ctl.is_suspended(600));

        ctl.suspend_process_tree(600).unwrap();
        ctl.insert(proc(600, 1, "calc.exe"));
        let err = ctl.terminate_suspended_process(600).unwrap_err();
        assert!(matches!(err, ContainmentError::Platform(_)));
        assert!(!ctl.terminated().contains(&600));
    }

    #[test]
    fn terminate_refuses_protected_live_image_even_when_pid_is_unprivileged() {
        let mut ctl = RecordingProcessController::new();
        ctl.insert(MockProcess {
            pid: 704,
            parent_pid: 1,
            image_name: "lsass.exe".into(),
            image_path: r"C:\Windows\System32\lsass.exe".into(),
        });
        assert!(ctl.suspend_process_tree(704).is_err());
        ctl.suspended.insert(704);
        let err = ctl.terminate_suspended_process(704).unwrap_err();
        assert!(matches!(err, ContainmentError::ProtectedTarget { .. }));
    }

    #[test]
    fn planner_skips_protected_path_even_when_toolhelp_name_is_spoofed() {
        let snapshot = vec![
            identity(800, 1, "parent.exe", r"C:\Users\Public\parent.exe", 1),
            identity(804, 800, "helper.exe", r"C:\Windows\System32\lsass.exe", 2),
        ];
        let planned = plan_suspend_tree(800, &snapshot).unwrap();
        assert_eq!(
            planned.iter().map(|item| item.pid).collect::<Vec<_>>(),
            vec![800]
        );
    }

    #[test]
    fn planner_resume_stays_inside_the_recorded_root() {
        let snapshot = vec![
            identity(900, 1, "locker.exe", r"C:\Users\Public\locker.exe", 1),
            identity(901, 900, "child.exe", r"C:\Users\Public\child.exe", 2),
            identity(950, 1, "beacon.exe", r"C:\Users\Public\beacon.exe", 3),
        ];
        let mut suspended = HashMap::new();
        suspended.insert(
            900,
            SuspendedTarget {
                identity: snapshot[0].clone(),
                root_pid: 900,
            },
        );
        suspended.insert(
            901,
            SuspendedTarget {
                identity: snapshot[1].clone(),
                root_pid: 900,
            },
        );
        suspended.insert(
            950,
            SuspendedTarget {
                identity: snapshot[2].clone(),
                root_pid: 950,
            },
        );
        assert_eq!(plan_resume_pids(900, &snapshot, &suspended), vec![900, 901]);
        assert_eq!(plan_resume_pids(950, &snapshot, &suspended), vec![950]);
    }

    #[test]
    fn identity_match_rejects_reused_pid_and_path_spoof() {
        let original = identity(42, 1, "locker.exe", r"C:\Users\Public\locker.exe", 11);
        let reused = identity(42, 1, "locker.exe", r"C:\Users\Public\locker.exe", 12);
        let renamed = identity(42, 1, "notepad.exe", r"C:\Windows\notepad.exe", 11);
        assert!(identities_match(&original, &original));
        assert!(!identities_match(&original, &reused));
        assert!(!identities_match(&original, &renamed));
        assert!(identities_match(
            &original,
            &identity(42, 1, "LOCKER.EXE", r"C:/Users/Public/locker.exe", 11)
        ));
    }

    #[test]
    fn walk_breaks_parent_cycles_and_orders_children() {
        let snapshot = vec![
            identity(10, 12, "a.exe", r"C:\a.exe", 1),
            identity(12, 10, "b.exe", r"C:\b.exe", 1),
            identity(11, 10, "c.exe", r"C:\c.exe", 1),
        ];
        assert_eq!(walk_process_tree(10, &snapshot), vec![10, 11, 12]);
    }

    #[cfg(windows)]
    #[test]
    fn a_pid_that_another_program_took_over_is_noticed() {
        let ctl = WindowsProcessController::new();
        let me = std::env::current_exe().unwrap();
        let name = me.file_name().unwrap().to_str().unwrap();
        assert!(ctl.still_runs(std::process::id(), name));
        assert!(!ctl.still_runs(std::process::id(), "locker.exe"));
    }

    #[cfg(windows)]
    #[test]
    fn one_resume_undoes_repeated_suspends() {
        use std::time::{Duration, Instant};
        let mut child = std::process::Command::new("ping.exe")
            .args(["-n", "3", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let mut ctl = WindowsProcessController::new();
        assert_eq!(ctl.suspend_process_tree(pid).unwrap().first(), Some(&pid));
        assert!(ctl.suspend_process_tree(pid).unwrap().is_empty());
        assert!(!ctl.is_released(pid));
        std::thread::sleep(Duration::from_secs(4));
        assert!(child.try_wait().unwrap().is_none(), "must stay frozen");
        assert!(ctl.resume_process_tree(pid).unwrap().contains(&pid));
        assert!(ctl.is_released(pid));
        let deadline = Instant::now() + Duration::from_secs(20);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() > deadline {
                let _ = child.kill();
                panic!("still frozen after resume");
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_new_controller_can_undo_an_earlier_freeze() {
        use std::time::{Duration, Instant};
        let mut child = std::process::Command::new("ping.exe")
            .args(["-n", "3", "127.0.0.1"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let mut before = WindowsProcessController::new();
        before.suspend_process_tree(pid).unwrap();
        let saved = before.frozen_under(pid);
        drop(before);
        let mut after = WindowsProcessController::new();
        assert!(after.resume_process_tree(pid).unwrap().is_empty());
        after.adopt_frozen(pid, &saved);
        assert!(after.resume_process_tree(pid).unwrap().contains(&pid));
        let deadline = Instant::now() + Duration::from_secs(20);
        while child.try_wait().unwrap().is_none() {
            if Instant::now() > deadline {
                let _ = child.kill();
                panic!("still frozen after resume");
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}
