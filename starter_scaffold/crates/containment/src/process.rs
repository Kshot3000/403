//! Process-tree suspend / resume / terminate controller.
//!
//! Production Windows builds call `NtSuspendProcess` / `NtResumeProcess`.
//! Linux tests use [`RecordingProcessController`].

use crate::allowlist::enforce_process_allowlist;
use crate::error::{ContainmentError, Result};
use common::is_protected_containment_target;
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

/// Deterministic cross-platform controller that records every operation.
#[derive(Debug, Default)]
pub struct RecordingProcessController {
    processes: HashMap<u32, MockProcess>,
    children: HashMap<u32, Vec<u32>>,
    suspended: HashSet<u32>,
    terminated: HashSet<u32>,
    pub operations: Vec<String>,
}

impl RecordingProcessController {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, process: MockProcess) {
        if process.parent_pid != 0 && process.parent_pid != process.pid {
            self.children
                .entry(process.parent_pid)
                .or_default()
                .push(process.pid);
        }
        self.processes.insert(process.pid, process);
    }

    pub fn terminated(&self) -> &HashSet<u32> {
        &self.terminated
    }

    pub fn suspended_pids(&self) -> &HashSet<u32> {
        &self.suspended
    }

    fn tree_pids(&self, root: u32) -> Vec<u32> {
        let mut ordered = Vec::new();
        let mut seen = HashSet::new();
        let mut queue = VecDeque::from([root]);
        while let Some(pid) = queue.pop_front() {
            if !seen.insert(pid) {
                continue;
            }
            ordered.push(pid);
            if let Some(kids) = self.children.get(&pid) {
                let mut kids = kids.clone();
                kids.sort_unstable();
                queue.extend(kids);
            }
        }
        ordered
    }

    fn identity(&self, pid: u32) -> (String, String) {
        self.processes
            .get(&pid)
            .map(|proc| (proc.image_name.clone(), proc.image_path.clone()))
            .unwrap_or_else(|| (format!("pid-{pid}"), String::new()))
    }
}

impl ProcessController for RecordingProcessController {
    fn suspend_process_tree(&mut self, pid: u32) -> Result<Vec<u32>> {
        let (name, path) = self.identity(pid);
        enforce_process_allowlist(Some(pid), Some(&name), Some(&path))?;
        let mut suspended = Vec::new();
        for member in self.tree_pids(pid) {
            let (child_name, child_path) = self.identity(member);
            if is_protected_containment_target(member, &child_name)
                || is_protected_containment_target(member, &child_path)
            {
                continue;
            }
            self.suspended.insert(member);
            suspended.push(member);
        }
        self.operations
            .push(format!("suspend_tree:{pid}:{}", join_pids(&suspended)));
        Ok(suspended)
    }

    fn resume_process_tree(&mut self, pid: u32) -> Result<Vec<u32>> {
        let mut resumed = Vec::new();
        for member in self.tree_pids(pid) {
            if self.suspended.remove(&member) {
                resumed.push(member);
            }
        }
        self.operations
            .push(format!("resume_tree:{pid}:{}", join_pids(&resumed)));
        Ok(resumed)
    }

    fn terminate_suspended_process(&mut self, pid: u32) -> Result<()> {
        let (name, path) = self.identity(pid);
        enforce_process_allowlist(Some(pid), Some(&name), Some(&path))?;
        if !self.suspended.contains(&pid) {
            return Err(ContainmentError::NotSuspended { pid });
        }
        self.suspended.remove(&pid);
        self.terminated.insert(pid);
        self.operations.push(format!("terminate:{pid}"));
        Ok(())
    }

    fn is_suspended(&self, pid: u32) -> bool {
        self.suspended.contains(&pid)
    }
}

fn join_pids(pids: &[u32]) -> String {
    pids.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

/// Windows `NtSuspendProcess` / `NtResumeProcess` backend.
#[cfg(windows)]
pub struct WindowsProcessController {
    suspended: HashSet<u32>,
}

#[cfg(windows)]
impl WindowsProcessController {
    pub fn new() -> Self {
        Self {
            suspended: HashSet::new(),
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
        windows_imp::resume_tree(pid, &mut self.suspended)
    }

    fn terminate_suspended_process(&mut self, pid: u32) -> Result<()> {
        if !self.suspended.contains(&pid) {
            return Err(ContainmentError::NotSuspended { pid });
        }
        windows_imp::terminate_pid(pid)?;
        self.suspended.remove(&pid);
        Ok(())
    }

    fn is_suspended(&self, pid: u32) -> bool {
        self.suspended.contains(&pid)
    }

    fn ransomware_fast_path_suspend(&mut self, pid: u32) -> Result<Vec<u32>> {
        // Fast-path: freeze immediately; do not wait on Tier 2.
        windows_imp::suspend_tree(pid, &mut self.suspended)
    }
}

#[cfg(windows)]
mod windows_imp {
    use super::*;
    use common::process_file_name;
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{
        OpenProcess, TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME,
        PROCESS_TERMINATE,
    };

    #[link(name = "ntdll")]
    extern "system" {
        fn NtSuspendProcess(process_handle: HANDLE) -> i32;
        fn NtResumeProcess(process_handle: HANDLE) -> i32;
    }

    struct LiveProcess {
        pid: u32,
        parent_pid: u32,
        image_name: String,
    }

    pub fn suspend_tree(root: u32, suspended: &mut HashSet<u32>) -> Result<Vec<u32>> {
        let snapshot = snapshot_processes()?;
        let root_proc = snapshot
            .iter()
            .find(|proc| proc.pid == root)
            .ok_or_else(|| ContainmentError::Platform(format!("pid {root} was not found")))?;
        enforce_process_allowlist(Some(root), Some(&root_proc.image_name), None)?;

        let mut frozen = Vec::new();
        for pid in walk_tree(root, &snapshot) {
            let Some(proc) = snapshot.iter().find(|entry| entry.pid == pid) else {
                continue;
            };
            if is_protected_containment_target(pid, &proc.image_name) {
                continue;
            }
            nt_suspend(pid)?;
            suspended.insert(pid);
            frozen.push(pid);
        }
        Ok(frozen)
    }

    pub fn resume_tree(root: u32, suspended: &mut HashSet<u32>) -> Result<Vec<u32>> {
        let snapshot = snapshot_processes().unwrap_or_default();
        let mut candidates = walk_tree(root, &snapshot);
        for pid in suspended.iter().copied() {
            if !candidates.contains(&pid) {
                candidates.push(pid);
            }
        }
        let mut resumed = Vec::new();
        for pid in candidates {
            if !suspended.contains(&pid) {
                continue;
            }
            nt_resume(pid)?;
            suspended.remove(&pid);
            resumed.push(pid);
        }
        Ok(resumed)
    }

    pub fn terminate_pid(pid: u32) -> Result<()> {
        enforce_process_allowlist(Some(pid), None, None)?;
        unsafe {
            let handle = OpenProcess(
                PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                pid,
            )
            .map_err(|err| ContainmentError::Platform(format!("OpenProcess({pid}): {err}")))?;
            let result = TerminateProcess(handle, 1);
            let _ = CloseHandle(handle);
            result.map_err(|err| {
                ContainmentError::Platform(format!("TerminateProcess({pid}): {err}"))
            })
        }
    }

    fn nt_suspend(pid: u32) -> Result<()> {
        with_suspend_handle(pid, |handle| unsafe {
            let status = NtSuspendProcess(handle);
            if status < 0 {
                Err(ContainmentError::Platform(format!(
                    "NtSuspendProcess({pid}) NTSTATUS {status:#x}"
                )))
            } else {
                Ok(())
            }
        })
    }

    fn nt_resume(pid: u32) -> Result<()> {
        with_suspend_handle(pid, |handle| unsafe {
            let status = NtResumeProcess(handle);
            if status < 0 {
                Err(ContainmentError::Platform(format!(
                    "NtResumeProcess({pid}) NTSTATUS {status:#x}"
                )))
            } else {
                Ok(())
            }
        })
    }

    fn with_suspend_handle(pid: u32, op: impl FnOnce(HANDLE) -> Result<()>) -> Result<()> {
        unsafe {
            let handle = OpenProcess(
                PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION,
                false,
                pid,
            )
            .map_err(|err| ContainmentError::Platform(format!("OpenProcess({pid}): {err}")))?;
            let result = op(handle);
            let _ = CloseHandle(handle);
            result
        }
    }

    fn snapshot_processes() -> Result<Vec<LiveProcess>> {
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
                    processes.push(LiveProcess {
                        pid: entry.th32ProcessID,
                        parent_pid: entry.th32ParentProcessID,
                        image_name: utf16_file_name(&entry.szExeFile),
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

    fn walk_tree(root: u32, snapshot: &[LiveProcess]) -> Vec<u32> {
        let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
        for proc in snapshot {
            if proc.parent_pid != 0 && proc.parent_pid != proc.pid {
                children.entry(proc.parent_pid).or_default().push(proc.pid);
            }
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
}
