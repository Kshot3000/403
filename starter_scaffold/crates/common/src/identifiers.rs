//! Canonical Project 403 identifiers shared by the service, UI, and containment.
//!
//! These values are locked for Workstream 1 so later crates do not invent
//! alternate service names, pipe paths, or vault locations.

/// Windows service name registered with the Service Control Manager.
pub const SERVICE_NAME: &str = "403Service";

/// Service binary file name. Windows builds emit `403d.exe`.
pub const SERVICE_BINARY: &str = "403d.exe";

/// Desktop UI binary file name.
pub const UI_BINARY: &str = "403.exe";

/// Named pipe used for UI <-> service IPC.
pub const IPC_PIPE_NAME: &str = r"\\.\pipe\403Ipc";

/// Quarantine vault directory. Production DACLs restrict this to SYSTEM.
pub const QUARANTINE_VAULT_DIR: &str = r"C:\ProgramData\403\Vault";

/// Prefix applied to temporary outbound firewall block rules.
pub const FIREWALL_RULE_PREFIX: &str = "403-Block-";

/// Default on-disk SQLite baseline path on Windows.
pub const BASELINE_DB_PATH: &str = r"C:\ProgramData\403\baseline.sqlite";

/// Learning Mode duration in days. Anomalies are logged without aggressive
/// auto-blocking during this window, except the ransomware fast-path.
pub const LEARNING_MODE_DAYS: i64 = 7;

/// Hardcoded OS-critical processes that containment must never suspend or kill.
pub const PROTECTED_OS_PROCESSES: &[&str] = &[
    "System",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "winlogon.exe",
];

/// Kernel PIDs that containment must never suspend, terminate, or quarantine.
/// PID 0 is the Idle process; PID 4 is `System`.
pub const PROTECTED_OS_PIDS: &[u32] = &[0, 4];

/// Returns true when `name_or_path` refers to a protected OS process.
///
/// Matching is case-insensitive and path-normalized: mixed separators,
/// `\\?\` prefixes, and surrounding whitespace are accepted for either a
/// bare image name (`lsass.exe`) or a full path (`C:\Windows\System32\lsass.exe`).
pub fn is_protected_os_process(name_or_path: &str) -> bool {
    let file_name = process_file_name(name_or_path);
    PROTECTED_OS_PROCESSES
        .iter()
        .any(|protected| file_name.eq_ignore_ascii_case(protected))
}

/// Returns true when `pid` is a protected kernel process identifier.
pub fn is_protected_os_pid(pid: u32) -> bool {
    PROTECTED_OS_PIDS.contains(&pid)
}

/// Returns true when a containment target is protected by PID or image identity.
pub fn is_protected_containment_target(pid: u32, name_or_path: &str) -> bool {
    is_protected_os_pid(pid) || is_protected_os_process(name_or_path)
}

/// Extracts the file-name component after path normalization.
pub fn process_file_name(name_or_path: &str) -> &str {
    let trimmed = name_or_path.trim();
    let without_prefix = trimmed
        .strip_prefix(r"\\?\")
        .or_else(|| trimmed.strip_prefix("//?/"))
        .unwrap_or(trimmed);
    without_prefix
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(without_prefix)
        .trim()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locked_identifiers_match_project_403_contract() {
        assert_eq!(SERVICE_NAME, "403Service");
        assert_eq!(SERVICE_BINARY, "403d.exe");
        assert_eq!(UI_BINARY, "403.exe");
        assert_eq!(IPC_PIPE_NAME, r"\\.\pipe\403Ipc");
        assert_eq!(QUARANTINE_VAULT_DIR, r"C:\ProgramData\403\Vault");
        assert_eq!(FIREWALL_RULE_PREFIX, "403-Block-");
    }

    #[test]
    fn protected_allowlist_contains_required_os_processes() {
        assert_eq!(
            PROTECTED_OS_PROCESSES,
            &[
                "System",
                "smss.exe",
                "csrss.exe",
                "wininit.exe",
                "services.exe",
                "lsass.exe",
                "winlogon.exe",
            ]
        );
    }

    #[test]
    fn is_protected_os_process_matches_names_and_paths() {
        assert!(is_protected_os_process("System"));
        assert!(is_protected_os_process("SYSTEM"));
        assert!(is_protected_os_process("lsass.exe"));
        assert!(is_protected_os_process(r"C:\Windows\System32\lsass.exe"));
        assert!(is_protected_os_process(r"C:\Windows\System32\CSRSS.EXE"));
        assert!(is_protected_os_process("winlogon.exe"));
        assert!(!is_protected_os_process("notepad.exe"));
        assert!(!is_protected_os_process(r"C:\Windows\System32\notepad.exe"));
        assert!(!is_protected_os_process(""));
    }

    #[test]
    fn is_protected_os_process_normalizes_mixed_separators_and_prefixes() {
        assert!(is_protected_os_process(r"C:/Windows/System32/lsass.exe"));
        assert!(is_protected_os_process(
            r"\\?\C:\Windows\System32\CSRSS.EXE"
        ));
        assert!(is_protected_os_process("  Winlogon.EXE  "));
        assert!(is_protected_os_process(r"C:\Windows\System32\smss.exe"));
        assert_eq!(
            process_file_name(r"C:/Windows/System32/services.exe"),
            "services.exe"
        );
    }

    #[test]
    fn protected_pids_cover_idle_and_system() {
        assert_eq!(PROTECTED_OS_PIDS, &[0, 4]);
        assert!(is_protected_os_pid(0));
        assert!(is_protected_os_pid(4));
        assert!(!is_protected_os_pid(4242));
        assert!(is_protected_containment_target(4, "notepad.exe"));
        assert!(is_protected_containment_target(
            512,
            r"C:\Windows\System32\lsass.exe"
        ));
        assert!(!is_protected_containment_target(512, "notepad.exe"));
    }
}
