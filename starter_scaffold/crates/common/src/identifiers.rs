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

/// Returns true when `name_or_path` refers to a protected OS process.
///
/// Matching is case-insensitive and accepts either a bare image name
/// (`lsass.exe`) or a full path (`C:\Windows\System32\lsass.exe`).
pub fn is_protected_os_process(name_or_path: &str) -> bool {
    let file_name = process_file_name(name_or_path);
    PROTECTED_OS_PROCESSES
        .iter()
        .any(|protected| file_name.eq_ignore_ascii_case(protected))
}

fn process_file_name(name_or_path: &str) -> &str {
    name_or_path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(name_or_path)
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
}
