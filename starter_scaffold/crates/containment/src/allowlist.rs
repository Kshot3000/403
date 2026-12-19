//! Protected OS allowlist used by every mutating containment path.

use crate::error::{ContainmentError, Result};
use common::{
    is_protected_containment_target, is_protected_os_pid, is_protected_os_process,
    process_file_name,
};

/// Hard-block suspend, terminate, quarantine, and outbound isolation against
/// protected OS processes and kernel PIDs 0 and 4.
pub fn enforce_process_allowlist(
    pid: Option<u32>,
    image_name: Option<&str>,
    image_path: Option<&str>,
) -> Result<()> {
    if let Some(pid) = pid {
        if is_protected_os_pid(pid) {
            return Err(ContainmentError::ProtectedTarget {
                pid: Some(pid),
                image: image_name.or(image_path).unwrap_or("").to_string(),
            });
        }
        if let Some(name) = image_name {
            if is_protected_containment_target(pid, name) {
                return Err(ContainmentError::ProtectedTarget {
                    pid: Some(pid),
                    image: name.to_string(),
                });
            }
        }
        if let Some(path) = image_path {
            if is_protected_containment_target(pid, path) {
                return Err(ContainmentError::ProtectedTarget {
                    pid: Some(pid),
                    image: path.to_string(),
                });
            }
        }
    } else {
        if image_name.is_some_and(is_protected_os_process) {
            return Err(ContainmentError::ProtectedTarget {
                pid: None,
                image: image_name.unwrap_or("").to_string(),
            });
        }
        if image_path.is_some_and(is_protected_os_process) {
            return Err(ContainmentError::ProtectedTarget {
                pid: None,
                image: image_path.unwrap_or("").to_string(),
            });
        }
    }
    Ok(())
}

/// Refuse quarantine of a protected OS binary even when no PID is supplied.
pub fn enforce_file_allowlist(path: &str) -> Result<()> {
    if is_protected_os_process(path) {
        return Err(ContainmentError::ProtectedTarget {
            pid: None,
            image: process_file_name(path).to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_protected_names_paths_and_pids() {
        assert!(enforce_process_allowlist(Some(4), Some("notepad.exe"), None).is_err());
        assert!(enforce_process_allowlist(Some(0), None, None).is_err());
        assert!(enforce_process_allowlist(
            Some(900),
            Some("LSASS.EXE"),
            Some(r"C:/Windows/System32/lsass.exe")
        )
        .is_err());
        assert!(enforce_process_allowlist(
            Some(901),
            Some("locker.exe"),
            Some(r"C:\Users\Public\locker.exe")
        )
        .is_ok());
        assert!(enforce_file_allowlist(r"C:\Windows\System32\csrss.exe").is_err());
        assert!(enforce_file_allowlist(r"C:\Users\Public\dropper.exe").is_ok());
    }
}
