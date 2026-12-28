//! Bind offline Authenticode results to a live Kernel-Process start.
//!
//! Verification runs on the serialized intake worker, never in an ETW
//! callback. Only a pinned, identity-stable `Verified` result marks the
//! process signed. Unknown or unsigned evidence stays unsigned so the
//! start remains visible to guardrails. Linux tests inject a verdict;
//! live `OpenProcess` / `WinVerifyTrust` still require Windows 10/11.

use crate::etw_collector::authenticode::EmbeddedCache;
use crate::etw_collector::bridge::RawRecord;
use crate::etw_collector::kernel_process::{self, Signature};
use crate::etw_collector::GUID_KERNEL_PROCESS;
use chrono::{DateTime, Utc};
use uuid::Uuid;

#[cfg(test)]
use std::cell::RefCell;

#[cfg(test)]
thread_local! {
    static TEST_SIGNATURE: RefCell<Option<Signature>> = const { RefCell::new(None) };
}

/// Linux tests inject one verdict for the current thread. Production
/// Windows builds ignore this hook.
#[cfg(test)]
pub fn set_test_start_signature(signature: Option<Signature>) {
    TEST_SIGNATURE.with(|slot| *slot.borrow_mut() = signature);
}

/// Return a start verdict when `record` is a Kernel-Process start.
/// Other providers and stops return `None` and keep the caller's default.
pub fn inspect_start(record: &RawRecord, cache: &mut EmbeddedCache) -> Option<Signature> {
    if record.event_id != 1 || record.provider != provider_guid() {
        return None;
    }
    let decoded = kernel_process::decode(
        record.provider,
        record.event_id,
        record.version,
        &record.user_data,
    )
    .ok()?;
    let kernel_process::Record::Start {
        instance,
        image_path,
        ..
    } = decoded
    else {
        return None;
    };

    #[cfg(test)]
    if let Some(signature) = TEST_SIGNATURE.with(|slot| *slot.borrow()) {
        return Some(signature);
    }

    #[cfg(windows)]
    {
        Some(verify_live_start(
            instance.pid,
            instance.created,
            &image_path,
            cache,
        ))
    }
    #[cfg(not(windows))]
    {
        let _ = (instance, image_path, cache);
        Some(Signature::Unknown)
    }
}

fn provider_guid() -> Uuid {
    Uuid::parse_str(GUID_KERNEL_PROCESS).expect("Kernel-Process GUID")
}

/// Apply a start verdict to telemetry. Only `Verified` is signed.
pub fn apply_start_signature(is_signed: &mut bool, signature: Signature) -> bool {
    *is_signed = matches!(signature, Signature::Verified);
    *is_signed
}

#[cfg(windows)]
fn verify_live_start(
    pid: u32,
    created: DateTime<Utc>,
    image_path: &str,
    cache: &mut EmbeddedCache,
) -> Signature {
    let Some(process) = PinnedProcess::open(pid) else {
        return Signature::Unknown;
    };
    if !process.created_matches(created) || !process.image_matches(image_path) {
        return Signature::Unknown;
    }
    let Some(file) = open_pinned_image(image_path) else {
        return Signature::Unknown;
    };
    if !process.created_matches(created) || !process.image_matches(image_path) {
        return Signature::Unknown;
    }
    let Some(identity) = crate::etw_collector::authenticode::file_identity(&file) else {
        return Signature::Unknown;
    };
    cache.verify_pinned(&file, identity)
}

#[cfg(windows)]
fn open_pinned_image(image_path: &str) -> Option<std::fs::File> {
    use std::fs::OpenOptions;
    use std::os::windows::fs::OpenOptionsExt;

    let path = crate::etw_collector::kernel_file::resolve_sample_path(image_path)?;
    OpenOptions::new()
        .read(true)
        .share_mode(0x0000_0001)
        .open(path)
        .ok()
}

#[cfg(windows)]
struct PinnedProcess(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl PinnedProcess {
    fn open(pid: u32) -> Option<Self> {
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        if pid == 0 {
            return None;
        }
        // SAFETY: query-only handle; closed on drop.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            None
        } else {
            Some(Self(handle))
        }
    }

    fn created_matches(&self, created: DateTime<Utc>) -> bool {
        use windows_sys::Win32::Foundation::FILETIME;
        use windows_sys::Win32::System::Threading::GetProcessTimes;

        let mut start = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        // SAFETY: handle is live for the duration of this check.
        let ok = unsafe { GetProcessTimes(self.0, &mut start, &mut exit, &mut kernel, &mut user) };
        ok != 0 && filetime_to_datetime(start) == Some(created)
    }

    fn image_matches(&self, image_path: &str) -> bool {
        native_image_name(self.0).is_some_and(|live| paths_match(&live, image_path))
            || win32_image_name(self.0).is_some_and(|live| paths_match(&live, image_path))
    }
}

#[cfg(windows)]
impl Drop for PinnedProcess {
    fn drop(&mut self) {
        unsafe {
            windows_sys::Win32::Foundation::CloseHandle(self.0);
        }
    }
}

#[cfg(windows)]
fn query_image(handle: windows_sys::Win32::Foundation::HANDLE, flags: u32) -> Option<String> {
    use windows_sys::Win32::System::Threading::QueryFullProcessImageNameW;

    let mut buf = vec![0u16; 4097];
    let mut n = buf.len() as u32;
    // SAFETY: buffer length is in WCHARs, including room for the terminator.
    let ok = unsafe { QueryFullProcessImageNameW(handle, flags, buf.as_mut_ptr(), &mut n) };
    if ok == 0 || n == 0 || n as usize >= buf.len() {
        return None;
    }
    String::from_utf16(&buf[..n as usize]).ok()
}

#[cfg(windows)]
fn native_image_name(handle: windows_sys::Win32::Foundation::HANDLE) -> Option<String> {
    query_image(
        handle,
        windows_sys::Win32::System::Threading::PROCESS_NAME_NATIVE,
    )
}

#[cfg(windows)]
fn win32_image_name(handle: windows_sys::Win32::Foundation::HANDLE) -> Option<String> {
    query_image(
        handle,
        windows_sys::Win32::System::Threading::PROCESS_NAME_WIN32,
    )
}

#[cfg(windows)]
fn filetime_to_datetime(time: windows_sys::Win32::Foundation::FILETIME) -> Option<DateTime<Utc>> {
    const UNIX_EPOCH: u64 = 116_444_736_000_000_000;
    let ticks = (u64::from(time.dwHighDateTime) << 32) | u64::from(time.dwLowDateTime);
    let ticks = ticks.checked_sub(UNIX_EPOCH)?;
    DateTime::from_timestamp(
        (ticks / 10_000_000) as i64,
        ((ticks % 10_000_000) * 100) as u32,
    )
}

fn paths_match(left: &str, right: &str) -> bool {
    normalize_image_path(left) == normalize_image_path(right)
}

fn normalize_image_path(path: &str) -> String {
    path.trim()
        .trim_start_matches(r"\??\")
        .trim_start_matches(r"\\?\")
        .replace('/', "\\")
        .to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::etw_collector::bridge::RawRecord;

    fn start_record() -> RawRecord {
        let mut data = 42u32.to_le_bytes().to_vec();
        data.extend(133_485_408_000_000_001u64.to_le_bytes());
        data.extend(4u32.to_le_bytes());
        data.extend(1u32.to_le_bytes());
        data.extend(
            r"C:\Synthetic\demo.exe"
                .encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes),
        );
        RawRecord {
            provider: provider_guid(),
            event_id: 1,
            version: 0,
            process_id: 42,
            timestamp: DateTime::<Utc>::UNIX_EPOCH,
            user_data: data,
        }
    }

    #[test]
    fn only_verified_marks_a_start_signed() {
        let mut signed = false;
        assert!(!apply_start_signature(&mut signed, Signature::Unknown));
        assert!(!signed);
        assert!(!apply_start_signature(&mut signed, Signature::Unsigned));
        assert!(!signed);
        assert!(apply_start_signature(&mut signed, Signature::Verified));
        assert!(signed);
    }

    #[test]
    fn path_compare_ignores_slash_and_case_only() {
        assert!(paths_match(
            r"C:\Windows\System32\notepad.exe",
            r"c:/windows/system32/notepad.exe"
        ));
        assert!(!paths_match(
            r"C:\Windows\System32\notepad.exe",
            r"C:\Temp\notepad.exe"
        ));
    }

    #[test]
    fn injected_verdict_applies_only_to_kernel_process_starts() {
        set_test_start_signature(Some(Signature::Verified));
        let mut cache = EmbeddedCache::default();
        assert!(matches!(
            inspect_start(&start_record(), &mut cache),
            Some(Signature::Verified)
        ));
        let mut other = start_record();
        other.event_id = 2;
        assert!(inspect_start(&other, &mut cache).is_none());
        set_test_start_signature(None);
        #[cfg(not(windows))]
        assert!(matches!(
            inspect_start(&start_record(), &mut cache),
            Some(Signature::Unknown)
        ));
    }
}
