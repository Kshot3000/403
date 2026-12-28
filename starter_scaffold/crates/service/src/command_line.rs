//! Attach a live process command line to telemetry before scoring.
//!
//! Microsoft-Windows-Kernel-Process start payloads do not include
//! `CommandLine`. Live Windows builds query `ProcessCommandLineInformation`
//! after matching PID and creation time. Linux tests inject a value. A
//! missing or failed query stays `None`; the collector never invents
//! arguments. Command lines are cached only for the matching process
//! lifetime and are not stored on long-lived process-tree nodes.

use chrono::{DateTime, Utc};
use common::{EventType, TelemetryEvent};
use std::collections::HashMap;

/// UTF-8 byte cap matching the Tier 2 / pipeline command-line bound.
pub const COMMAND_LINE_CAP: usize = 4096;
/// Bound native query buffers so a hostile process cannot force a large alloc.
#[cfg(windows)]
const MAX_QUERY_BYTES: u32 = 64 * 1024;
/// Soft cap on cached lifetimes. New inserts are skipped once this is reached.
const MAX_CACHE_ENTRIES: usize = 4096;

#[cfg(test)]
use std::sync::{LazyLock, Mutex};

#[cfg(test)]
static TEST_LINES: LazyLock<Mutex<HashMap<u32, String>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Linux tests inject one command line per PID. Production Windows builds
/// ignore this hook.
#[cfg(test)]
pub fn set_test_command_line(pid: u32, command_line: Option<&str>) {
    let mut map = TEST_LINES.lock().expect("command-line test lock");
    match command_line {
        Some(value) => {
            map.insert(pid, value.to_string());
        }
        None => {
            map.remove(&pid);
        }
    }
}

/// Lifetime-keyed cache used by the service event loop.
#[derive(Debug, Default)]
pub struct CommandLineCache {
    by_pid: HashMap<u32, CachedLine>,
}

#[derive(Debug, Clone)]
struct CachedLine {
    started_at: DateTime<Utc>,
    command_line: String,
}

impl CommandLineCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Fill `event.process.command_line` for this process lifetime.
    ///
    /// Stops drop the cached value. A reused PID with a newer start cannot
    /// inherit the previous arguments. Existing non-empty command lines from
    /// PowerShell 4104 stay authoritative after sanitizing.
    pub fn attach(&mut self, event: &mut TelemetryEvent, started_at: DateTime<Utc>) {
        let pid = event.process.pid;
        if event.event_type == EventType::ProcessStop {
            self.forget(pid, started_at);
            return;
        }

        if let Some(existing) = event.process.command_line.as_deref() {
            match sanitize_command_line(existing) {
                Some(clean) => {
                    event.process.command_line = Some(clean.clone());
                    self.remember(pid, started_at, clean);
                }
                None => event.process.command_line = None,
            }
            return;
        }

        if let Some(cached) = self.by_pid.get(&pid) {
            if cached.started_at == started_at {
                event.process.command_line = Some(cached.command_line.clone());
                return;
            }
            self.by_pid.remove(&pid);
        }

        if let Some(line) = lookup(pid, started_at) {
            event.process.command_line = Some(line.clone());
            self.remember(pid, started_at, line);
        }
    }

    fn remember(&mut self, pid: u32, started_at: DateTime<Utc>, command_line: String) {
        if !self.by_pid.contains_key(&pid) && self.by_pid.len() >= MAX_CACHE_ENTRIES {
            return;
        }
        self.by_pid.insert(
            pid,
            CachedLine {
                started_at,
                command_line,
            },
        );
    }

    fn forget(&mut self, pid: u32, started_at: DateTime<Utc>) {
        if self
            .by_pid
            .get(&pid)
            .is_some_and(|cached| cached.started_at == started_at)
        {
            self.by_pid.remove(&pid);
        }
    }
}

/// Trim, drop NULs, and cap a raw command line. Empty results become `None`.
pub fn sanitize_command_line(raw: &str) -> Option<String> {
    let trimmed = raw.trim_matches('\0').trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(trimmed.len().min(COMMAND_LINE_CAP));
    for ch in trimmed.chars() {
        if ch == '\0' {
            continue;
        }
        let next = out.len() + ch.len_utf8();
        if next > COMMAND_LINE_CAP {
            break;
        }
        out.push(ch);
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

fn lookup(pid: u32, started_at: DateTime<Utc>) -> Option<String> {
    #[cfg(test)]
    if let Some(value) = TEST_LINES
        .lock()
        .expect("command-line test lock")
        .get(&pid)
        .cloned()
    {
        return sanitize_command_line(&value);
    }

    #[cfg(windows)]
    {
        query_live(pid, started_at).and_then(|raw| sanitize_command_line(&raw))
    }
    #[cfg(not(windows))]
    {
        let _ = (pid, started_at);
        None
    }
}

#[cfg(windows)]
fn query_live(pid: u32, started_at: DateTime<Utc>) -> Option<String> {
    let process = PinnedProcess::open(pid)?;
    if !process.created_matches(started_at) {
        return None;
    }
    let raw = process.command_line()?;
    if !process.created_matches(started_at) {
        return None;
    }
    Some(raw)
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

    fn created_matches(&self, started_at: DateTime<Utc>) -> bool {
        use windows_sys::Win32::Foundation::FILETIME;
        use windows_sys::Win32::System::Threading::GetProcessTimes;

        let mut start = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        // SAFETY: handle is live for the duration of this check.
        let ok = unsafe { GetProcessTimes(self.0, &mut start, &mut exit, &mut kernel, &mut user) };
        ok != 0 && filetime_to_datetime(start) == Some(started_at)
    }

    fn command_line(&self) -> Option<String> {
        query_process_command_line(self.0)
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
#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[cfg(windows)]
const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;

#[cfg(windows)]
#[link(name = "ntdll")]
extern "system" {
    fn NtQueryInformationProcess(
        process_handle: windows_sys::Win32::Foundation::HANDLE,
        process_information_class: u32,
        process_information: *mut core::ffi::c_void,
        process_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[cfg(windows)]
fn query_process_command_line(handle: windows_sys::Win32::Foundation::HANDLE) -> Option<String> {
    let mut needed = 0u32;
    // SAFETY: a null buffer with length 0 is the documented size probe.
    let _ = unsafe {
        NtQueryInformationProcess(
            handle,
            PROCESS_COMMAND_LINE_INFORMATION,
            core::ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    if needed < core::mem::size_of::<UnicodeString>() as u32 || needed > MAX_QUERY_BYTES {
        return None;
    }
    let mut buf = vec![0u8; needed as usize];
    // SAFETY: `buf` is writable for `needed` bytes and the handle stays live.
    let status = unsafe {
        NtQueryInformationProcess(
            handle,
            PROCESS_COMMAND_LINE_INFORMATION,
            buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    if status < 0 {
        return None;
    }
    parse_command_line_buffer(&buf)
}

#[cfg(windows)]
fn parse_command_line_buffer(buf: &[u8]) -> Option<String> {
    if buf.len() < core::mem::size_of::<UnicodeString>() {
        return None;
    }
    // SAFETY: the NT query writes a UNICODE_STRING header at the start of `buf`.
    let header = unsafe { core::ptr::read_unaligned(buf.as_ptr().cast::<UnicodeString>()) };
    let len_bytes = header.length as usize;
    if len_bytes == 0 || len_bytes % 2 != 0 {
        return None;
    }
    let base = buf.as_ptr() as usize;
    let end = base.checked_add(buf.len())?;
    let start = header.buffer as usize;
    let units = if start >= base && start.checked_add(len_bytes)? <= end {
        // SAFETY: the reported slice lies inside `buf`.
        unsafe { core::slice::from_raw_parts(header.buffer, len_bytes / 2) }
    } else {
        let offset = core::mem::size_of::<UnicodeString>();
        if buf.len() < offset + len_bytes {
            return None;
        }
        // SAFETY: fallback copies the UTF-16 payload that follows the header.
        unsafe {
            core::slice::from_raw_parts(buf.as_ptr().add(offset).cast::<u16>(), len_bytes / 2)
        }
    };
    String::from_utf16(units).ok()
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

#[cfg(test)]
mod tests {
    use super::*;
    use common::{IntegrityLevel, ProcessInfo};
    use uuid::Uuid;

    fn event(pid: u32, command_line: Option<&str>, event_type: EventType) -> TelemetryEvent {
        TelemetryEvent {
            event_id: Uuid::nil(),
            timestamp_utc: DateTime::<Utc>::UNIX_EPOCH,
            event_type,
            process: ProcessInfo {
                pid,
                ppid: 4,
                image_name: "powershell.exe".into(),
                image_path: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into(),
                command_line: command_line.map(ToString::to_string),
                sha256: None,
                is_signed: true,
                signer_name: None,
                integrity_level: Some(IntegrityLevel::Medium),
                lineage: vec!["powershell.exe".into()],
            },
            metrics_window_60s: None,
            network_detail: None,
            script_detail: None,
        }
    }

    struct ResetPid(u32);
    impl Drop for ResetPid {
        fn drop(&mut self) {
            set_test_command_line(self.0, None);
        }
    }

    #[test]
    fn sanitize_drops_empty_nuls_and_caps_utf8() {
        assert_eq!(sanitize_command_line("   "), None);
        assert_eq!(sanitize_command_line("\0\0"), None);
        assert_eq!(
            sanitize_command_line("  powershell.exe -enc AAAA\0"),
            Some("powershell.exe -enc AAAA".into())
        );
        let oversized = "a".repeat(COMMAND_LINE_CAP + 8);
        let capped = sanitize_command_line(&oversized).unwrap();
        assert_eq!(capped.len(), COMMAND_LINE_CAP);
        let wide = "é".repeat(COMMAND_LINE_CAP);
        let capped_wide = sanitize_command_line(&wide).unwrap();
        assert!(capped_wide.len() <= COMMAND_LINE_CAP);
        assert!(capped_wide.is_char_boundary(capped_wide.len()));
    }

    #[test]
    fn injected_start_line_is_cached_for_followup_and_cleared_on_stop() {
        let _reset = ResetPid(91001);
        let started = DateTime::<Utc>::UNIX_EPOCH;
        set_test_command_line(91001, Some("powershell.exe -NoP -enc AAAA"));
        let mut cache = CommandLineCache::new();

        let mut start = event(91001, None, EventType::ProcessStart);
        cache.attach(&mut start, started);
        assert_eq!(
            start.process.command_line.as_deref(),
            Some("powershell.exe -NoP -enc AAAA")
        );

        set_test_command_line(91001, None);
        let mut dns = event(91001, None, EventType::DnsQuery);
        cache.attach(&mut dns, started);
        assert_eq!(
            dns.process.command_line.as_deref(),
            Some("powershell.exe -NoP -enc AAAA")
        );

        let mut stop = event(91001, None, EventType::ProcessStop);
        cache.attach(&mut stop, started);
        let mut reused = event(91001, None, EventType::ProcessStart);
        cache.attach(&mut reused, started + chrono::Duration::seconds(1));
        assert!(reused.process.command_line.is_none());
    }

    #[test]
    fn reused_pid_does_not_inherit_previous_command_line() {
        let _reset = ResetPid(91002);
        let started = DateTime::<Utc>::UNIX_EPOCH;
        set_test_command_line(91002, Some("vssadmin.exe delete shadows /all /quiet"));
        let mut cache = CommandLineCache::new();
        let mut first = event(91002, None, EventType::ProcessStart);
        cache.attach(&mut first, started);

        set_test_command_line(91002, Some("notepad.exe"));
        let mut replacement = event(91002, None, EventType::ProcessStart);
        cache.attach(&mut replacement, started + chrono::Duration::seconds(5));
        assert_eq!(
            replacement.process.command_line.as_deref(),
            Some("notepad.exe")
        );
    }

    #[test]
    fn existing_powershell_command_line_is_preserved() {
        let _reset = ResetPid(91003);
        set_test_command_line(91003, Some("injected.exe"));
        let mut cache = CommandLineCache::new();
        let mut start = event(
            91003,
            Some("powershell.exe -enc SQBFAFgA"),
            EventType::PowershellScriptBlock,
        );
        cache.attach(&mut start, DateTime::<Utc>::UNIX_EPOCH);
        assert_eq!(
            start.process.command_line.as_deref(),
            Some("powershell.exe -enc SQBFAFgA")
        );
    }

    #[test]
    fn missing_query_does_not_invent_arguments() {
        let _reset = ResetPid(91004);
        let mut cache = CommandLineCache::new();
        let mut start = event(91004, None, EventType::ProcessStart);
        cache.attach(&mut start, DateTime::<Utc>::UNIX_EPOCH);
        assert!(start.process.command_line.is_none());
    }
}
