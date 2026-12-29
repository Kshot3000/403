//! SHA-256 of a live process image, used as the 7-day baseline key.
//!
//! Kernel-Process start records do not carry a file hash, so every live
//! binary looked unseen (`seen_in_7day_baseline` stayed 0) and never entered
//! `baseline_binaries`. This module hashes the image that is already on the
//! telemetry event. It does not query a process, invent a digest, or touch
//! Authenticode / command-line collection.
//!
//! Linux tests hash a real local file. Windows opens the resolved path
//! read-only. A missing, replaced, or oversized image stays `None`.

use common::{ProcessInfo, TelemetryEvent};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::SystemTime;

/// Refuse images larger than this so one hostile file cannot stall scoring.
pub const MAX_IMAGE_BYTES: u64 = 64 * 1024 * 1024;
/// Bound cached digests. A full map is dropped and refilled rather than grown.
const MAX_CACHE_ENTRIES: usize = 512;
const READ_CHUNK: usize = 64 * 1024;

struct CachedDigest {
    len: u64,
    modified: SystemTime,
    sha256: String,
}

fn cache() -> &'static Mutex<HashMap<String, CachedDigest>> {
    static CACHE: OnceLock<Mutex<HashMap<String, CachedDigest>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Copy `event`, filling `process.sha256` when the caller left it empty.
///
/// An existing non-empty digest is returned unchanged so tests and replay
/// fixtures keep the hash they already chose.
pub(crate) fn event_with_image_sha256(event: &TelemetryEvent) -> Cow<'_, TelemetryEvent> {
    if event
        .process
        .sha256
        .as_deref()
        .is_some_and(|value| !value.is_empty())
    {
        return Cow::Borrowed(event);
    }
    let mut owned = event.clone();
    fill_missing_sha256(&mut owned.process);
    Cow::Owned(owned)
}

/// Hash `process.image_path` when `sha256` is missing or empty.
pub(crate) fn fill_missing_sha256(process: &mut ProcessInfo) {
    if process
        .sha256
        .as_deref()
        .is_some_and(|value| !value.is_empty())
    {
        return;
    }
    process.sha256 = hash_image_path(&process.image_path);
}

fn hash_image_path(image_path: &str) -> Option<String> {
    hash_image_limited(image_path, MAX_IMAGE_BYTES, MAX_CACHE_ENTRIES)
        .map(|hashed| hashed.sha256().to_string())
}

enum HashSource {
    Fresh(String),
    Cached(String),
}

impl HashSource {
    fn sha256(&self) -> &str {
        match self {
            Self::Fresh(value) | Self::Cached(value) => value,
        }
    }

    #[cfg(test)]
    fn cached(&self) -> bool {
        matches!(self, Self::Cached(_))
    }
}

fn hash_image_limited(image_path: &str, max_bytes: u64, cache_cap: usize) -> Option<HashSource> {
    let path = crate::etw_collector::kernel_file::resolve_sample_path(image_path)?;
    let key = cache_key(&path);
    let before = fs::symlink_metadata(&path).ok()?;
    if !before.file_type().is_file() || before.len() > max_bytes {
        return None;
    }
    let modified = before.modified().ok()?;
    if let Some(hit) = cache_hit(&key, before.len(), modified) {
        return Some(HashSource::Cached(hit));
    }

    let mut file = open_image(&path)?;
    let opened = file.metadata().ok()?;
    if !opened.is_file() || opened.len() != before.len() || opened.len() > max_bytes {
        return None;
    }
    if !same_file(&before, &opened) {
        return None;
    }
    let sha256 = hash_reader(&mut file, max_bytes)?;
    let after = file.metadata().ok()?;
    if after.len() != opened.len()
        || after.modified().ok()? != modified
        || !same_file(&opened, &after)
    {
        return None;
    }
    remember(&key, opened.len(), modified, &sha256, cache_cap);
    Some(HashSource::Fresh(sha256))
}

/// Size and change time of a program file that is small enough to read.
pub(crate) fn image_stamp(image_path: &str) -> Option<(u64, SystemTime)> {
    let path = crate::etw_collector::kernel_file::resolve_sample_path(image_path)?;
    let found = fs::symlink_metadata(path).ok()?;
    (found.file_type().is_file() && found.len() <= MAX_IMAGE_BYTES)
        .then_some((found.len(), found.modified().ok()?))
}

/// The bytes of a program file. `None` when it is missing or too large.
pub(crate) fn read_image(image_path: &str) -> Option<Vec<u8>> {
    let path = crate::etw_collector::kernel_file::resolve_sample_path(image_path)?;
    let file = open_image(&path)?;
    let mut data = Vec::new();
    file.take(MAX_IMAGE_BYTES + 1).read_to_end(&mut data).ok()?;
    (data.len() as u64 <= MAX_IMAGE_BYTES).then_some(data)
}

fn cache_hit(key: &str, len: u64, modified: SystemTime) -> Option<String> {
    let guard = cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.get(key).and_then(|cached| {
        (cached.len == len && cached.modified == modified).then(|| cached.sha256.clone())
    })
}

fn remember(key: &str, len: u64, modified: SystemTime, sha256: &str, cache_cap: usize) {
    let mut guard = cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !guard.contains_key(key) && guard.len() >= cache_cap {
        guard.clear();
    }
    guard.insert(
        key.to_string(),
        CachedDigest {
            len,
            modified,
            sha256: sha256.to_string(),
        },
    );
}

fn cache_key(path: &Path) -> String {
    let text = path.to_string_lossy();
    #[cfg(windows)]
    {
        text.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        text.into_owned()
    }
}

fn same_file(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        left.dev() == right.dev() && left.ino() == right.ino()
    }
    #[cfg(not(unix))]
    {
        let _ = (left, right);
        true
    }
}

fn open_image(path: &Path) -> Option<File> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Share the image with the loader. A failed open stays unsigned-by-hash
        // rather than blocking the process that already mapped the file.
        const FILE_SHARE_READ: u32 = 0x0000_0001;
        const FILE_SHARE_WRITE: u32 = 0x0000_0002;
        const FILE_SHARE_DELETE: u32 = 0x0000_0004;
        options.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
    }
    options.open(path).ok()
}

fn hash_reader(file: &mut File, max_bytes: u64) -> Option<String> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; READ_CHUNK];
    let mut total = 0u64;
    loop {
        let read = file.read(&mut buf).ok()?;
        if read == 0 {
            break;
        }
        total = total.checked_add(read as u64)?;
        if total > max_bytes {
            return None;
        }
        hasher.update(&buf[..read]);
    }
    Some(to_hex(&hasher.finalize()))
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::{process_event, PipelineObservation};
    use crate::runtime::ServiceRuntime;
    use chrono::{TimeZone, Utc};
    use common::{EventType, IntegrityLevel, ProcessInfo};
    use std::io::Write;
    use std::path::PathBuf;

    fn scratch() -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("403-image-hash-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_file(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let path = dir.join(name);
        let mut file = File::create(&path).unwrap();
        file.write_all(bytes).unwrap();
        path
    }

    fn event_for(path: &str, sha256: Option<&str>) -> TelemetryEvent {
        TelemetryEvent {
            event_id: uuid::Uuid::nil(),
            timestamp_utc: Utc.with_ymd_and_hms(2026, 12, 28, 0, 0, 0).unwrap(),
            event_type: EventType::ProcessStart,
            process: ProcessInfo {
                pid: 4242,
                ppid: 4,
                image_name: "demo.exe".into(),
                image_path: path.into(),
                command_line: None,
                sha256: sha256.map(str::to_string),
                is_signed: false,
                signer_name: None,
                integrity_level: Some(IntegrityLevel::Medium),
                lineage: vec!["explorer.exe".into(), "demo.exe".into()],
            },
            metrics_window_60s: None,
            network_detail: None,
            script_detail: None,
        }
    }

    #[test]
    fn missing_traversal_and_directory_paths_stay_unhashed() {
        let dir = scratch();
        assert!(hash_image_path(r"C:\Synthetic\missing.exe").is_none());
        assert!(hash_image_path(r"C:\Users\Public\..\Windows\notepad.exe").is_none());
        assert!(hash_image_path("").is_none());
        assert!(hash_image_path(&dir.to_string_lossy()).is_none());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn caller_digest_is_preserved_and_file_is_not_required() {
        let event = event_for(r"C:\Synthetic\missing.exe", Some(&"ab".repeat(32)));
        let prepared = event_with_image_sha256(&event);
        assert!(matches!(prepared, Cow::Borrowed(_)));
        assert_eq!(
            prepared.process.sha256.as_deref(),
            Some("ab".repeat(32).as_str())
        );
    }

    #[test]
    fn local_file_digest_matches_sha256_and_is_cached_until_bytes_change() {
        let dir = scratch();
        let path = write_file(&dir, "demo.bin", b"403-image");
        let text = path.to_string_lossy().into_owned();
        let first = hash_image_limited(&text, MAX_IMAGE_BYTES, MAX_CACHE_ENTRIES).unwrap();
        assert!(!first.cached());
        assert_eq!(first.sha256(), to_hex(&Sha256::digest(b"403-image")));
        let second = hash_image_limited(&text, MAX_IMAGE_BYTES, MAX_CACHE_ENTRIES).unwrap();
        assert!(second.cached());
        assert_eq!(second.sha256(), first.sha256());

        write_file(&dir, "demo.bin", b"403-image-replaced");
        let replaced = hash_image_limited(&text, MAX_IMAGE_BYTES, MAX_CACHE_ENTRIES).unwrap();
        assert!(!replaced.cached());
        assert_ne!(replaced.sha256(), first.sha256());
        assert_eq!(
            replaced.sha256(),
            to_hex(&Sha256::digest(b"403-image-replaced"))
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn deleted_or_oversized_image_does_not_invent_a_digest() {
        let dir = scratch();
        let path = write_file(&dir, "gone.bin", b"short");
        let text = path.to_string_lossy().into_owned();
        let hashed = hash_image_path(&text).unwrap();
        fs::remove_file(&path).unwrap();
        assert!(hash_image_path(&text).is_none());
        assert!(!hashed.is_empty());

        let big = write_file(&dir, "big.bin", b"0123456789");
        let big_text = big.to_string_lossy().into_owned();
        assert!(hash_image_limited(&big_text, 4, 8).is_none());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn pipeline_learns_the_image_hash_for_the_baseline_feature() {
        let dir = scratch();
        let path = write_file(&dir, "tool.bin", b"known-binary");
        let text = path.to_string_lossy().into_owned();
        let vault = dir.join("vault");
        let mut runtime = ServiceRuntime::open_in_memory(&vault).unwrap();
        let event = event_for(&text, None);
        let observation = PipelineObservation {
            parent_image_name: Some("explorer.exe".into()),
            mutation_count_3s: 0,
            avg_entropy_3s: 0.0,
            opened_lsass_handle: false,
            now: event.timestamp_utc,
        };
        let first = process_event(&mut runtime, &event, observation.clone()).unwrap();
        let digest = hash_image_path(&text).unwrap();
        assert_eq!(first.features[12], 0.0);
        assert!(!first.seen_in_7day_baseline);
        assert!(runtime.store.binary_seen(&digest).unwrap());

        let second = process_event(&mut runtime, &event, observation).unwrap();
        assert_eq!(second.features[12], 1.0);
        assert!(second.seen_in_7day_baseline);
        assert!(runtime.store.binary_seen(&digest).unwrap());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn unreadable_image_does_not_train_the_baseline() {
        let dir = scratch();
        let vault = dir.join("vault");
        let mut runtime = ServiceRuntime::open_in_memory(&vault).unwrap();
        let event = event_for(r"C:\Synthetic\not-on-disk.exe", None);
        let outcome = process_event(
            &mut runtime,
            &event,
            PipelineObservation {
                parent_image_name: None,
                mutation_count_3s: 0,
                avg_entropy_3s: 0.0,
                opened_lsass_handle: false,
                now: event.timestamp_utc,
            },
        )
        .unwrap();
        assert!(event.process.sha256.is_none());
        assert_eq!(outcome.features[12], 0.0);
        assert!(!runtime.store.binary_seen("0".repeat(64).as_str()).unwrap());
        let _ = fs::remove_dir_all(dir);
    }
}
