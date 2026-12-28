//! Offline embedded and catalog checks for a pinned local image. No path lookup
//! from telemetry, publisher inference or containment authority.
#[cfg(feature = "offline-catalog")]
mod catalog;
use super::kernel_process::Signature;
use std::time::{Duration, Instant};
use windows_sys::Win32::{
    Foundation::{HANDLE, TRUST_E_NOSIGNATURE},
    Security::WinTrust::*,
};

/// Obtained independently from the original pinned image, never from a path.
/// This identifier is local to the machine and must not enter telemetry.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FileIdentity {
    pub volume: u64,
    pub id: [u8; 16],
}

/// One serialized worker per session. Drop on trust policy or session changes.
/// Only stable positive results are retained. No paths are logged or persisted.
#[derive(Default)]
pub struct EmbeddedCache {
    entries: std::collections::VecDeque<(Snapshot, Instant)>,
}

impl EmbeddedCache {
    // At most 512 KiB of path storage plus fixed metadata. Small enough for
    // a bounded linear scan without a second index or duplicate path keys.
    const LIMIT: usize = 64;
    const TTL: Duration = Duration::from_secs(30);

    fn take_hit(&mut self, current: &Snapshot, now: Instant) -> Option<Instant> {
        let mut hit = None;
        self.entries.retain(|(old, at)| {
            if !now
                .checked_duration_since(*at)
                .is_some_and(|age| age < Self::TTL)
            {
                return false;
            }
            if old.identity == current.identity || old.path == current.path {
                if old == current {
                    hit = Some(*at);
                }
                // Remove stale aliases, and only promote a hit after rechecking.
                return false;
            }
            true
        });
        hit
    }

    fn remember(&mut self, key: Snapshot, verified: Instant) {
        if self.entries.len() == Self::LIMIT {
            self.entries.pop_front();
        }
        self.entries.push_back((key, verified));
    }
}

#[derive(PartialEq)]
struct Snapshot {
    identity: FileIdentity,
    created: i64,
    path: Vec<u16>,
    size: u64,
    modified: i64,
    changed: i64,
}

fn offline_request(choice: WINTRUST_DATA_UNION_CHOICE, subject: WINTRUST_DATA_0) -> WINTRUST_DATA {
    WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: choice,
        Anonymous: subject,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE | WTD_DISABLE_MD2_MD4,
        ..Default::default()
    }
}

// Keep the same request and file info alive until CLOSE, even on rejection.
// The callback is private so only the native adapter can forward raw pointers.
fn check(
    cache: &mut EmbeddedCache,
    expected: Option<FileIdentity>,
    now: Instant,
    handle: HANDLE,
    catalog_check: impl FnOnce(&[u16]) -> bool,
    mut snapshot: impl FnMut() -> Option<Snapshot>,
    mut call: impl FnMut(&mut WINTRUST_DATA) -> i32,
) -> Signature {
    let Some(before) = snapshot() else {
        return Signature::Unknown;
    };
    let hit = cache.take_hit(&before, now);
    if before.identity.id == [0; 16]
        || before.identity.id == [0xff; 16]
        || expected.is_some_and(|id| id != before.identity)
    {
        return Signature::Unknown;
    }
    if let Some(at) = hit {
        if snapshot().as_ref() != Some(&before) {
            return Signature::Unknown;
        }
        cache.remember(before, at);
        return Signature::Verified;
    }
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: before.path.as_ptr(),
        hFile: handle,
        ..Default::default()
    };
    let mut data = offline_request(WTD_CHOICE_FILE, WINTRUST_DATA_0 { pFile: &mut file });
    let result = call(&mut data);
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    let closed = call(&mut data);
    // LONG, not HRESULT. Even "no signature" could be catalog-signed.
    // Limit fallback work to small, independently identified images.
    // Trust failures other than a missing signature are never retried.
    if closed != 0 {
        return Signature::Unknown;
    }
    let verified = result == 0
        || (result == TRUST_E_NOSIGNATURE
            && expected.is_some()
            && before.size <= 64 * 1024 * 1024
            && catalog_check(&before.path));
    if verified && snapshot().as_ref() == Some(&before) {
        cache.remember(before, now);
        Signature::Verified
    } else {
        Signature::Unknown
    }
}

/// Call on a blocking worker with a dedicated, readable local file already
/// opened with write/delete sharing denied. The caller must establish locality
/// before opening it and separately bind it to the observed process instance.
/// A positive result applies only to this file under cached, no-revocation
/// policy. Do not cache by path or use this result to authorize an action.
#[cfg(windows)]
pub fn verify_embedded(file: &std::fs::File) -> Signature {
    verify(file, None, &mut EmbeddedCache::default())
}

#[cfg(windows)]
impl EmbeddedCache {
    /// Same file and sharing requirements as verify_embedded. Supply the
    /// original image identity while its pin is still alive. This checks file
    /// identity only. A missing embedded signature can fall back to one
    /// local SHA-256 catalog. The caller must also validate the process generation.
    pub fn verify_pinned(&mut self, file: &std::fs::File, expected: FileIdentity) -> Signature {
        verify(file, Some(expected), self)
    }
}

/// Read the stable file ID from an already pinned local image. Callers must
/// keep write/delete sharing denied for the lifetime of the handle.
#[cfg(windows)]
pub fn file_identity(file: &std::fs::File) -> Option<FileIdentity> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FileIdInfo, GetFileInformationByHandleEx, FILE_ID_INFO,
    };

    let mut id = FILE_ID_INFO::default();
    // SAFETY: the borrowed file outlives this call and the output matches FileIdInfo.
    if unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            (&mut id as *mut FILE_ID_INFO).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    } == 0
    {
        return None;
    }
    Some(FileIdentity {
        volume: id.VolumeSerialNumber,
        id: id.FileId.Identifier,
    })
}

#[cfg(windows)]
fn verify(
    file: &std::fs::File,
    expected: Option<FileIdentity>,
    cache: &mut EmbeddedCache,
) -> Signature {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::*;

    let handle = file.as_raw_handle();
    let snapshot = || {
        let meta = file.metadata().ok()?;
        if !meta.is_file() || meta.len() == 0 {
            return None;
        }
        let mut info = FILE_BASIC_INFO::default();
        // SAFETY: file outlives both calls. The output matches FileBasicInfo.
        let ok = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileBasicInfo,
                (&mut info as *mut FILE_BASIC_INFO).cast(),
                size_of::<FILE_BASIC_INFO>() as u32,
            )
        };
        if ok == 0
            || info.FileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_OFFLINE) != 0
        {
            return None;
        }
        let mut id = FILE_ID_INFO::default();
        // SAFETY: same borrowed handle, correctly sized FileIdInfo output.
        if unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileIdInfo,
                (&mut id as *mut FILE_ID_INFO).cast(),
                size_of::<FILE_ID_INFO>() as u32,
            )
        } == 0
        {
            return None;
        }
        // Require a volume GUID path. Never fall back to an event path or UNC.
        let mut path = vec![0u16; 4096];
        // SAFETY: writable capacity is in UTF-16 units, including the terminator.
        let n = unsafe {
            GetFinalPathNameByHandleW(
                handle,
                path.as_mut_ptr(),
                path.len() as u32,
                VOLUME_NAME_GUID,
            )
        } as usize;
        if n == 0 || n >= path.len() || path[..n].contains(&(b':' as u16)) {
            return None;
        }
        path.truncate(n + 1);
        Some(Snapshot {
            path,
            identity: FileIdentity {
                volume: id.VolumeSerialNumber,
                id: id.FileId.Identifier,
            },
            created: info.CreationTime,
            size: meta.len(),
            modified: info.LastWriteTime,
            changed: info.ChangeTime,
        })
    };
    check(
        cache,
        expected,
        Instant::now(),
        handle,
        #[cfg(not(feature = "offline-catalog"))]
        |_| false,
        #[cfg(feature = "offline-catalog")]
        |path| catalog::lookup(file, path),
        snapshot,
        native_call,
    )
}

#[cfg(windows)]
fn native_call(data: &mut WINTRUST_DATA) -> i32 {
    use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: both private request builders retain the selected subject,
    // handle and terminated strings through the synchronous CLOSE call.
    unsafe {
        WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &mut action,
            (data as *mut WINTRUST_DATA).cast(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Snapshot {
        Snapshot {
            path: "fixture.exe\0".encode_utf16().collect(),
            identity: FileIdentity {
                volume: 1,
                id: [7; 16],
            },
            created: 10,
            size: 123,
            modified: 20,
            changed: 30,
        }
    }

    #[test]
    fn provider_is_offline_silent_and_always_closed() {
        for (verify, close, trusted) in [(0, 0, true), (1, 0, false), (-1, 0, false), (0, 1, false)]
        {
            let mut actions = vec![];
            let handle = std::ptr::dangling_mut();
            let result = check(
                &mut EmbeddedCache::default(),
                None,
                Instant::now(),
                handle,
                |_| panic!(),
                || Some(fixture()),
                |data| {
                    assert_eq!(data.dwUIChoice, WTD_UI_NONE);
                    assert_eq!(data.fdwRevocationChecks, WTD_REVOKE_NONE);
                    assert_eq!(
                        data.dwProvFlags,
                        WTD_CACHE_ONLY_URL_RETRIEVAL
                            | WTD_REVOCATION_CHECK_NONE
                            | WTD_DISABLE_MD2_MD4
                    );
                    assert_eq!(data.dwUnionChoice, WTD_CHOICE_FILE);
                    // SAFETY: check sets the file arm for the entire callback.
                    let file = unsafe { &*data.Anonymous.pFile };
                    assert_eq!(file.hFile, handle);
                    actions.push(data.dwStateAction);
                    if actions.len() == 1 {
                        data.hWVTStateData = handle;
                        verify
                    } else {
                        assert_eq!(data.hWVTStateData, handle);
                        close
                    }
                },
            );
            assert_eq!(actions, [WTD_STATEACTION_VERIFY, WTD_STATEACTION_CLOSE]);
            assert!(matches!(
                (trusted, result),
                (true, Signature::Verified) | (false, Signature::Unknown)
            ));
        }
    }

    #[test]
    fn missing_or_changed_metadata_cannot_establish_trust() {
        let handle = std::ptr::dangling_mut();
        assert!(matches!(
            check(
                &mut EmbeddedCache::default(),
                None,
                Instant::now(),
                handle,
                |_| panic!(),
                || None,
                |_| panic!()
            ),
            Signature::Unknown
        ));
        for after in [
            None,
            Some(Snapshot {
                changed: 31,
                ..fixture()
            }),
            Some(Snapshot {
                modified: 22,
                ..fixture()
            }),
            Some(Snapshot {
                size: 99,
                ..fixture()
            }),
            Some(Snapshot {
                path: vec![65, 0],
                ..fixture()
            }),
        ] {
            let mut samples = [Some(fixture()), after].into_iter();
            assert!(matches!(
                check(
                    &mut EmbeddedCache::default(),
                    None,
                    Instant::now(),
                    handle,
                    |_| panic!(),
                    || samples.next().unwrap(),
                    |_| 0
                ),
                Signature::Unknown
            ));
        }
    }

    fn sample(cache: &mut EmbeddedCache, now: Instant, id: u8, status: i32) -> usize {
        let image = || Snapshot {
            identity: FileIdentity {
                volume: 1,
                id: [id; 16],
            },
            path: vec![id as u16, 0],
            ..fixture()
        };
        let mut calls = 0;
        let result = check(
            cache,
            Some(image().identity),
            now,
            std::ptr::dangling_mut(),
            |_| panic!(),
            || Some(image()),
            |_| {
                calls += 1;
                status
            },
        );
        assert!(matches!(
            (status == 0, result),
            (true, Signature::Verified) | (false, Signature::Unknown)
        ));
        calls
    }

    #[test]
    fn hits_do_not_extend_trust_or_cache_errors() {
        let mut cache = EmbeddedCache::default();
        let t = Instant::now();
        assert_eq!(sample(&mut cache, t, 1, -1), 2);
        assert!(cache.entries.is_empty());
        assert_eq!(sample(&mut cache, t, 1, 0), 2);
        assert_eq!(sample(&mut cache, t + Duration::from_secs(29), 1, 0), 0);
        assert_eq!(sample(&mut cache, t + EmbeddedCache::TTL, 1, 0), 2);
        assert_eq!(sample(&mut cache, t, 1, 0), 2);
    }

    #[test]
    fn least_recently_used_is_evicted_at_capacity() {
        let mut cache = EmbeddedCache::default();
        let t = Instant::now();
        for id in 1..=EmbeddedCache::LIMIT as u8 {
            assert_eq!(sample(&mut cache, t, id, 0), 2);
        }
        assert_eq!(sample(&mut cache, t, 1, 0), 0);
        assert_eq!(sample(&mut cache, t, 99, 0), 2);
        assert_eq!(sample(&mut cache, t, 1, 0), 0);
        assert_eq!(sample(&mut cache, t, 2, 0), 2);
        assert_eq!(cache.entries.len(), EmbeddedCache::LIMIT);
    }

    #[test]
    fn unexpected_or_invalid_file_id_never_calls_provider_or_reuses_trust() {
        let t = Instant::now();
        for identity in [
            FileIdentity {
                volume: 2,
                id: [7; 16],
            },
            FileIdentity {
                volume: 1,
                id: [8; 16],
            },
            FileIdentity {
                volume: 1,
                id: [0; 16],
            },
            FileIdentity {
                volume: 1,
                id: [255; 16],
            },
        ] {
            let mut cache = EmbeddedCache::default();
            cache.remember(fixture(), t);
            let expected = if matches!(identity.id[0], 0 | 255) {
                identity
            } else {
                fixture().identity
            };
            let result = check(
                &mut cache,
                Some(expected),
                t,
                std::ptr::dangling_mut(),
                |_| panic!(),
                || {
                    Some(Snapshot {
                        identity,
                        ..fixture()
                    })
                },
                |_| panic!(),
            );
            assert!(matches!(result, Signature::Unknown));
            assert!(cache.entries.is_empty());
        }
    }

    #[test]
    fn replacement_or_metadata_change_requires_new_verification() {
        let t = Instant::now();
        for key in [
            Snapshot {
                identity: FileIdentity {
                    volume: 2,
                    id: [7; 16],
                },
                ..fixture()
            },
            Snapshot {
                identity: FileIdentity {
                    volume: 1,
                    id: [9; 16],
                },
                ..fixture()
            },
            Snapshot {
                created: 11,
                ..fixture()
            },
            Snapshot {
                modified: 21,
                ..fixture()
            },
            Snapshot {
                changed: 31,
                ..fixture()
            },
            Snapshot {
                size: 124,
                ..fixture()
            },
            Snapshot {
                path: vec![65, 0],
                ..fixture()
            },
        ] {
            let mut cache = EmbeddedCache::default();
            cache.remember(fixture(), t);
            assert!(cache.take_hit(&key, t).is_none());
            assert!(cache.entries.is_empty());
        }
    }

    #[test]
    fn unstable_cache_hit_is_discarded() {
        let mut cache = EmbeddedCache::default();
        let t = Instant::now();
        cache.remember(fixture(), t);
        let mut samples = [
            fixture(),
            Snapshot {
                changed: 31,
                ..fixture()
            },
        ]
        .into_iter();
        let result = check(
            &mut cache,
            Some(fixture().identity),
            t,
            std::ptr::dangling_mut(),
            |_| panic!(),
            || samples.next(),
            |_| panic!(),
        );
        assert!(matches!(result, Signature::Unknown));
        assert!(cache.entries.is_empty());
    }

    #[test]
    fn fallback_requires_missing_embedded_signature_pin_size_and_cleanup() {
        const LIMIT: u64 = 64 * 1024 * 1024;
        for (status, close, pinned, size, should_lookup) in [
            (TRUST_E_NOSIGNATURE, 0, true, LIMIT, true),
            (TRUST_E_NOSIGNATURE, 0, true, LIMIT + 1, false),
            (TRUST_E_NOSIGNATURE, 0, false, 1, false),
            (TRUST_E_NOSIGNATURE, -1, true, 1, false),
            (-1, 0, true, 1, false),
            (0, 0, true, 1, false),
        ] {
            let mut looked_up = false;
            let mut cache = EmbeddedCache::default();
            let result = check(
                &mut cache,
                pinned.then_some(fixture().identity),
                Instant::now(),
                std::ptr::dangling_mut(),
                |path| {
                    assert_eq!(path, fixture().path);
                    looked_up = true;
                    true
                },
                || Some(Snapshot { size, ..fixture() }),
                |data| {
                    if data.dwStateAction == WTD_STATEACTION_VERIFY {
                        status
                    } else {
                        close
                    }
                },
            );
            assert_eq!(looked_up, should_lookup);
            assert_eq!(
                matches!(result, Signature::Verified),
                should_lookup || status == 0
            );
            assert_eq!(
                cache.entries.len(),
                usize::from(should_lookup || status == 0)
            );
        }
    }

    #[test]
    fn failed_catalog_or_change_during_lookup_stays_unknown() {
        for accepted in [false, true] {
            let mut samples = [
                fixture(),
                Snapshot {
                    changed: 31,
                    ..fixture()
                },
            ]
            .into_iter();
            let mut cache = EmbeddedCache::default();
            let result = check(
                &mut cache,
                Some(fixture().identity),
                Instant::now(),
                std::ptr::dangling_mut(),
                |_| accepted,
                || samples.next(),
                |data| {
                    if data.dwStateAction == WTD_STATEACTION_VERIFY {
                        TRUST_E_NOSIGNATURE
                    } else {
                        0
                    }
                },
            );
            assert!(matches!(result, Signature::Unknown));
            assert!(cache.entries.is_empty());
        }
    }
}
