//! Offline embedded-signature check for a pinned local image. No path lookup
//! from telemetry, catalog search, publisher inference or containment authority.
use super::kernel_process::Signature;
use windows_sys::Win32::{Foundation::HANDLE, Security::WinTrust::*};

#[derive(PartialEq)]
struct Snapshot {
    path: Vec<u16>,
    size: u64,
    modified: i64,
    changed: i64,
}

// Keep the same request and file info alive until CLOSE, even on rejection.
// The callback is private so only the native adapter can forward raw pointers.
fn check(
    handle: HANDLE,
    mut snapshot: impl FnMut() -> Option<Snapshot>,
    mut call: impl FnMut(&mut WINTRUST_DATA) -> i32,
) -> Signature {
    let Some(before) = snapshot() else {
        return Signature::Unknown;
    };
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: before.path.as_ptr(),
        hFile: handle,
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE | WTD_DISABLE_MD2_MD4,
        ..Default::default()
    };
    let result = call(&mut data);
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    let closed = call(&mut data);
    // LONG, not HRESULT. Even "no signature" could be catalog-signed.
    if result == 0 && closed == 0 && snapshot().as_ref() == Some(&before) {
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
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::{Foundation::INVALID_HANDLE_VALUE, Storage::FileSystem::*};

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
            size: meta.len(),
            modified: info.LastWriteTime,
            changed: info.ChangeTime,
        })
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    check(handle, snapshot, |data| {
        // SAFETY: check retains file info and the terminated path through CLOSE.
        // INVALID_HANDLE_VALUE suppresses interactive desktop access.
        unsafe {
            WinVerifyTrust(
                INVALID_HANDLE_VALUE,
                &mut action,
                (data as *mut WINTRUST_DATA).cast(),
            )
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Snapshot {
        Snapshot {
            path: "fixture.exe\0".encode_utf16().collect(),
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
                handle,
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
            check(handle, || None, |_| panic!()),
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
                check(handle, || samples.next().unwrap(), |_| 0),
                Signature::Unknown
            ));
        }
    }
}
