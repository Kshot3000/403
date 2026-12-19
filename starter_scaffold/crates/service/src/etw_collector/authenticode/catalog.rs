//! SHA-256 only. Inspect at most one installed catalog per cache miss.
//! A lookup hit identifies a candidate. Only WinTrust can accept the member.
use super::*;

fn allowed(system: &[u16], path: &[u16]) -> bool {
    let (Ok(root), Ok(name)) = (String::from_utf16(system), String::from_utf16(path)) else {
        return false;
    };
    if !root.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        || !root[1..].starts_with(":\\")
    {
        return false;
    }
    let prefix = format!("{root}\\CatRoot\\");
    let Some(dir) = name.get(..prefix.len()) else {
        return false;
    };
    if !dir.eq_ignore_ascii_case(&prefix) {
        return false;
    }
    let Some((guid, leaf)) = name[prefix.len()..].split_once('\\') else {
        return false;
    };
    guid.len() == 38
        && guid.starts_with('{')
        && guid.ends_with('}')
        && uuid::Uuid::parse_str(guid).is_ok()
        && leaf.len() > 4
        && !leaf.starts_with('.')
        && leaf.is_ascii()
        && leaf[leaf.len() - 4..].eq_ignore_ascii_case(".cat")
        && leaf
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn verify_member(
    handle: HANDLE,
    member: &[u16],
    path: &[u16],
    admin: isize,
    mut hash: [u8; 32],
    mut call: impl FnMut(&mut WINTRUST_DATA) -> i32,
) -> bool {
    let mut tag = [0u16; 65];
    const HEX: &[u8] = b"0123456789ABCDEF";
    for (pair, byte) in tag.as_chunks_mut::<2>().0.iter_mut().zip(hash) {
        pair[0] = HEX[(byte >> 4) as usize] as u16;
        pair[1] = HEX[(byte & 15) as usize] as u16;
    }
    let mut info = WINTRUST_CATALOG_INFO {
        cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
        pcwszCatalogFilePath: path.as_ptr(),
        pcwszMemberFilePath: member.as_ptr(),
        pcwszMemberTag: tag.as_ptr(),
        hMemberFile: handle,
        hCatAdmin: admin,
        pbCalculatedFileHash: hash.as_mut_ptr(),
        cbCalculatedFileHash: hash.len() as u32,
        ..Default::default()
    };
    let mut data = offline_request(
        WTD_CHOICE_CATALOG,
        WINTRUST_DATA_0 {
            pCatalog: &mut info,
        },
    );
    let status = call(&mut data);
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    let close = call(&mut data);
    status == 0 && close == 0
}

// WinTrust and catalog hashing share a dedicated handle. Never assume
// that the embedded check left its cursor at the beginning of the file.
fn from_start<S: std::io::Seek>(stream: &mut S, inspect: impl FnOnce(&mut S) -> bool) -> bool {
    use std::io::SeekFrom;
    let Ok(saved) = stream.stream_position() else {
        return false;
    };
    let accepted = stream.rewind().is_ok() && inspect(stream);
    matches!(stream.seek(SeekFrom::Start(saved)), Ok(pos) if pos == saved) && accepted
}

#[cfg(windows)]
pub(super) fn lookup(mut file: &std::fs::File, member: &[u16]) -> bool {
    from_start(&mut file, |image| lookup_at_start(image, member))
}

#[cfg(windows)]
fn lookup_at_start(file: &std::fs::File, member: &[u16]) -> bool {
    use std::{os::windows::io::AsRawHandle, ptr};
    use windows_sys::Win32::{
        Security::Cryptography::{Catalog::*, BCRYPT_SHA256_ALGORITHM},
        System::SystemInformation::GetSystemDirectoryW,
    };
    let handle = file.as_raw_handle();
    let mut system = [0u16; 260];
    // SAFETY: system length is in WCHARs. No paths originate from events.
    let n = unsafe { GetSystemDirectoryW(system.as_mut_ptr(), system.len() as u32) } as usize;
    if n == 0 || n >= system.len() || member.last() != Some(&0) {
        return false;
    }
    let mut admin = 0;
    // SAFETY: writable context slot, static algorithm string, default subsystem.
    if unsafe {
        CryptCATAdminAcquireContext2(
            &mut admin,
            ptr::null(),
            BCRYPT_SHA256_ALGORITHM,
            ptr::null(),
            0,
        )
    } == 0
    {
        return false;
    }
    let mut hash = [0u8; 32];
    let mut len = hash.len() as u32;
    // SAFETY: file remains borrowed and hash is exactly len writable bytes.
    let ok = unsafe {
        CryptCATAdminCalcHashFromFileHandle2(admin, handle, &mut len, hash.as_mut_ptr(), 0)
    };
    let mut verified = false;
    if ok != 0 && len == 32 {
        // SAFETY: request the first candidate with a valid SHA-256 buffer.
        let cat = unsafe {
            CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), len, 0, ptr::null_mut())
        };
        if cat != 0 {
            let mut info = CATALOG_INFO {
                cbStruct: size_of::<CATALOG_INFO>() as u32,
                ..Default::default()
            };
            // SAFETY: live context and correctly sized output.
            if unsafe { CryptCATCatalogInfoFromContext(cat, &mut info, 0) } != 0 {
                if let Some(end) = info.wszCatalogFile.iter().position(|&u| u == 0) {
                    if allowed(&system[..n], &info.wszCatalogFile[..end]) {
                        verified = verify_member(
                            handle,
                            member,
                            &info.wszCatalogFile[..=end],
                            admin,
                            hash,
                            native_call,
                        );
                    }
                }
            }
            // SAFETY: release the sole candidate once, before its owning context.
            verified &= unsafe { CryptCATAdminReleaseCatalogContext(admin, cat, 0) } != 0;
        }
    }
    // SAFETY: successful acquire above, no outstanding catalog handles.
    let released = unsafe { CryptCATAdminReleaseContext(admin, 0) };
    verified && released != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_restores_cursor_after_both_outcomes() {
        use std::io::{Cursor, Read};
        for accepted in [true, false] {
            let mut image = Cursor::new(b"fixture");
            image.set_position(5);
            assert_eq!(
                from_start(&mut image, |reader| {
                    let mut first = [0; 2];
                    reader.read_exact(&mut first).unwrap();
                    assert_eq!(first, *b"fi");
                    accepted
                }),
                accepted
            );
            assert_eq!(image.position(), 5);
        }
    }

    #[test]
    fn failed_seek_cannot_verify_a_member() {
        use std::io::{self, Seek, SeekFrom};
        struct Fault(usize);
        impl Seek for Fault {
            fn seek(&mut self, origin: SeekFrom) -> io::Result<u64> {
                self.0 = self.0.saturating_sub(1);
                if self.0 == 0 {
                    return Err(io::Error::other("synthetic seek error"));
                }
                Ok(match origin {
                    SeekFrom::Start(n) => n,
                    _ => 5,
                })
            }
        }
        for step in 1..=3 {
            let mut called = false;
            assert!(!from_start(&mut Fault(step), |_| {
                called = true;
                true
            }));
            assert_eq!(called, step == 3);
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    #[test]
    fn only_simple_catalog_names_under_system_catroot_are_accepted() {
        let root = wide(r"C:\Windows\System32");
        let dir = r"c:\Windows\system32\CatRoot\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}";
        let valid = format!(r"{dir}\fixture_1.CAT");
        assert!(allowed(&root, &wide(&valid)));
        for bad in [
            r"..\outside.cat",
            r"sub\other.cat",
            "bad.cat:stream.cat",
            "a.txt",
            "a.cat\0x.cat",
            "x/other.cat",
            ".cat",
        ] {
            assert!(!allowed(&root, &wide(&format!(r"{dir}\{bad}"))));
        }
        for bad in [
            valid.replace("CatRoot", "CatRoot2"),
            valid.replace("c:", r"\\server\share"),
            valid.replace("F750", "ZZZZ"),
        ] {
            assert!(!allowed(&root, &wide(&bad)));
        }
        assert!(!allowed(&root, &[0xd800]));
    }

    #[test]
    fn catalog_member_uses_pinned_handle_and_closes_even_on_failure() {
        let handle = std::ptr::dangling_mut();
        let path = wide("demo.cat\0");
        let member = wide("demo.exe\0");
        for (verify, close, expected) in
            [(0, 0, true), (1, 0, false), (-1, 0, false), (0, 1, false)]
        {
            let mut actions = Vec::new();
            let result = verify_member(handle, &member, &path, 42, [0xab; 32], |data| {
                assert_eq!(data.dwUnionChoice, WTD_CHOICE_CATALOG);
                assert_eq!(data.dwUIChoice, WTD_UI_NONE);
                assert_eq!(data.fdwRevocationChecks, WTD_REVOKE_NONE);
                assert_eq!(
                    data.dwProvFlags,
                    WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE | WTD_DISABLE_MD2_MD4
                );
                // SAFETY: the mock inspects the live catalog arm and 65-unit tag.
                let info = unsafe { &*data.Anonymous.pCatalog };
                assert_eq!(info.hMemberFile, handle);
                assert_eq!(info.hCatAdmin, 42);
                assert_eq!(info.pcwszMemberFilePath, member.as_ptr());
                assert_eq!(info.pcwszCatalogFilePath, path.as_ptr());
                assert_eq!(info.cbCalculatedFileHash, 32);
                assert_eq!(
                    unsafe { std::slice::from_raw_parts(info.pcwszMemberTag, 65) },
                    wide(&("AB".repeat(32) + "\0"))
                );
                actions.push(data.dwStateAction);
                if actions.len() == 1 {
                    data.hWVTStateData = handle;
                    verify
                } else {
                    assert_eq!(data.hWVTStateData, handle);
                    close
                }
            });
            assert_eq!(actions, [WTD_STATEACTION_VERIFY, WTD_STATEACTION_CLOSE]);
            assert_eq!(result, expected);
        }
    }
}
