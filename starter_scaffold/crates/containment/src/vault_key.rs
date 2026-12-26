//! Versioned `vault.key` envelope and platform key protection.
//!
//! Production Windows builds wrap the AES-256-GCM master key with DPAPI
//! (`CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN`) and the
//! domain entropy `403Service-QuarantineVault-v1`. Linux CI uses a
//! deterministic envelope protector so framing, tamper rejection, and
//! legacy 32-byte migration can be tested without DPAPI.

use crate::error::{ContainmentError, Result};
#[cfg(any(test, not(windows)))]
use aes_gcm::aead::{Aead, KeyInit};
#[cfg(any(test, not(windows)))]
use aes_gcm::{Aes256Gcm, Nonce};
#[cfg(any(test, not(windows)))]
use sha2::{Digest, Sha256};
#[cfg(not(windows))]
use std::fs::File;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use uuid::Uuid;

pub(crate) const KEY_FILE: &str = "vault.key";
pub(crate) const KEY_LEN: usize = 32;
pub(crate) const ENVELOPE_MAGIC: &[u8; 8] = b"403VK1\0\0";
pub(crate) const SCHEME_DPAPI: u8 = 1;
#[cfg(any(test, not(windows)))]
pub(crate) const SCHEME_DETERMINISTIC: u8 = 2;
pub(crate) const KEY_ENTROPY: &[u8] = b"403Service-QuarantineVault-v1";

const HEADER_LEN: usize = 8 + 1 + 4;
const MAX_PAYLOAD_LEN: usize = 64 * 1024;
#[cfg(any(test, not(windows)))]
const DETERMINISTIC_NONCE_LEN: usize = 12;

/// Wraps and unwraps the 32-byte vault master key.
pub(crate) trait KeyProtector {
    fn scheme(&self) -> u8;
    fn protect(&self, key: &[u8; KEY_LEN]) -> Result<Vec<u8>>;
    fn unprotect(&self, scheme: u8, payload: &[u8]) -> Result<[u8; KEY_LEN]>;
}

/// Platform default: DPAPI on Windows, deterministic envelope elsewhere.
pub(crate) fn platform_protector() -> Box<dyn KeyProtector> {
    #[cfg(windows)]
    {
        Box::new(DpapiKeyProtector)
    }
    #[cfg(not(windows))]
    {
        Box::new(DeterministicKeyProtector)
    }
}

/// Deterministic AES-256-GCM envelope used on Linux and injectable in tests.
#[cfg(any(test, not(windows)))]
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct DeterministicKeyProtector;

#[cfg(any(test, not(windows)))]
impl KeyProtector for DeterministicKeyProtector {
    fn scheme(&self) -> u8 {
        SCHEME_DETERMINISTIC
    }

    fn protect(&self, key: &[u8; KEY_LEN]) -> Result<Vec<u8>> {
        let wrap_key = deterministic_wrap_key();
        let nonce_bytes = deterministic_nonce(key, &wrap_key);
        let cipher = Aes256Gcm::new_from_slice(&wrap_key)
            .map_err(|err| ContainmentError::Crypto(format!("vault key wrap: {err}")))?;
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), key.as_slice())
            .map_err(|_| ContainmentError::Crypto("vault key wrap failed".into()))?;
        let mut payload = Vec::with_capacity(DETERMINISTIC_NONCE_LEN + ciphertext.len());
        payload.extend_from_slice(&nonce_bytes);
        payload.extend_from_slice(&ciphertext);
        Ok(payload)
    }

    fn unprotect(&self, scheme: u8, payload: &[u8]) -> Result<[u8; KEY_LEN]> {
        if scheme != SCHEME_DETERMINISTIC {
            return Err(ContainmentError::InvalidVaultKey(format!(
                "unsupported vault key scheme {scheme}"
            )));
        }
        if payload.len() <= DETERMINISTIC_NONCE_LEN {
            return Err(ContainmentError::InvalidVaultKey(
                "deterministic vault key payload truncated".into(),
            ));
        }
        let (nonce_bytes, ciphertext) = payload.split_at(DETERMINISTIC_NONCE_LEN);
        let wrap_key = deterministic_wrap_key();
        let cipher = Aes256Gcm::new_from_slice(&wrap_key)
            .map_err(|err| ContainmentError::Crypto(format!("vault key unwrap: {err}")))?;
        let mut plaintext = cipher
            .decrypt(Nonce::from_slice(nonce_bytes), ciphertext)
            .map_err(|_| {
                ContainmentError::InvalidVaultKey("vault key envelope failed authentication".into())
            })?;
        if plaintext.len() != KEY_LEN {
            zeroize_bytes(&mut plaintext);
            return Err(ContainmentError::InvalidVaultKey(
                "unwrapped vault key is not 32 bytes".into(),
            ));
        }
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(&plaintext);
        zeroize_bytes(&mut plaintext);
        Ok(key)
    }
}

/// Windows DPAPI protector. Live `CryptProtectData` requires a Windows 10/11 host.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct DpapiKeyProtector;

#[cfg(windows)]
impl KeyProtector for DpapiKeyProtector {
    fn scheme(&self) -> u8 {
        SCHEME_DPAPI
    }

    fn protect(&self, key: &[u8; KEY_LEN]) -> Result<Vec<u8>> {
        dpapi::protect(key)
    }

    fn unprotect(&self, scheme: u8, payload: &[u8]) -> Result<[u8; KEY_LEN]> {
        if scheme != SCHEME_DPAPI {
            return Err(ContainmentError::InvalidVaultKey(format!(
                "unsupported vault key scheme {scheme}"
            )));
        }
        dpapi::unprotect(payload)
    }
}

/// Load `vault.key`, migrating a legacy raw 32-byte file into the envelope.
pub(crate) fn load_or_create_key(
    root: &Path,
    protector: &dyn KeyProtector,
) -> Result<[u8; KEY_LEN]> {
    let path = root.join(KEY_FILE);
    reject_key_symlink(&path)?;
    if path.exists() {
        let bytes = fs::read(&path)?;
        if is_legacy_raw_key(&bytes) {
            let mut key = [0u8; KEY_LEN];
            key.copy_from_slice(&bytes);
            persist_wrapped_key(&path, protector, &key)?;
            return Ok(key);
        }
        let (scheme, payload) = decode_envelope(&bytes)?;
        #[cfg(not(windows))]
        if scheme == SCHEME_DPAPI {
            return Err(ContainmentError::InvalidVaultKey(
                "DPAPI vault key envelope requires Windows".into(),
            ));
        }
        return protector.unprotect(scheme, payload);
    }

    let mut key = [0u8; KEY_LEN];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut key);
    persist_wrapped_key(&path, protector, &key)?;
    Ok(key)
}

pub(crate) fn encode_envelope(scheme: u8, payload: &[u8]) -> Result<Vec<u8>> {
    if payload.len() > MAX_PAYLOAD_LEN {
        return Err(ContainmentError::InvalidVaultKey(
            "vault key envelope payload too large".into(),
        ));
    }
    let mut out = Vec::with_capacity(HEADER_LEN + payload.len());
    out.extend_from_slice(ENVELOPE_MAGIC);
    out.push(scheme);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

pub(crate) fn decode_envelope(bytes: &[u8]) -> Result<(u8, &[u8])> {
    if bytes.len() < HEADER_LEN {
        return Err(ContainmentError::InvalidVaultKey(
            "vault key envelope truncated".into(),
        ));
    }
    if &bytes[..8] != ENVELOPE_MAGIC {
        return Err(ContainmentError::InvalidVaultKey(
            "vault key envelope magic mismatch".into(),
        ));
    }
    let scheme = bytes[8];
    let mut len_bytes = [0u8; 4];
    len_bytes.copy_from_slice(&bytes[9..13]);
    let payload_len = u32::from_le_bytes(len_bytes) as usize;
    if payload_len > MAX_PAYLOAD_LEN {
        return Err(ContainmentError::InvalidVaultKey(
            "vault key envelope payload too large".into(),
        ));
    }
    if bytes.len() != HEADER_LEN + payload_len {
        return Err(ContainmentError::InvalidVaultKey(
            "vault key envelope length mismatch".into(),
        ));
    }
    Ok((scheme, &bytes[HEADER_LEN..]))
}

pub(crate) fn persist_wrapped_key(
    path: &Path,
    protector: &dyn KeyProtector,
    key: &[u8; KEY_LEN],
) -> Result<()> {
    let payload = protector.protect(key)?;
    let envelope = encode_envelope(protector.scheme(), &payload)?;
    atomic_write_file(path, &envelope, true)
}

/// Write `bytes` to a unique temp file, sync, then rename into `path`.
pub(crate) fn atomic_write_file(path: &Path, bytes: &[u8], restrict_dacl: bool) -> Result<()> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(parent) = parent {
        fs::create_dir_all(parent)?;
    }
    let tmp = unique_temp_path(path);
    let write_result = (|| -> Result<()> {
        {
            let mut file = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
            file.write_all(bytes)?;
            file.sync_all()?;
        }
        persist_rename(&tmp, path)?;
        if restrict_dacl {
            crate::vault::enforce_system_only_dacl(path)?;
        }
        #[cfg(unix)]
        if restrict_dacl {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    })();
    if write_result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_result
}

pub(crate) fn unique_temp_path(path: &Path) -> PathBuf {
    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "vault".into());
    let tmp_name = format!(".{file_name}.{}.tmp", Uuid::new_v4().simple());
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(tmp_name),
        _ => PathBuf::from(tmp_name),
    }
}

pub(crate) fn persist_rename(from: &Path, to: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        windows_replace(from, to)
    }
    #[cfg(not(windows))]
    {
        fs::rename(from, to)?;
        if let Some(parent) = to.parent() {
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    }
}

pub(crate) fn zeroize_bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        unsafe {
            std::ptr::write_volatile(byte, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

pub(crate) fn zeroize_key(key: &mut [u8; KEY_LEN]) {
    zeroize_bytes(key);
}

fn is_legacy_raw_key(bytes: &[u8]) -> bool {
    bytes.len() == KEY_LEN && !bytes.starts_with(ENVELOPE_MAGIC)
}

fn reject_key_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if is_symlink_or_reparse(&meta) => Err(ContainmentError::InvalidVaultKey(
            format!("refusing symlink vault key {}", path.display()),
        )),
        Ok(_) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err.into()),
    }
}

pub(crate) fn is_symlink_or_reparse(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        meta.file_type().is_symlink() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

#[cfg(any(test, not(windows)))]
fn deterministic_wrap_key() -> [u8; KEY_LEN] {
    let digest = Sha256::digest(KEY_ENTROPY);
    let mut key = [0u8; KEY_LEN];
    key.copy_from_slice(&digest);
    key
}

#[cfg(any(test, not(windows)))]
fn deterministic_nonce(master_key: &[u8; KEY_LEN], wrap_key: &[u8; KEY_LEN]) -> [u8; 12] {
    let mut hasher = Sha256::new();
    hasher.update(master_key);
    hasher.update(wrap_key);
    hasher.update(KEY_ENTROPY);
    let digest = hasher.finalize();
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&digest[..12]);
    nonce
}

#[cfg(windows)]
fn windows_replace(from: &Path, to: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    let from_wide: Vec<u16> = from
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let to_wide: Vec<u16> = to
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        MoveFileExW(
            PCWSTR(from_wide.as_ptr()),
            PCWSTR(to_wide.as_ptr()),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
        .map_err(|err| {
            ContainmentError::Platform(format!(
                "MoveFileExW({} -> {}): {err}",
                from.display(),
                to.display()
            ))
        })?;
    }
    Ok(())
}

#[cfg(windows)]
mod dpapi {
    use super::*;
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE,
        CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    const FLAGS: u32 = CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN;

    pub fn protect(key: &[u8; KEY_LEN]) -> Result<Vec<u8>> {
        crypt(key, true)
    }

    pub fn unprotect(payload: &[u8]) -> Result<[u8; KEY_LEN]> {
        let mut plaintext = crypt(payload, false)?;
        if plaintext.len() != KEY_LEN {
            zeroize_bytes(&mut plaintext);
            return Err(ContainmentError::InvalidVaultKey(
                "DPAPI vault key is not 32 bytes".into(),
            ));
        }
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(&plaintext);
        zeroize_bytes(&mut plaintext);
        Ok(key)
    }

    fn crypt(input: &[u8], protect: bool) -> Result<Vec<u8>> {
        let data_in = CRYPT_INTEGER_BLOB {
            cbData: input.len() as u32,
            pbData: input.as_ptr() as *mut u8,
        };
        let entropy = CRYPT_INTEGER_BLOB {
            cbData: KEY_ENTROPY.len() as u32,
            pbData: KEY_ENTROPY.as_ptr() as *mut u8,
        };
        let mut data_out = CRYPT_INTEGER_BLOB::default();
        unsafe {
            let result = if protect {
                CryptProtectData(
                    &data_in,
                    windows::core::PCWSTR::null(),
                    Some(&entropy),
                    None,
                    None,
                    FLAGS,
                    &mut data_out,
                )
            } else {
                CryptUnprotectData(
                    &data_in,
                    None,
                    Some(&entropy),
                    None,
                    None,
                    FLAGS,
                    &mut data_out,
                )
            };
            result.map_err(|err| {
                ContainmentError::Platform(format!(
                    "{}: {err}",
                    if protect {
                        "CryptProtectData"
                    } else {
                        "CryptUnprotectData"
                    }
                ))
            })?;
            if data_out.pbData.is_null() {
                return Err(ContainmentError::Platform(
                    "DPAPI returned a null buffer".into(),
                ));
            }
            let output =
                std::slice::from_raw_parts(data_out.pbData, data_out.cbData as usize).to_vec();
            let _ = LocalFree(HLOCAL(data_out.pbData as *mut _));
            Ok(output)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_root() -> PathBuf {
        std::env::temp_dir().join(format!("403-vault-key-{}", Uuid::new_v4().simple()))
    }

    #[test]
    fn envelope_roundtrip_and_magic() {
        let protector = DeterministicKeyProtector;
        let key = [0x5au8; KEY_LEN];
        let payload = protector.protect(&key).unwrap();
        let envelope = encode_envelope(protector.scheme(), &payload).unwrap();
        assert!(envelope.starts_with(ENVELOPE_MAGIC));
        assert_eq!(envelope[8], SCHEME_DETERMINISTIC);
        let (scheme, decoded) = decode_envelope(&envelope).unwrap();
        assert_eq!(scheme, SCHEME_DETERMINISTIC);
        assert_eq!(protector.unprotect(scheme, decoded).unwrap(), key);
    }

    #[test]
    fn envelope_rejects_tamper_truncation_and_bad_magic() {
        let protector = DeterministicKeyProtector;
        let key = [0x11u8; KEY_LEN];
        let payload = protector.protect(&key).unwrap();
        let mut envelope = encode_envelope(protector.scheme(), &payload).unwrap();

        assert!(decode_envelope(&envelope[..HEADER_LEN - 1]).is_err());
        assert!(decode_envelope(&envelope[..envelope.len() - 1]).is_err());

        let mut bad_magic = envelope.clone();
        bad_magic[0] ^= 0xff;
        assert!(decode_envelope(&bad_magic).is_err());

        envelope[HEADER_LEN + 1] ^= 0xff;
        let (scheme, decoded) = decode_envelope(&envelope).unwrap();
        assert!(protector.unprotect(scheme, decoded).is_err());
    }

    #[test]
    fn rejects_unknown_scheme_and_wrong_protector() {
        let protector = DeterministicKeyProtector;
        assert!(protector.unprotect(SCHEME_DPAPI, &[0u8; 16]).is_err());
        let mut envelope = encode_envelope(9, &[1, 2, 3, 4]).unwrap();
        let (scheme, payload) = decode_envelope(&envelope).unwrap();
        assert_eq!(scheme, 9);
        assert!(protector.unprotect(scheme, payload).is_err());
        envelope[8] = SCHEME_DPAPI;
        let (scheme, payload) = decode_envelope(&envelope).unwrap();
        assert!(protector.unprotect(scheme, payload).is_err());
    }

    #[test]
    fn creates_wrapped_key_and_reloads_same_bytes() {
        let root = temp_root();
        fs::create_dir_all(&root).unwrap();
        let protector = DeterministicKeyProtector;
        let first = load_or_create_key(&root, &protector).unwrap();
        let on_disk = fs::read(root.join(KEY_FILE)).unwrap();
        assert!(on_disk.starts_with(ENVELOPE_MAGIC));
        assert_ne!(on_disk.len(), KEY_LEN);
        let second = load_or_create_key(&root, &protector).unwrap();
        assert_eq!(first, second);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn migrates_legacy_raw_32_byte_key() {
        let root = temp_root();
        fs::create_dir_all(&root).unwrap();
        let legacy = [0x42u8; KEY_LEN];
        fs::write(root.join(KEY_FILE), legacy).unwrap();
        let protector = DeterministicKeyProtector;
        let loaded = load_or_create_key(&root, &protector).unwrap();
        assert_eq!(loaded, legacy);
        let on_disk = fs::read(root.join(KEY_FILE)).unwrap();
        assert!(on_disk.starts_with(ENVELOPE_MAGIC));
        assert_eq!(
            load_or_create_key(&root, &protector).unwrap(),
            legacy,
            "migrated envelope must unwrap to the original raw key"
        );
        let leftovers: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp"))
            .collect();
        assert!(leftovers.is_empty());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_dpapi_scheme_envelope_on_linux() {
        let root = temp_root();
        fs::create_dir_all(&root).unwrap();
        let envelope = encode_envelope(SCHEME_DPAPI, &[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        fs::write(root.join(KEY_FILE), envelope).unwrap();
        let err = load_or_create_key(&root, &DeterministicKeyProtector).unwrap_err();
        assert!(matches!(err, ContainmentError::InvalidVaultKey(_)));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_corrupt_wrapped_key_file() {
        let root = temp_root();
        fs::create_dir_all(&root).unwrap();
        let protector = DeterministicKeyProtector;
        let _ = load_or_create_key(&root, &protector).unwrap();
        let path = root.join(KEY_FILE);
        let mut bytes = fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        fs::write(&path, bytes).unwrap();
        assert!(load_or_create_key(&root, &protector).is_err());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn zeroize_clears_key_bytes() {
        let mut key = [0xa5u8; KEY_LEN];
        zeroize_key(&mut key);
        assert_eq!(key, [0u8; KEY_LEN]);
    }
}
