//! AES-256-GCM quarantine vault with SHA-256 restore checks.

use crate::allowlist::enforce_file_allowlist;
use crate::error::{ContainmentError, Result};
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use chrono::{DateTime, Utc};
use common::QUARANTINE_VAULT_DIR;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use uuid::Uuid;

const KEY_FILE: &str = "vault.key";
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;

/// JSON metadata stored beside each encrypted payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultManifest {
    pub vault_id: String,
    pub incident_id: String,
    pub original_path: String,
    pub sha256: String,
    pub nonce: String,
    pub quarantined_at: String,
    pub restored: bool,
}

/// Offline quarantine vault rooted at a configurable directory.
#[derive(Debug)]
pub struct QuarantineVault {
    root: PathBuf,
    key: [u8; KEY_LEN],
}

impl QuarantineVault {
    /// Opens or creates a vault at `root`.
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        fs::create_dir_all(&root)?;
        enforce_system_only_dacl(&root)?;
        let key = load_or_create_key(&root)?;
        Ok(Self { root, key })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Encrypt `original_path` into the vault and remove the plaintext file.
    pub fn quarantine_file(
        &mut self,
        incident_id: &str,
        original_path: impl AsRef<Path>,
    ) -> Result<VaultManifest> {
        let original_path = original_path.as_ref();
        let original_display = original_path.to_string_lossy().to_string();
        reject_traversal(&original_display)?;
        enforce_file_allowlist(&original_display)?;
        if path_is_inside(&self.root, original_path) {
            return Err(ContainmentError::PathTraversal(original_display));
        }
        if !original_path.is_file() {
            return Err(ContainmentError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("quarantine source missing: {original_display}"),
            )));
        }

        let plaintext = fs::read(original_path)?;
        let sha256 = sha256_hex(&plaintext);
        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let ciphertext = encrypt(&self.key, &nonce_bytes, &plaintext)?;

        let vault_id = Uuid::new_v4().simple().to_string();
        let payload_path = self.payload_path(&vault_id)?;
        let manifest_path = self.manifest_path(&vault_id)?;
        fs::write(&payload_path, ciphertext)?;
        enforce_system_only_dacl(&payload_path)?;

        let manifest = VaultManifest {
            vault_id: vault_id.clone(),
            incident_id: incident_id.to_string(),
            original_path: original_display,
            sha256,
            nonce: to_hex(&nonce_bytes),
            quarantined_at: Utc::now().to_rfc3339(),
            restored: false,
        };
        write_manifest(&manifest_path, &manifest)?;
        enforce_system_only_dacl(&manifest_path)?;
        fs::remove_file(original_path)?;
        Ok(manifest)
    }

    /// 1-click restore. Refuses path traversal, tampering, and overwrite unless allowed.
    pub fn restore(&mut self, vault_id: &str, allow_overwrite: bool) -> Result<VaultManifest> {
        validate_vault_id(vault_id)?;
        let manifest_path = self.manifest_path(vault_id)?;
        let mut manifest = read_manifest(&manifest_path)?;
        if manifest.restored {
            return Err(ContainmentError::AlreadyRestored(vault_id.to_string()));
        }
        reject_traversal(&manifest.original_path)?;
        enforce_file_allowlist(&manifest.original_path)?;

        let dest = PathBuf::from(&manifest.original_path);
        if dest.exists() && !allow_overwrite {
            return Err(ContainmentError::DestinationExists(
                manifest.original_path.clone(),
            ));
        }

        let payload = fs::read(self.payload_path(vault_id)?)?;
        let nonce_bytes = from_hex(&manifest.nonce)?;
        if nonce_bytes.len() != NONCE_LEN {
            return Err(ContainmentError::Crypto("nonce must be 12 bytes".into()));
        }
        let mut nonce_arr = [0u8; NONCE_LEN];
        nonce_arr.copy_from_slice(&nonce_bytes);
        let plaintext = decrypt(&self.key, &nonce_arr, &payload)?;
        let actual = sha256_hex(&plaintext);
        if actual != manifest.sha256 {
            return Err(ContainmentError::IntegrityMismatch {
                expected: manifest.sha256.clone(),
                actual,
            });
        }

        if let Some(parent) = dest.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(&dest, plaintext)?;
        manifest.restored = true;
        write_manifest(&manifest_path, &manifest)?;
        Ok(manifest)
    }

    pub fn load_manifest(&self, vault_id: &str) -> Result<VaultManifest> {
        validate_vault_id(vault_id)?;
        read_manifest(&self.manifest_path(vault_id)?)
    }

    pub fn payload_bytes(&self, vault_id: &str) -> Result<Vec<u8>> {
        validate_vault_id(vault_id)?;
        Ok(fs::read(self.payload_path(vault_id)?)?)
    }

    pub fn overwrite_payload(&self, vault_id: &str, bytes: &[u8]) -> Result<()> {
        validate_vault_id(vault_id)?;
        fs::write(self.payload_path(vault_id)?, bytes)?;
        Ok(())
    }

    fn payload_path(&self, vault_id: &str) -> Result<PathBuf> {
        validate_vault_id(vault_id)?;
        Ok(self.root.join(format!("{vault_id}.bin")))
    }

    fn manifest_path(&self, vault_id: &str) -> Result<PathBuf> {
        validate_vault_id(vault_id)?;
        Ok(self.root.join(format!("{vault_id}.json")))
    }
}

/// Production default vault root. Linux tests should pass a temp directory.
pub fn default_vault_root() -> PathBuf {
    #[cfg(windows)]
    {
        PathBuf::from(QUARANTINE_VAULT_DIR)
    }
    #[cfg(not(windows))]
    {
        let _ = QUARANTINE_VAULT_DIR;
        std::env::temp_dir().join("403").join("Vault")
    }
}

fn load_or_create_key(root: &Path) -> Result<[u8; KEY_LEN]> {
    let path = root.join(KEY_FILE);
    if path.exists() {
        let mut key = [0u8; KEY_LEN];
        let mut file = File::open(&path)?;
        file.read_exact(&mut key)?;
        return Ok(key);
    }
    let mut key = [0u8; KEY_LEN];
    rand::rngs::OsRng.fill_bytes(&mut key);
    {
        let mut file = File::create(&path)?;
        file.write_all(&key)?;
        file.sync_all()?;
    }
    enforce_system_only_dacl(&path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(key)
}

fn encrypt(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|err| ContainmentError::Crypto(format!("AES-256-GCM key: {err}")))?;
    cipher
        .encrypt(Nonce::from_slice(nonce), plaintext)
        .map_err(|_| ContainmentError::Crypto("AES-256-GCM encrypt failed".into()))
}

fn decrypt(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|err| ContainmentError::Crypto(format!("AES-256-GCM key: {err}")))?;
    cipher
        .decrypt(Nonce::from_slice(nonce), ciphertext)
        .map_err(|_| ContainmentError::TamperedPayload)
}

fn write_manifest(path: &Path, manifest: &VaultManifest) -> Result<()> {
    let json = serde_json::to_vec_pretty(manifest)
        .map_err(|err| ContainmentError::Crypto(format!("manifest encode: {err}")))?;
    fs::write(path, json)?;
    Ok(())
}

fn read_manifest(path: &Path) -> Result<VaultManifest> {
    let raw = fs::read(path)?;
    serde_json::from_slice(&raw)
        .map_err(|err| ContainmentError::Crypto(format!("manifest decode: {err}")))
}

fn sha256_hex(bytes: &[u8]) -> String {
    to_hex(&Sha256::digest(bytes))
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

fn from_hex(input: &str) -> Result<Vec<u8>> {
    if !input.len().is_multiple_of(2) {
        return Err(ContainmentError::Crypto("hex length must be even".into()));
    }
    let mut out = Vec::with_capacity(input.len() / 2);
    let bytes = input.as_bytes();
    for chunk in bytes.chunks(2) {
        let hi = hex_value(chunk[0])?;
        let lo = hex_value(chunk[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_value(byte: u8) -> Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(ContainmentError::Crypto("invalid hex digit".into())),
    }
}

fn validate_vault_id(vault_id: &str) -> Result<()> {
    if vault_id.is_empty()
        || !vault_id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(ContainmentError::PathTraversal(vault_id.to_string()));
    }
    Ok(())
}

fn reject_traversal(path: &str) -> Result<()> {
    if path.trim().is_empty() || path.contains('\0') {
        return Err(ContainmentError::PathTraversal(path.to_string()));
    }
    let parsed = Path::new(path);
    for component in parsed.components() {
        if matches!(component, Component::ParentDir) {
            return Err(ContainmentError::PathTraversal(path.to_string()));
        }
    }
    if path.split(['/', '\\']).any(|part| part == "..") {
        return Err(ContainmentError::PathTraversal(path.to_string()));
    }
    Ok(())
}

fn path_is_inside(root: &Path, candidate: &Path) -> bool {
    let root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let candidate = fs::canonicalize(candidate).unwrap_or_else(|_| candidate.to_path_buf());
    candidate.starts_with(&root)
}

fn enforce_system_only_dacl(path: &Path) -> Result<()> {
    #[cfg(windows)]
    {
        windows_dacl::apply_system_only_dacl(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        Ok(())
    }
}

#[cfg(windows)]
mod windows_dacl {
    use super::*;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{LocalFree, BOOL, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW,
        SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows::Win32::Security::{
        GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, OBJECT_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };

    pub fn apply_system_only_dacl(path: &Path) -> Result<()> {
        // SYSTEM-only, protected DACL. Requires a Windows 10/11 test machine.
        let sddl: Vec<u16> = "D:P(A;;FA;;;SY)\0".encode_utf16().collect();
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(sddl.as_ptr()),
                SDDL_REVISION_1,
                &mut descriptor,
                None,
            )
            .map_err(|err| ContainmentError::Platform(format!("SDDL convert: {err}")))?;

            let mut present = BOOL::default();
            let mut defaulted = BOOL::default();
            let mut dacl: *mut ACL = std::ptr::null_mut();
            GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted)
                .map_err(|err| {
                    ContainmentError::Platform(format!("GetSecurityDescriptorDacl: {err}"))
                })?;

            let wide: Vec<u16> = path
                .as_os_str()
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let status = SetNamedSecurityInfoW(
                PCWSTR(wide.as_ptr()),
                SE_FILE_OBJECT,
                OBJECT_SECURITY_INFORMATION(
                    DACL_SECURITY_INFORMATION.0 | PROTECTED_DACL_SECURITY_INFORMATION.0,
                ),
                None,
                None,
                Some(dacl as *const ACL),
                None,
            );
            let _ = LocalFree(HLOCAL(descriptor.0));
            if status.is_err() {
                return Err(ContainmentError::Platform(format!(
                    "SetNamedSecurityInfoW({}): {status:?}",
                    path.display()
                )));
            }
        }
        Ok(())
    }
}

/// Helper so tests can stamp a deterministic quarantine time if needed.
pub fn parse_quarantined_at(value: &str) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|err| ContainmentError::Crypto(format!("quarantined_at: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_vault() -> (PathBuf, QuarantineVault) {
        let root = std::env::temp_dir().join(format!("403-vault-{}", Uuid::new_v4().simple()));
        let vault = QuarantineVault::open(&root).unwrap();
        (root, vault)
    }

    #[test]
    fn quarantine_restore_roundtrip_and_tamper_detection() {
        let (root, mut vault) = temp_vault();
        let source = root
            .parent()
            .unwrap()
            .join(format!("403-src-{}.bin", Uuid::new_v4().simple()));
        fs::write(&source, b"malware-bytes").unwrap();

        let manifest = vault
            .quarantine_file("incident-1", &source)
            .expect("quarantine");
        assert!(!source.exists());
        assert_eq!(manifest.incident_id, "incident-1");
        assert_eq!(manifest.sha256, sha256_hex(b"malware-bytes"));
        assert!(!manifest.restored);
        assert_eq!(from_hex(&manifest.nonce).unwrap().len(), 12);

        let restored = vault.restore(&manifest.vault_id, false).unwrap();
        assert!(restored.restored);
        assert_eq!(fs::read(&source).unwrap(), b"malware-bytes");

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_file(&source);
    }

    #[test]
    fn restore_refuses_overwrite_and_path_traversal() {
        let (root, mut vault) = temp_vault();
        let source = root
            .parent()
            .unwrap()
            .join(format!("403-src-{}.bin", Uuid::new_v4().simple()));
        fs::write(&source, b"payload").unwrap();
        let manifest = vault.quarantine_file("incident-2", &source).unwrap();
        fs::write(&source, b"existing").unwrap();
        assert!(matches!(
            vault.restore(&manifest.vault_id, false),
            Err(ContainmentError::DestinationExists(_))
        ));
        vault.restore(&manifest.vault_id, true).unwrap();
        assert_eq!(fs::read(&source).unwrap(), b"payload");

        assert!(vault.restore("../vault", false).is_err());
        assert!(reject_traversal(r"C:\Users\Public\..\Windows\lsass.exe").is_err());

        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_file(&source);
    }

    #[test]
    fn tampered_ciphertext_fails_authentication() {
        let (root, mut vault) = temp_vault();
        let source = root
            .parent()
            .unwrap()
            .join(format!("403-src-{}.bin", Uuid::new_v4().simple()));
        fs::write(&source, b"secret").unwrap();
        let manifest = vault.quarantine_file("incident-3", &source).unwrap();
        let mut payload = vault.payload_bytes(&manifest.vault_id).unwrap();
        payload[0] ^= 0xff;
        vault
            .overwrite_payload(&manifest.vault_id, &payload)
            .unwrap();
        assert!(matches!(
            vault.restore(&manifest.vault_id, false),
            Err(ContainmentError::TamperedPayload)
        ));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn refuses_quarantine_of_protected_os_binary() {
        let (root, mut vault) = temp_vault();
        let fake = root.parent().unwrap().join("lsass.exe");
        fs::write(&fake, b"not-really-lsass").unwrap();
        assert!(vault.quarantine_file("incident-4", &fake).is_err());
        let _ = fs::remove_file(&fake);
        let _ = fs::remove_dir_all(&root);
    }
}
