//! Integration coverage for wrapped vault keys and verified atomic restore.

use containment::{ContainmentError, QuarantineVault};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

fn temp_root(prefix: &str) -> PathBuf {
    std::env::temp_dir().join(format!("{prefix}-{}", Uuid::new_v4().simple()))
}

fn leftover_temps(dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(dir)
        .unwrap()
        .filter_map(|entry| entry.ok())
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .map(|name| name.to_string_lossy().contains(".tmp"))
                .unwrap_or(false)
        })
        .collect()
}

fn leftover_temps_named(dir: &Path, needle: &str) -> Vec<PathBuf> {
    leftover_temps(dir)
        .into_iter()
        .filter(|path| {
            path.file_name()
                .map(|name| name.to_string_lossy().contains(needle))
                .unwrap_or(false)
        })
        .collect()
}

#[test]
fn wrapped_key_survives_reopen_and_legacy_raw_key_migrates() {
    let root = temp_root("403-vault-key");
    let vault = QuarantineVault::open(&root).unwrap();
    let key_path = root.join("vault.key");
    let wrapped = fs::read(&key_path).unwrap();
    assert!(
        wrapped.starts_with(b"403VK1\0\0"),
        "vault.key must use the versioned envelope"
    );
    assert_ne!(wrapped.len(), 32);
    drop(vault);

    let reopened = QuarantineVault::open(&root).unwrap();
    assert_eq!(fs::read(&key_path).unwrap(), wrapped);
    drop(reopened);

    let legacy_root = temp_root("403-vault-legacy");
    fs::create_dir_all(&legacy_root).unwrap();
    fs::write(legacy_root.join("vault.key"), [0x3cu8; 32]).unwrap();
    let _migrated = QuarantineVault::open(&legacy_root).unwrap();
    let migrated = fs::read(legacy_root.join("vault.key")).unwrap();
    assert!(migrated.starts_with(b"403VK1\0\0"));
    assert!(leftover_temps(&legacy_root).is_empty());

    let _ = fs::remove_dir_all(root);
    let _ = fs::remove_dir_all(legacy_root);
}

#[test]
fn truncated_or_tampered_vault_key_is_rejected() {
    let root = temp_root("403-vault-tamper-key");
    let _vault = QuarantineVault::open(&root).unwrap();
    let key_path = root.join("vault.key");
    let wrapped = fs::read(&key_path).unwrap();

    fs::write(&key_path, &wrapped[..8]).unwrap();
    assert!(matches!(
        QuarantineVault::open(&root),
        Err(ContainmentError::InvalidVaultKey(_))
    ));

    let mut tampered = wrapped;
    let last = tampered.len() - 1;
    tampered[last] ^= 0x5a;
    fs::write(&key_path, tampered).unwrap();
    assert!(QuarantineVault::open(&root).is_err());

    let _ = fs::remove_dir_all(root);
}

#[test]
fn restore_sha256_mismatch_leaves_destination_untouched() {
    let root = temp_root("403-vault-hash");
    let mut vault = QuarantineVault::open(&root).unwrap();
    let source = temp_root("403-hash-src").with_extension("bin");
    fs::write(&source, b"restore-me").unwrap();
    let manifest = vault.quarantine_file("incident-hash", &source).unwrap();

    let manifest_path = root.join(format!("{}.json", manifest.vault_id));
    let raw = fs::read_to_string(&manifest_path).unwrap();
    let tampered = raw.replace(&manifest.sha256, &"00".repeat(32));
    assert_ne!(tampered, raw);
    fs::write(&manifest_path, tampered).unwrap();

    let err = vault.restore(&manifest.vault_id, false).unwrap_err();
    assert!(matches!(err, ContainmentError::IntegrityMismatch { .. }));
    assert!(!source.exists());
    assert!(root.join(format!("{}.bin", manifest.vault_id)).exists());
    assert!(!vault.load_manifest(&manifest.vault_id).unwrap().restored);

    let _ = fs::remove_dir_all(root);
}

#[test]
fn atomic_restore_happy_path_leaves_no_temp_files() {
    let root = temp_root("403-vault-atomic");
    let mut vault = QuarantineVault::open(&root).unwrap();
    let source = temp_root("403-atomic-src").with_extension("bin");
    fs::write(&source, b"atomic-bytes").unwrap();
    let manifest = vault.quarantine_file("incident-atomic", &source).unwrap();
    vault.restore(&manifest.vault_id, false).unwrap();
    assert_eq!(fs::read(&source).unwrap(), b"atomic-bytes");
    let needle = source.file_name().unwrap().to_string_lossy();
    assert!(leftover_temps_named(source.parent().unwrap(), &needle).is_empty());
    let _ = fs::remove_file(&source);
    let _ = fs::remove_dir_all(root);
}

#[cfg(unix)]
#[test]
fn restore_error_cleans_temp_and_keeps_vault_artifact() {
    let root = temp_root("403-vault-restore-fail");
    let mut vault = QuarantineVault::open(&root).unwrap();
    let source = temp_root("403-restore-fail-src").with_extension("bin");
    fs::write(&source, b"cleanup-bytes").unwrap();
    let manifest = vault.quarantine_file("incident-cleanup", &source).unwrap();

    // Root-proof unwritable destination (issue #50): the destination's parent
    // component is a regular file, so resolving/creating it fails with an Io
    // error for every user — a chmod 0o555 directory does not stop euid 0,
    // which bypasses directory write-permission checks.
    let parent = temp_root("403-restore-blocked");
    fs::create_dir_all(&parent).unwrap();
    let blocker = parent.join("blocker");
    fs::write(&blocker, b"not a directory").unwrap();
    let dest = blocker.join("out.bin");
    let manifest_path = root.join(format!("{}.json", manifest.vault_id));
    let raw = fs::read_to_string(&manifest_path).unwrap();
    let rewritten = raw.replace(&manifest.original_path, &dest.to_string_lossy());
    fs::write(&manifest_path, rewritten).unwrap();

    let err = vault.restore(&manifest.vault_id, true).unwrap_err();
    assert!(matches!(err, ContainmentError::Io(_)));
    assert!(!dest.exists());
    assert!(leftover_temps(&parent).is_empty());
    assert!(root.join(format!("{}.bin", manifest.vault_id)).exists());
    assert!(!vault.load_manifest(&manifest.vault_id).unwrap().restored);

    let _ = fs::remove_dir_all(parent);
    let _ = fs::remove_dir_all(root);
}

#[cfg(unix)]
#[test]
fn restore_rejects_symlink_target() {
    let root = temp_root("403-vault-symlink");
    let mut vault = QuarantineVault::open(&root).unwrap();
    let source = temp_root("403-symlink-src").with_extension("bin");
    fs::write(&source, b"symlink-bytes").unwrap();
    let manifest = vault.quarantine_file("incident-symlink", &source).unwrap();

    let victim = temp_root("403-symlink-victim").with_extension("bin");
    fs::write(&victim, b"protected").unwrap();
    std::os::unix::fs::symlink(&victim, &source).unwrap();

    let err = vault.restore(&manifest.vault_id, true).unwrap_err();
    assert!(matches!(err, ContainmentError::UnsafeRestoreTarget(_)));
    assert_eq!(fs::read(&victim).unwrap(), b"protected");
    assert!(root.join(format!("{}.bin", manifest.vault_id)).exists());

    let _ = fs::remove_file(&source);
    let _ = fs::remove_file(&victim);
    let _ = fs::remove_dir_all(root);
}
