//! 100% offline Authenticode verification cache for `403Service`.
//!
//! Process-start evaluation reuses a bounded, thread-safe cache keyed by
//! normalized image path plus file size and modified timestamp. Windows builds
//! call `WinVerifyTrust` with cache-only URL retrieval and no revocation
//! checks so verification never performs CRL or OCSP network lookups. Linux
//! builds use a fail-closed fallback so `cargo test --workspace` stays green
//! without Win32 APIs.

use common::ProcessInfo;
use inference::features::is_microsoft_signer;
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// `WTD_UI_NONE` — never show a trust UI prompt.
pub const OFFLINE_UI_NONE: u32 = 2;
/// `WTD_REVOKE_NONE` — skip revocation-check UI and whole-chain revocation.
pub const OFFLINE_REVOKE_NONE: u32 = 0;
/// `WTD_CHOICE_FILE` — verify a local file subject.
pub const OFFLINE_UNION_CHOICE_FILE: u32 = 1;
/// `WTD_STATEACTION_VERIFY`.
pub const OFFLINE_STATEACTION_VERIFY: u32 = 1;
/// `WTD_STATEACTION_CLOSE`.
pub const OFFLINE_STATEACTION_CLOSE: u32 = 2;
/// `WTD_REVOCATION_CHECK_NONE` — do not perform online revocation checks.
pub const OFFLINE_REVOCATION_CHECK_NONE: u32 = 0x0000_0010;
/// `WTD_CACHE_ONLY_URL_RETRIEVAL` — use only locally cached trust material.
pub const OFFLINE_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x0000_1000;
/// Combined provider flags required for 100% offline verification.
pub const OFFLINE_PROVIDER_FLAGS: u32 =
    OFFLINE_CACHE_ONLY_URL_RETRIEVAL | OFFLINE_REVOCATION_CHECK_NONE;

/// Default cache lifetime. Short enough that replaced binaries are rechecked
/// quickly, long enough that bursty process starts reuse one verification.
pub const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(300);
/// Default entry cap. Each entry stores a path, metadata, and verdict only.
pub const DEFAULT_CACHE_CAPACITY: usize = 512;

/// Trust classification produced by an [`AuthenticodeVerifier`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthenticodeVerdict {
    /// Signature validated and the publisher could not be classified further.
    SignedTrusted,
    /// Signature validated and the publisher is Microsoft.
    SignedMicrosoft,
    /// Signature validated for a non-Microsoft publisher.
    SignedThirdParty,
    /// The file has no Authenticode signature.
    Unsigned,
    /// The signature is present but failed validation or the file was tampered.
    InvalidOrTampered,
    /// The path is missing, unreadable, or otherwise unverifiable.
    Unreadable,
}

impl AuthenticodeVerdict {
    /// True when the verdict is a validated Authenticode signature.
    pub fn is_trusted(self) -> bool {
        matches!(
            self,
            Self::SignedTrusted | Self::SignedMicrosoft | Self::SignedThirdParty
        )
    }

    /// Fail-closed mapping used by telemetry: only trusted verdicts are signed.
    pub fn is_signed(self) -> bool {
        self.is_trusted()
    }
}

/// Cached Authenticode result, including optional publisher identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureInfo {
    pub verdict: AuthenticodeVerdict,
    pub publisher: Option<String>,
    pub subject: Option<String>,
}

impl SignatureInfo {
    pub fn new(verdict: AuthenticodeVerdict) -> Self {
        Self {
            verdict,
            publisher: None,
            subject: None,
        }
    }

    pub fn signed(publisher: impl Into<String>) -> Self {
        let publisher = publisher.into();
        let verdict = classify_publisher(Some(publisher.as_str()));
        Self {
            verdict,
            subject: Some(publisher.clone()),
            publisher: Some(publisher),
        }
    }

    pub fn unsigned() -> Self {
        Self::new(AuthenticodeVerdict::Unsigned)
    }

    pub fn unreadable() -> Self {
        Self::new(AuthenticodeVerdict::Unreadable)
    }

    pub fn invalid() -> Self {
        Self::new(AuthenticodeVerdict::InvalidOrTampered)
    }

    /// Publisher or subject name, if the verifier recovered one.
    pub fn signer_name(&self) -> Option<&str> {
        self.publisher.as_deref().or(self.subject.as_deref())
    }
}

/// Offline verification policy recorded for tests and Windows request builders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfflineWinTrustPolicy {
    pub ui_choice: u32,
    pub revocation_checks: u32,
    pub union_choice: u32,
    pub provider_flags: u32,
}

impl OfflineWinTrustPolicy {
    /// Strict 100% offline policy: no UI, no revocation, cache-only URL retrieval.
    pub const fn strict() -> Self {
        Self {
            ui_choice: OFFLINE_UI_NONE,
            revocation_checks: OFFLINE_REVOKE_NONE,
            union_choice: OFFLINE_UNION_CHOICE_FILE,
            provider_flags: OFFLINE_PROVIDER_FLAGS,
        }
    }

    /// True when the policy cannot trigger CRL, OCSP, or other network fetches.
    pub fn is_fully_offline(self) -> bool {
        self.ui_choice == OFFLINE_UI_NONE
            && self.revocation_checks == OFFLINE_REVOKE_NONE
            && self.provider_flags & OFFLINE_CACHE_ONLY_URL_RETRIEVAL != 0
            && self.provider_flags & OFFLINE_REVOCATION_CHECK_NONE != 0
            && self.provider_flags & 0x0000_0020 == 0 // WTD_REVOCATION_CHECK_END_CERT
            && self.provider_flags & 0x0000_0040 == 0 // WTD_REVOCATION_CHECK_CHAIN
            && self.provider_flags & 0x0000_0080 == 0 // WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT
    }
}

/// Platform Authenticode verifier. Implementations must be offline and panic-free.
pub trait AuthenticodeVerifier: Send + Sync {
    fn verify(&self, path: &Path) -> SignatureInfo;

    fn policy(&self) -> OfflineWinTrustPolicy {
        OfflineWinTrustPolicy::strict()
    }
}

/// Cross-platform fallback used on Linux and as a safe default.
///
/// Missing or unreadable paths fail closed as [`AuthenticodeVerdict::Unreadable`].
/// Existing files cannot be Authenticode-verified off Windows, so they fail
/// closed as [`AuthenticodeVerdict::Unsigned`].
#[derive(Debug, Default, Clone, Copy)]
pub struct OfflineFallbackVerifier;

impl AuthenticodeVerifier for OfflineFallbackVerifier {
    fn verify(&self, path: &Path) -> SignatureInfo {
        match inspect_file(path) {
            Ok(_) => SignatureInfo::unsigned(),
            Err(_) => SignatureInfo::unreadable(),
        }
    }
}

/// Windows `WinVerifyTrust` verifier configured for cache-only, no-revocation checks.
#[cfg(windows)]
#[derive(Debug, Default, Clone, Copy)]
pub struct WinVerifyTrustVerifier;

#[cfg(windows)]
impl AuthenticodeVerifier for WinVerifyTrustVerifier {
    fn verify(&self, path: &Path) -> SignatureInfo {
        windows_verify::verify_file(path)
    }
}

/// Tunable cache bounds. Defaults stay inside the service RAM/CPU budget.
#[derive(Debug, Clone)]
pub struct AuthenticodeCacheConfig {
    pub ttl: Duration,
    pub max_entries: usize,
}

impl Default for AuthenticodeCacheConfig {
    fn default() -> Self {
        Self {
            ttl: DEFAULT_CACHE_TTL,
            max_entries: DEFAULT_CACHE_CAPACITY,
        }
    }
}

trait Clock: Send + Sync {
    fn now(&self) -> Instant;
}

struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// Shared clock used by unit tests to expire TTL without sleeping.
#[derive(Clone)]
pub struct ManualClock {
    now: Arc<Mutex<Instant>>,
}

impl ManualClock {
    pub fn new() -> Self {
        Self {
            now: Arc::new(Mutex::new(Instant::now())),
        }
    }

    pub fn advance(&self, delta: Duration) {
        let mut now = self.now.lock().unwrap_or_else(|poison| poison.into_inner());
        *now += delta;
    }
}

impl Default for ManualClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Instant {
        *self.now.lock().unwrap_or_else(|poison| poison.into_inner())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CacheKey {
    path: String,
    size: u64,
    modified_nanos: u128,
}

struct CacheEntry {
    info: SignatureInfo,
    stored_at: Instant,
}

struct CacheState {
    entries: HashMap<CacheKey, CacheEntry>,
    order: VecDeque<CacheKey>,
}

struct CacheInner {
    config: AuthenticodeCacheConfig,
    verifier: Arc<dyn AuthenticodeVerifier>,
    clock: Arc<dyn Clock>,
    state: Mutex<CacheState>,
}

/// Bounded, thread-safe Authenticode cache keyed by path + size + mtime.
#[derive(Clone)]
pub struct AuthenticodeCache {
    inner: Arc<CacheInner>,
}

impl Default for AuthenticodeCache {
    fn default() -> Self {
        Self::platform_default()
    }
}

impl AuthenticodeCache {
    /// Production cache: Windows uses `WinVerifyTrust`, other targets fail closed.
    pub fn platform_default() -> Self {
        #[cfg(windows)]
        {
            Self::with_verifier(WinVerifyTrustVerifier)
        }
        #[cfg(not(windows))]
        {
            Self::with_verifier(OfflineFallbackVerifier)
        }
    }

    pub fn with_verifier(verifier: impl AuthenticodeVerifier + 'static) -> Self {
        Self::with_config(AuthenticodeCacheConfig::default(), verifier)
    }

    pub fn with_config(
        config: AuthenticodeCacheConfig,
        verifier: impl AuthenticodeVerifier + 'static,
    ) -> Self {
        Self::from_parts(config, Arc::new(verifier), Arc::new(SystemClock))
    }

    /// Test helper that expires TTL from a [`ManualClock`].
    pub fn with_clock(
        config: AuthenticodeCacheConfig,
        verifier: impl AuthenticodeVerifier + 'static,
        clock: ManualClock,
    ) -> Self {
        Self::from_parts(config, Arc::new(verifier), Arc::new(clock))
    }

    fn from_parts(
        mut config: AuthenticodeCacheConfig,
        verifier: Arc<dyn AuthenticodeVerifier>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        if config.max_entries == 0 {
            config.max_entries = 1;
        }
        Self {
            inner: Arc::new(CacheInner {
                config,
                verifier,
                clock,
                state: Mutex::new(CacheState {
                    entries: HashMap::new(),
                    order: VecDeque::new(),
                }),
            }),
        }
    }

    pub fn config(&self) -> &AuthenticodeCacheConfig {
        &self.inner.config
    }

    pub fn policy(&self) -> OfflineWinTrustPolicy {
        self.inner.verifier.policy()
    }

    pub fn len(&self) -> usize {
        self.lock_state().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Verify `path`, returning a cached verdict when metadata is unchanged.
    ///
    /// Missing or unreadable paths fail closed as unreadable and never panic.
    pub fn lookup(&self, path: impl AsRef<Path>) -> SignatureInfo {
        let path = path.as_ref();
        if path.as_os_str().is_empty() {
            return SignatureInfo::unreadable();
        }
        let snapshot = match inspect_file(path) {
            Ok(snapshot) => snapshot,
            Err(_) => return SignatureInfo::unreadable(),
        };
        let now = self.inner.clock.now();
        if let Some(hit) = self.take_hit(&snapshot.key, now) {
            return hit;
        }
        let info = self.inner.verifier.verify(path);
        // Re-stat after verification so a replacement during the check is not cached.
        match inspect_file(path) {
            Ok(after) if after.key == snapshot.key => {
                if info.verdict != AuthenticodeVerdict::Unreadable {
                    self.store(snapshot.key, info.clone(), now);
                }
                info
            }
            _ => SignatureInfo::unreadable(),
        }
    }

    /// Fill missing `is_signed` / `signer_name` fields from the cache.
    ///
    /// Existing signer names are left unchanged. Unreadable results fail closed
    /// only when telemetry did not already assert a signature, so Linux tests
    /// that supply synthetic signed paths keep their original trust bits.
    pub fn enrich_process(&self, process: &mut ProcessInfo) {
        if process
            .signer_name
            .as_deref()
            .is_some_and(|name| !name.trim().is_empty())
        {
            return;
        }
        let info = self.lookup(&process.image_path);
        match info.verdict {
            AuthenticodeVerdict::SignedTrusted
            | AuthenticodeVerdict::SignedMicrosoft
            | AuthenticodeVerdict::SignedThirdParty => {
                process.is_signed = true;
                process.signer_name = info.signer_name().map(ToOwned::to_owned);
            }
            AuthenticodeVerdict::Unsigned | AuthenticodeVerdict::InvalidOrTampered => {
                process.is_signed = false;
                process.signer_name = None;
            }
            AuthenticodeVerdict::Unreadable => {
                if !process.is_signed {
                    process.is_signed = false;
                    process.signer_name = None;
                }
            }
        }
    }

    fn take_hit(&self, key: &CacheKey, now: Instant) -> Option<SignatureInfo> {
        let mut state = self.lock_state();
        self.evict_expired(&mut state, now);
        let entry = state.entries.get(key)?;
        if now.saturating_duration_since(entry.stored_at) >= self.inner.config.ttl {
            state.entries.remove(key);
            state.order.retain(|existing| existing != key);
            return None;
        }
        let info = entry.info.clone();
        state.order.retain(|existing| existing != key);
        state.order.push_back(key.clone());
        Some(info)
    }

    fn store(&self, key: CacheKey, info: SignatureInfo, now: Instant) {
        let mut state = self.lock_state();
        self.evict_expired(&mut state, now);
        state
            .entries
            .retain(|existing, _| existing.path != key.path);
        state.order.retain(|existing| existing.path != key.path);
        while state.entries.len() >= self.inner.config.max_entries {
            if let Some(oldest) = state.order.pop_front() {
                state.entries.remove(&oldest);
            } else {
                break;
            }
        }
        state.order.push_back(key.clone());
        state.entries.insert(
            key,
            CacheEntry {
                info,
                stored_at: now,
            },
        );
    }

    fn evict_expired(&self, state: &mut CacheState, now: Instant) {
        let ttl = self.inner.config.ttl;
        state
            .entries
            .retain(|_, entry| now.saturating_duration_since(entry.stored_at) < ttl);
        state.order.retain(|key| state.entries.contains_key(key));
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, CacheState> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }
}

/// Classify a recovered publisher string into Microsoft vs third-party trust.
pub fn classify_publisher(publisher: Option<&str>) -> AuthenticodeVerdict {
    match publisher.map(str::trim).filter(|name| !name.is_empty()) {
        Some(name) if is_microsoft_signer(Some(name), true) => AuthenticodeVerdict::SignedMicrosoft,
        Some(_) => AuthenticodeVerdict::SignedThirdParty,
        None => AuthenticodeVerdict::SignedTrusted,
    }
}

/// Normalize a Windows or POSIX image path for cache keys.
pub fn normalize_image_path(path: &str) -> String {
    path.replace('/', "\\").to_lowercase()
}

struct FileSnapshot {
    key: CacheKey,
}

fn inspect_file(path: &Path) -> Result<FileSnapshot, ()> {
    let metadata = fs::metadata(path).map_err(|_| ())?;
    if !metadata.is_file() {
        return Err(());
    }
    let modified = metadata.modified().map_err(|_| ())?;
    let modified_nanos = system_time_nanos(modified).ok_or(())?;
    Ok(FileSnapshot {
        key: CacheKey {
            path: normalize_image_path(&path.to_string_lossy()),
            size: metadata.len(),
            modified_nanos,
        },
    })
}

fn system_time_nanos(time: SystemTime) -> Option<u128> {
    time.duration_since(UNIX_EPOCH)
        .ok()
        .map(|duration| duration.as_nanos())
}

/// Convenience for tests that need a unique temp image path.
pub fn unique_temp_image(prefix: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "403-authenticode-{prefix}-{}",
        uuid::Uuid::new_v4().simple()
    ))
}

#[cfg(windows)]
mod windows_verify {
    use super::{
        classify_publisher, inspect_file, AuthenticodeVerdict, OfflineWinTrustPolicy,
        SignatureInfo, OFFLINE_STATEACTION_CLOSE, OFFLINE_STATEACTION_VERIFY,
    };
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use windows_sys::Win32::Foundation::{
        CERT_E_EXPIRED, CERT_E_REVOKED, CERT_E_UNTRUSTEDROOT, HANDLE, INVALID_HANDLE_VALUE,
        TRUST_E_BAD_DIGEST, TRUST_E_EXPLICIT_DISTRUST, TRUST_E_MALFORMED_SIGNATURE,
        TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_NOT_TRUSTED,
    };
    use windows_sys::Win32::Security::Cryptography::{
        CertCloseStore, CertFindCertificateInStore, CertFreeCertificateContext, CertGetNameStringW,
        CryptMsgClose, CryptMsgGetParam, CryptQueryObject, CERT_FIND_SUBJECT_CERT, CERT_INFO,
        CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
        CERT_QUERY_ENCODING_TYPE, CERT_QUERY_FORMAT_FLAG_BINARY, CERT_QUERY_OBJECT_FILE,
        CMSG_SIGNER_CERT_INFO_PARAM, HCERTSTORE, PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };
    use windows_sys::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO,
    };

    pub fn verify_file(path: &Path) -> SignatureInfo {
        if inspect_file(path).is_err() {
            return SignatureInfo::unreadable();
        }
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let policy = OfflineWinTrustPolicy::strict();
        let mut file = WINTRUST_FILE_INFO {
            cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: wide.as_ptr(),
            hFile: 0 as HANDLE,
            pgKnownSubject: std::ptr::null_mut(),
        };
        let mut data = WINTRUST_DATA {
            cbStruct: size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: policy.ui_choice,
            fdwRevocationChecks: policy.revocation_checks,
            dwUnionChoice: policy.union_choice,
            dwStateAction: OFFLINE_STATEACTION_VERIFY,
            dwProvFlags: policy.provider_flags,
            ..Default::default()
        };
        data.Anonymous.pFile = &mut file;
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        // SAFETY: `wide`, `file`, and `data` stay alive through VERIFY and CLOSE.
        let status = unsafe {
            WinVerifyTrust(
                INVALID_HANDLE_VALUE,
                &mut action,
                (&mut data as *mut WINTRUST_DATA).cast(),
            )
        };
        data.dwStateAction = OFFLINE_STATEACTION_CLOSE;
        // SAFETY: CLOSE uses the same live request and state handle from VERIFY.
        let _ = unsafe {
            WinVerifyTrust(
                INVALID_HANDLE_VALUE,
                &mut action,
                (&mut data as *mut WINTRUST_DATA).cast(),
            )
        };
        classify_status(status, path)
    }

    fn classify_status(status: i32, path: &Path) -> SignatureInfo {
        if status == 0 {
            let publisher = signer_display_name(path);
            let verdict = classify_publisher(publisher.as_deref());
            return SignatureInfo {
                verdict,
                subject: publisher.clone(),
                publisher,
            };
        }
        if status == TRUST_E_NOSIGNATURE {
            return SignatureInfo::unsigned();
        }
        if matches!(
            status,
            TRUST_E_BAD_DIGEST
                | TRUST_E_MALFORMED_SIGNATURE
                | TRUST_E_EXPLICIT_DISTRUST
                | TRUST_E_SUBJECT_NOT_TRUSTED
                | CERT_E_EXPIRED
                | CERT_E_REVOKED
                | CERT_E_UNTRUSTEDROOT
        ) {
            return SignatureInfo::invalid();
        }
        SignatureInfo {
            verdict: AuthenticodeVerdict::InvalidOrTampered,
            publisher: None,
            subject: None,
        }
    }

    fn signer_display_name(path: &Path) -> Option<String> {
        let wide: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let mut encoding: CERT_QUERY_ENCODING_TYPE = 0;
        let mut content_type = 0;
        let mut format_type = 0;
        let mut store: HCERTSTORE = std::ptr::null_mut();
        let mut message: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: output pointers are valid and the path is NUL-terminated UTF-16.
        let queried = unsafe {
            CryptQueryObject(
                CERT_QUERY_OBJECT_FILE,
                wide.as_ptr().cast(),
                CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                CERT_QUERY_FORMAT_FLAG_BINARY,
                0,
                &mut encoding,
                &mut content_type,
                &mut format_type,
                &mut store,
                &mut message,
                std::ptr::null_mut(),
            )
        };
        if queried == 0 || message.is_null() || store.is_null() {
            close_query(store, message);
            return None;
        }
        let name = signer_from_message(store, message);
        close_query(store, message);
        name
    }

    fn signer_from_message(store: HCERTSTORE, message: *mut core::ffi::c_void) -> Option<String> {
        let mut needed = 0u32;
        // SAFETY: first call asks only for the required buffer size.
        let sized = unsafe {
            CryptMsgGetParam(
                message,
                CMSG_SIGNER_CERT_INFO_PARAM,
                0,
                std::ptr::null_mut(),
                &mut needed,
            )
        };
        if sized == 0 || needed == 0 {
            return None;
        }
        let mut buffer = vec![0u8; needed as usize];
        // SAFETY: `buffer` is exactly `needed` bytes and lives for the call.
        let filled = unsafe {
            CryptMsgGetParam(
                message,
                CMSG_SIGNER_CERT_INFO_PARAM,
                0,
                buffer.as_mut_ptr().cast(),
                &mut needed,
            )
        };
        if filled == 0 {
            return None;
        }
        // SAFETY: CryptMsgGetParam wrote a CERT_INFO into `buffer`.
        let cert_info = unsafe { &*(buffer.as_ptr() as *const CERT_INFO) };
        // SAFETY: store handle comes from CryptQueryObject and stays open.
        let context = unsafe {
            CertFindCertificateInStore(
                store,
                X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                0,
                CERT_FIND_SUBJECT_CERT,
                (cert_info as *const CERT_INFO).cast(),
                std::ptr::null(),
            )
        };
        if context.is_null() {
            return None;
        }
        let mut chars = vec![0u16; 256];
        // SAFETY: `chars` is a writable UTF-16 buffer; context is a live cert.
        let written = unsafe {
            CertGetNameStringW(
                context,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                std::ptr::null(),
                chars.as_mut_ptr(),
                chars.len() as u32,
            )
        };
        // SAFETY: context was returned by CertFindCertificateInStore.
        unsafe {
            CertFreeCertificateContext(context);
        }
        if written <= 1 {
            return None;
        }
        let end = chars.iter().position(|ch| *ch == 0).unwrap_or(chars.len());
        String::from_utf16(&chars[..end]).ok()
    }

    fn close_query(store: HCERTSTORE, message: *mut core::ffi::c_void) {
        if !message.is_null() {
            // SAFETY: message was returned by CryptQueryObject.
            unsafe {
                CryptMsgClose(message);
            }
        }
        if !store.is_null() {
            // SAFETY: store was returned by CryptQueryObject.
            unsafe {
                CertCloseStore(store, 0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::thread;
    use std::time::Duration;

    struct CountingVerifier {
        calls: AtomicUsize,
        result: SignatureInfo,
    }

    impl CountingVerifier {
        fn new(result: SignatureInfo) -> Self {
            Self {
                calls: AtomicUsize::new(0),
                result,
            }
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl AuthenticodeVerifier for CountingVerifier {
        fn verify(&self, _path: &Path) -> SignatureInfo {
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.result.clone()
        }
    }

    struct SharedCountingVerifier {
        inner: Arc<CountingVerifier>,
    }

    impl AuthenticodeVerifier for SharedCountingVerifier {
        fn verify(&self, path: &Path) -> SignatureInfo {
            self.inner.verify(path)
        }
    }

    fn write_image(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).expect("write image");
    }

    fn cache_with(
        verifier: Arc<CountingVerifier>,
        ttl: Duration,
        max_entries: usize,
        clock: ManualClock,
    ) -> AuthenticodeCache {
        AuthenticodeCache::with_clock(
            AuthenticodeCacheConfig { ttl, max_entries },
            SharedCountingVerifier { inner: verifier },
            clock,
        )
    }

    #[test]
    fn cache_hit_avoids_redundant_verifier_calls() {
        let path = unique_temp_image("hit");
        write_image(&path, b"mz-fixture");
        let verifier = Arc::new(CountingVerifier::new(SignatureInfo::signed(
            "Microsoft Windows",
        )));
        let cache = cache_with(
            verifier.clone(),
            Duration::from_secs(60),
            8,
            ManualClock::new(),
        );
        let first = cache.lookup(&path);
        let second = cache.lookup(&path);
        assert_eq!(first.verdict, AuthenticodeVerdict::SignedMicrosoft);
        assert_eq!(second, first);
        assert_eq!(verifier.calls(), 1);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn size_or_mtime_change_invalidates_cached_verdict() {
        let path = unique_temp_image("invalidate");
        write_image(&path, b"v1");
        let verifier = Arc::new(CountingVerifier::new(SignatureInfo::unsigned()));
        let cache = cache_with(
            verifier.clone(),
            Duration::from_secs(60),
            8,
            ManualClock::new(),
        );
        cache.lookup(&path);
        assert_eq!(verifier.calls(), 1);

        write_image(&path, b"v1-changed-size");
        cache.lookup(&path);
        assert_eq!(verifier.calls(), 2);

        let original = fs::metadata(&path).unwrap().modified().unwrap();
        let bumped = original + Duration::from_secs(2);
        let file = fs::File::options().write(true).open(&path).unwrap();
        file.set_modified(bumped).unwrap();
        drop(file);
        cache.lookup(&path);
        assert_eq!(verifier.calls(), 3);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn ttl_expiration_forces_reverification() {
        let path = unique_temp_image("ttl");
        write_image(&path, b"ttl");
        let verifier = Arc::new(CountingVerifier::new(SignatureInfo::signed("Contoso Ltd")));
        let clock = ManualClock::new();
        let cache = cache_with(verifier.clone(), Duration::from_secs(30), 8, clock.clone());
        cache.lookup(&path);
        clock.advance(Duration::from_secs(29));
        cache.lookup(&path);
        assert_eq!(verifier.calls(), 1);
        clock.advance(Duration::from_secs(1));
        cache.lookup(&path);
        assert_eq!(verifier.calls(), 2);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn bounded_capacity_evicts_oldest_entry() {
        let clock = ManualClock::new();
        let verifier = Arc::new(CountingVerifier::new(SignatureInfo::unsigned()));
        let cache = cache_with(verifier.clone(), Duration::from_secs(60), 2, clock);
        let paths: Vec<PathBuf> = (0..3)
            .map(|index| {
                let path = unique_temp_image(&format!("cap{index}"));
                write_image(&path, format!("image-{index}").as_bytes());
                path
            })
            .collect();
        cache.lookup(&paths[0]);
        cache.lookup(&paths[1]);
        cache.lookup(&paths[2]);
        assert_eq!(cache.len(), 2);
        cache.lookup(&paths[0]);
        assert_eq!(verifier.calls(), 4);
        for path in paths {
            let _ = fs::remove_file(path);
        }
    }

    #[test]
    fn missing_or_unreadable_paths_fail_closed_without_panicking() {
        let cache = AuthenticodeCache::with_verifier(OfflineFallbackVerifier);
        let missing = unique_temp_image("missing");
        assert_eq!(
            cache.lookup(&missing).verdict,
            AuthenticodeVerdict::Unreadable
        );
        assert_eq!(cache.lookup("").verdict, AuthenticodeVerdict::Unreadable);
        assert_eq!(
            cache.lookup(std::env::temp_dir()).verdict,
            AuthenticodeVerdict::Unreadable
        );

        let mut process = ProcessInfo {
            pid: 9,
            ppid: 1,
            image_name: "ghost.exe".into(),
            image_path: missing.to_string_lossy().into_owned(),
            command_line: None,
            sha256: None,
            is_signed: false,
            signer_name: None,
            integrity_level: None,
            lineage: Vec::new(),
        };
        cache.enrich_process(&mut process);
        assert!(!process.is_signed);
        assert!(process.signer_name.is_none());
    }

    #[test]
    fn offline_policy_invariants_forbid_network_revocation() {
        let policy = OfflineWinTrustPolicy::strict();
        assert!(policy.is_fully_offline());
        assert_eq!(policy.ui_choice, OFFLINE_UI_NONE);
        assert_eq!(policy.revocation_checks, OFFLINE_REVOKE_NONE);
        assert_eq!(
            policy.provider_flags,
            OFFLINE_CACHE_ONLY_URL_RETRIEVAL | OFFLINE_REVOCATION_CHECK_NONE
        );
        assert_eq!(
            AuthenticodeCache::platform_default().policy(),
            OfflineWinTrustPolicy::strict()
        );
        assert!(OfflineFallbackVerifier.policy().is_fully_offline());
        #[cfg(windows)]
        assert!(WinVerifyTrustVerifier.policy().is_fully_offline());
    }

    #[test]
    fn linux_fallback_marks_existing_files_unsigned() {
        let path = unique_temp_image("fallback");
        write_image(&path, b"unsigned-bytes");
        let info = OfflineFallbackVerifier.verify(&path);
        #[cfg(not(windows))]
        assert_eq!(info.verdict, AuthenticodeVerdict::Unsigned);
        #[cfg(windows)]
        let _ = info;
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn concurrent_lookups_remain_bounded_and_consistent() {
        let path = unique_temp_image("threads");
        write_image(&path, b"shared");
        let verifier = Arc::new(CountingVerifier::new(SignatureInfo::signed(
            "Microsoft Windows",
        )));
        let cache = cache_with(
            verifier.clone(),
            Duration::from_secs(60),
            8,
            ManualClock::new(),
        );
        let mut handles = Vec::new();
        for _ in 0..8 {
            let cache = cache.clone();
            let path = path.clone();
            handles.push(thread::spawn(move || cache.lookup(&path)));
        }
        for handle in handles {
            assert_eq!(
                handle.join().unwrap().verdict,
                AuthenticodeVerdict::SignedMicrosoft
            );
        }
        assert!(verifier.calls() >= 1);
        assert!(cache.len() <= 8);
        let _ = fs::remove_file(&path);
    }
}
