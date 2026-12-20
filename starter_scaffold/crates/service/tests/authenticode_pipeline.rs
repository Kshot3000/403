//! Pipeline integration for the offline Authenticode cache.
//!
//! Linux CI injects a mock verifier. Live `WinVerifyTrust` against signed
//! Microsoft, third-party, unsigned, and tampered PE files still requires a
//! Windows 10/11 host with networking disabled.

#![cfg(not(windows))]

use chrono::{TimeZone, Utc};
use common::{EventType, IntegrityLevel, ProcessInfo, TelemetryEvent};
use service::authenticode::{
    AuthenticodeCache, AuthenticodeCacheConfig, AuthenticodeVerdict, AuthenticodeVerifier,
    OfflineWinTrustPolicy, SignatureInfo,
};
use service::guardrails::{evaluate, GuardrailObservation, GuardrailRule};
use service::pipeline::{process_event, PipelineObservation};
use service::ServiceRuntime;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

struct MapVerifier {
    calls: AtomicUsize,
    result: SignatureInfo,
}

impl AuthenticodeVerifier for MapVerifier {
    fn verify(&self, _path: &Path) -> SignatureInfo {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.result.clone()
    }
}

struct SharedVerifier(Arc<MapVerifier>);

impl AuthenticodeVerifier for SharedVerifier {
    fn verify(&self, path: &Path) -> SignatureInfo {
        self.0.verify(path)
    }
}

fn temp_root() -> PathBuf {
    let root = std::env::temp_dir().join(format!("403-auth-pipe-{}", Uuid::new_v4().simple()));
    fs::create_dir_all(root.join("Users").join("Public")).unwrap();
    root
}

fn write_public_image(root: &Path) -> PathBuf {
    let path = root.join("Users").join("Public").join("dropper.exe");
    fs::write(&path, b"mz-dropper").unwrap();
    path
}

fn event(path: &Path, signed: bool) -> TelemetryEvent {
    TelemetryEvent {
        event_id: Uuid::new_v4(),
        timestamp_utc: Utc.with_ymd_and_hms(2026, 12, 20, 5, 0, 0).unwrap(),
        event_type: EventType::ProcessStart,
        process: ProcessInfo {
            pid: 4242,
            ppid: 1000,
            image_name: "dropper.exe".into(),
            image_path: path.to_string_lossy().into_owned(),
            command_line: Some("dropper.exe".into()),
            sha256: Some("a".repeat(64)),
            is_signed: signed,
            signer_name: None,
            integrity_level: Some(IntegrityLevel::Medium),
            lineage: vec!["explorer.exe".into(), "dropper.exe".into()],
        },
        metrics_window_60s: None,
        network_detail: None,
        script_detail: None,
    }
}

fn observation(at: chrono::DateTime<Utc>) -> PipelineObservation {
    PipelineObservation {
        parent_image_name: Some("explorer.exe".into()),
        mutation_count_3s: 0,
        avg_entropy_3s: 0.0,
        opened_lsass_handle: false,
        now: at,
    }
}

#[test]
fn cached_microsoft_verdict_sets_tier1_signed_features() {
    let root = temp_root();
    let image = write_public_image(&root);
    let verifier = Arc::new(MapVerifier {
        calls: AtomicUsize::new(0),
        result: SignatureInfo::signed("Microsoft Windows"),
    });
    let cache = AuthenticodeCache::with_config(
        AuthenticodeCacheConfig {
            ttl: Duration::from_secs(60),
            max_entries: 16,
        },
        SharedVerifier(verifier.clone()),
    );
    let vault = root.join("vault");
    let mut runtime = ServiceRuntime::open_in_memory(&vault)
        .unwrap()
        .with_authenticode_cache(cache);
    let event = event(&image, false);
    let first = process_event(&mut runtime, &event, observation(event.timestamp_utc)).unwrap();
    let second = process_event(&mut runtime, &event, observation(event.timestamp_utc)).unwrap();

    assert_eq!(first.features[0], 1.0, "is_signed");
    assert_eq!(first.features[1], 1.0, "is_microsoft_signed");
    assert_eq!(second.features[0], 1.0);
    assert_eq!(second.features[1], 1.0);
    assert_eq!(verifier.calls.load(Ordering::SeqCst), 1);
    assert!(!first
        .decision
        .hits
        .iter()
        .any(|hit| hit.rule == GuardrailRule::UnsignedUserWritablePath));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn unsigned_cached_verdict_trips_user_writable_guardrail() {
    let root = temp_root();
    let image = write_public_image(&root);
    let cache = AuthenticodeCache::with_verifier(MapVerifier {
        calls: AtomicUsize::new(0),
        result: SignatureInfo::unsigned(),
    });
    let vault = root.join("vault");
    let mut runtime = ServiceRuntime::open_in_memory(&vault)
        .unwrap()
        .with_authenticode_cache(cache);
    let event = event(&image, false);
    let outcome = process_event(&mut runtime, &event, observation(event.timestamp_utc)).unwrap();
    assert_eq!(outcome.features[0], 0.0);
    assert_eq!(outcome.features[1], 0.0);
    assert!(outcome
        .decision
        .hits
        .iter()
        .any(|hit| hit.rule == GuardrailRule::UnsignedUserWritablePath));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn missing_image_fails_closed_and_keeps_unsigned_guardrail() {
    let root = temp_root();
    let missing = root.join("Users").join("Public").join("missing.exe");
    let vault = root.join("vault");
    let mut runtime = ServiceRuntime::open_in_memory(&vault).unwrap();
    let event = event(&missing, false);
    let outcome = process_event(&mut runtime, &event, observation(event.timestamp_utc)).unwrap();
    assert_eq!(outcome.features[0], 0.0);
    let decision = evaluate(
        &GuardrailObservation {
            process: event.process.clone(),
            parent_image_name: Some("explorer.exe".into()),
            mutation_count_3s: 0,
            avg_entropy_3s: 0.0,
            opened_lsass_handle: false,
        },
        true,
    );
    assert!(decision
        .hits
        .iter()
        .any(|hit| hit.rule == GuardrailRule::UnsignedUserWritablePath));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn pipeline_policy_stays_offline_only() {
    let runtime_policy = AuthenticodeCache::platform_default().policy();
    assert_eq!(runtime_policy, OfflineWinTrustPolicy::strict());
    assert!(runtime_policy.is_fully_offline());
    assert_eq!(
        SignatureInfo::signed("Microsoft Windows").verdict,
        AuthenticodeVerdict::SignedMicrosoft
    );
}
