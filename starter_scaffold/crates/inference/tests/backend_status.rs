use inference::{RiskScorer, Tier1BackendStatus, Tier1Scorer};
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("403-tier1-{}-{stamp}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn deliberate_fallback_remains_explicit_and_can_score() {
    let mut scorer = Tier1Scorer::fallback();
    assert_eq!(scorer.backend_name(), "heuristic_fallback");
    assert_eq!(scorer.backend_status(), Tier1BackendStatus::HeuristicOnly);
    assert!(scorer.score(&[0.0; 20]).unwrap().is_finite());
}

#[test]
fn distinguishes_missing_model_from_unavailable_model_without_paths() {
    let scratch = Scratch::new();
    let missing = scratch.0.join("not-present.onnx");
    assert_eq!(
        Tier1Scorer::load_from_candidates([missing.clone()]).backend_status(),
        Tier1BackendStatus::FallbackModelMissing
    );

    let unavailable = scratch.0.join("ordinary-text.onnx");
    fs::write(&unavailable, b"not a model").unwrap();
    let scorer = Tier1Scorer::load_from_candidates([missing, unavailable]);
    assert_eq!(
        scorer.backend_status(),
        Tier1BackendStatus::FallbackModelUnavailable
    );
    assert_eq!(scorer.backend_name(), "heuristic_fallback");
    assert_eq!(
        serde_json::to_string(&scorer.backend_status()).unwrap(),
        "\"fallback_model_unavailable\""
    );
}

#[test]
fn later_absence_does_not_erase_a_load_failure() {
    let scratch = Scratch::new();
    let invalid = scratch.0.join("invalid.onnx");
    fs::write(&invalid, b"ordinary text").unwrap();
    let mut scorer = Tier1Scorer::load_from_candidates([invalid, scratch.0.join("missing.onnx")]);
    assert_eq!(
        scorer.backend_status(),
        Tier1BackendStatus::FallbackModelUnavailable
    );
    let features = [0.25; 20];
    assert_eq!(
        scorer.score(&features).unwrap(),
        Tier1Scorer::fallback().score(&features).unwrap()
    );
}

#[test]
#[ignore = "requires approved local ORT_DYLIB_PATH and synthetic TIER1_ONNX_PATH"]
fn a_later_valid_classifier_recovers_from_a_load_error() {
    let scratch = Scratch::new();
    let invalid = scratch.0.join("invalid.onnx");
    fs::write(&invalid, b"ordinary text").unwrap();
    let model = PathBuf::from(std::env::var_os("TIER1_ONNX_PATH").unwrap());
    let mut scorer = Tier1Scorer::load_from_candidates([invalid, model]);
    assert_eq!(scorer.backend_status(), Tier1BackendStatus::OnnxLoaded);
    assert!(scorer.score(&[0.; 20]).unwrap().is_finite());
    assert_eq!(scorer.anomaly_score(&[0.; 20]).unwrap(), None);
}
