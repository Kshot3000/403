//! Tier 1 ONNX Runtime scorer with a deterministic heuristic fallback.

use crate::features::extract_features;
use crate::features::FeatureWindow;
use common::TIER1_FEATURE_COUNT;
use ndarray::Array2;
use ort::session::Session;
use ort::value::TensorRef;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

static LOCAL_ORT_POLICY: OnceLock<Result<(), String>> = OnceLock::new();

/// Establish the process-wide 403 policy before opening a classifier or anomaly session.
fn ensure_local_ort() -> Result<(), ScorerError> {
    LOCAL_ORT_POLICY
        .get_or_init(|| match ort::init().with_telemetry(false).commit() {
            Ok(true) => Ok(()),
            Ok(false) => Err(
                "ONNX Runtime already initialized outside the 403 local-runtime policy".into(),
            ),
            Err(err) => Err(format!("Could not initialize local ONNX Runtime: {err}")),
        })
        .as_ref()
        .map(|_| ())
        .map_err(|err| ScorerError::ModelLoad(err.clone()))
}

/// Alert threshold used by the architecture (`risk_score >= 0.65`).
pub const ALERT_THRESHOLD: f32 = 0.65;
/// High-confidence threshold used by ransomware / encoded PowerShell tests.
pub const HIGH_RISK_THRESHOLD: f32 = 0.85;

#[derive(Debug)]
pub enum ScorerError {
    ModelLoad(String),
    Inference(String),
    InvalidOutput(String),
}

impl fmt::Display for ScorerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ModelLoad(msg) | Self::Inference(msg) | Self::InvalidOutput(msg) => {
                write!(f, "{msg}")
            }
        }
    }
}

impl std::error::Error for ScorerError {}

/// Shared scoring interface so the service can swap ONNX and fallback backends.
pub trait RiskScorer {
    fn score(&mut self, features: &[f32; TIER1_FEATURE_COUNT]) -> Result<f32, ScorerError>;

    fn score_window(&mut self, window: &FeatureWindow) -> Result<f32, ScorerError> {
        let features = extract_features(window);
        self.score(&features)
    }
}

/// Deterministic heuristic used when the ONNX model is absent (offline CI).
#[derive(Debug, Default, Clone, Copy)]
pub struct HeuristicScorer;

impl RiskScorer for HeuristicScorer {
    fn score(&mut self, features: &[f32; TIER1_FEATURE_COUNT]) -> Result<f32, ScorerError> {
        let mut score: f32 = 0.05;
        let unsigned = features[0] < 0.5;
        let temp = features[2] >= 0.5;
        let office_parent = features[4] >= 0.5;
        let lolbin = features[5] >= 0.5;
        let encoded = features[8] >= 0.5;
        let hidden = features[9] >= 0.5;
        let url = features[10] >= 0.5;
        let unseen_binary = features[12] < 0.5;
        let files_modified = features[14];
        let files_renamed = features[15];
        let entropy = features[16];
        let unseen_domain = features[18] < 0.5;

        if files_modified >= 50.0 && entropy >= 7.2 {
            score = score.max(0.93);
        }
        if files_renamed >= 50.0 && entropy >= 7.2 {
            score = score.max(0.92);
        }
        if encoded && hidden {
            score = score.max(0.91);
        }
        if encoded {
            score = score.max(0.86);
        }
        if office_parent && lolbin {
            score = score.max(0.88);
        }
        if unsigned && temp && unseen_binary {
            score = score.max(0.87);
        }
        if unsigned && temp && url && unseen_domain {
            score = score.max(0.89);
        }
        Ok(score.clamp(0.0, 1.0))
    }
}

#[derive(Debug, Deserialize)]
struct ModelSidecar {
    #[serde(default = "default_anomaly_low")]
    anomaly_raw_low: f32,
    #[serde(default = "default_anomaly_high")]
    anomaly_raw_high: f32,
}

fn default_anomaly_low() -> f32 {
    0.0
}

fn default_anomaly_high() -> f32 {
    1.0
}

/// Tier 1's selected backend at load time. This does not mean protection is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Tier1BackendStatus {
    OnnxLoaded,
    HeuristicOnly,
    FallbackModelMissing,
    FallbackModelUnavailable,
}

enum Backend {
    Onnx {
        classifier: Session,
        anomaly: Option<Session>,
        anomaly_low: f32,
        anomaly_high: f32,
    },
    Fallback {
        scorer: HeuristicScorer,
        status: Tier1BackendStatus,
    },
}

/// Production Tier 1 scorer. Loads `tier1_classifier.onnx` when present.
pub struct Tier1Scorer {
    backend: Backend,
}

impl fmt::Debug for Tier1Scorer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tier1Scorer")
            .field("backend", &self.backend_status())
            .finish()
    }
}

impl Tier1Scorer {
    pub fn fallback() -> Self {
        Self::fallback_with_status(Tier1BackendStatus::HeuristicOnly)
    }

    fn fallback_with_status(status: Tier1BackendStatus) -> Self {
        Self {
            backend: Backend::Fallback {
                scorer: HeuristicScorer,
                status,
            },
        }
    }

    /// Status for a future service/UI response, without file paths or runtime error details.
    pub fn backend_status(&self) -> Tier1BackendStatus {
        match self.backend {
            Backend::Onnx { .. } => Tier1BackendStatus::OnnxLoaded,
            Backend::Fallback { status, .. } => status,
        }
    }

    pub fn backend_name(&self) -> &'static str {
        match self.backend {
            Backend::Onnx { .. } => "onnx",
            Backend::Fallback { .. } => "heuristic_fallback",
        }
    }

    pub fn from_model_path(path: impl AsRef<Path>) -> Result<Self, ScorerError> {
        ensure_local_ort()?;
        let path = path.as_ref();
        let classifier = Session::builder()
            .map_err(|err| ScorerError::ModelLoad(err.to_string()))?
            .commit_from_file(path)
            .map_err(|err| ScorerError::ModelLoad(format!("{}: {err}", path.display())))?;

        let anomaly_path = sibling_anomaly_path(path);
        let sidecar_path = sibling_sidecar_path(path);
        let (anomaly_low, anomaly_high) = load_sidecar(&sidecar_path);
        let anomaly = if anomaly_path.exists() {
            Session::builder()
                .ok()
                .and_then(|builder| builder.commit_from_file(&anomaly_path).ok())
        } else {
            None
        };

        Ok(Self {
            backend: Backend::Onnx {
                classifier,
                anomaly,
                anomaly_low,
                anomaly_high,
            },
        })
    }

    /// Load the default model if it exists; otherwise use the heuristic fallback.
    pub fn load_default() -> Self {
        Self::load_from_candidates(default_model_candidates())
    }

    /// Try paths in order; report when fallback is due to absence or a load error.
    pub fn load_from_candidates(candidates: impl IntoIterator<Item = PathBuf>) -> Self {
        let mut unavailable = false;
        for candidate in candidates {
            match candidate.try_exists() {
                Ok(false) => {}
                Ok(true) => match Self::from_model_path(&candidate) {
                    Ok(scorer) => return scorer,
                    Err(_) => unavailable = true,
                },
                Err(_) => unavailable = true,
            }
        }
        Self::fallback_with_status(if unavailable {
            Tier1BackendStatus::FallbackModelUnavailable
        } else {
            Tier1BackendStatus::FallbackModelMissing
        })
    }

    /// Isolation Forest anomaly score in 0..1 (higher = more anomalous).
    /// Returns `Ok(None)` when the anomaly model is not loaded.
    pub fn anomaly_score(
        &mut self,
        features: &[f32; TIER1_FEATURE_COUNT],
    ) -> Result<Option<f32>, ScorerError> {
        match &mut self.backend {
            Backend::Fallback { .. } => Ok(None),
            Backend::Onnx {
                anomaly,
                anomaly_low,
                anomaly_high,
                ..
            } => {
                let Some(session) = anomaly else {
                    return Ok(None);
                };
                let raw = run_anomaly(session, features)?;
                Ok(Some(anomaly_to_unit(raw, *anomaly_low, *anomaly_high)))
            }
        }
    }
}

impl RiskScorer for Tier1Scorer {
    fn score(&mut self, features: &[f32; TIER1_FEATURE_COUNT]) -> Result<f32, ScorerError> {
        match &mut self.backend {
            Backend::Fallback { scorer, .. } => scorer.score(features),
            Backend::Onnx { classifier, .. } => {
                // Architecture contract: LightGBM ONNX is the Tier 1 risk_score.
                // Isolation Forest remains available through `anomaly_score`.
                Ok(run_classifier(classifier, features)?.clamp(0.0, 1.0))
            }
        }
    }
}

fn anomaly_to_unit(raw: f32, low: f32, high: f32) -> f32 {
    let span = (high - low).max(1e-6);
    ((raw - low) / span).clamp(0.0, 1.0)
}

fn feature_tensor(
    features: &[f32; TIER1_FEATURE_COUNT],
) -> Result<Array2<f32>, ScorerError> {
    Array2::from_shape_vec((1, TIER1_FEATURE_COUNT), features.to_vec())
        .map_err(|err| ScorerError::Inference(err.to_string()))
}

fn run_classifier(
    session: &mut Session,
    features: &[f32; TIER1_FEATURE_COUNT],
) -> Result<f32, ScorerError> {
    let input = feature_tensor(features)?;
    let tensor = TensorRef::from_array_view(input.view())
        .map_err(|err| ScorerError::Inference(err.to_string()))?;
    let outputs = session
        .run(ort::inputs![tensor])
        .map_err(|err| ScorerError::Inference(err.to_string()))?;

    if let Ok((_shape, slice)) = outputs["probabilities"].try_extract_tensor::<f32>() {
        if slice.len() >= 2 {
            return Ok(slice[1]);
        }
        if slice.len() == 1 {
            return Ok(slice[0]);
        }
    }

    // Fallback: some exports emit a single probability tensor as the last output.
    let last = outputs.len().saturating_sub(1);
    let (_shape, slice) = outputs[last]
        .try_extract_tensor::<f32>()
        .map_err(|err| ScorerError::InvalidOutput(err.to_string()))?;
    if slice.len() >= 2 {
        Ok(slice[1])
    } else if slice.len() == 1 {
        Ok(slice[0])
    } else {
        Err(ScorerError::InvalidOutput(
            "classifier produced an empty probability tensor".into(),
        ))
    }
}

fn run_anomaly(
    session: &mut Session,
    features: &[f32; TIER1_FEATURE_COUNT],
) -> Result<f32, ScorerError> {
    let input = feature_tensor(features)?;
    let tensor = TensorRef::from_array_view(input.view())
        .map_err(|err| ScorerError::Inference(err.to_string()))?;
    let outputs = session
        .run(ort::inputs![tensor])
        .map_err(|err| ScorerError::Inference(err.to_string()))?;

    let scores = if outputs.len() > 1 {
        outputs[1]
            .try_extract_tensor::<f32>()
            .or_else(|_| outputs[0].try_extract_tensor::<f32>())
    } else {
        outputs[0].try_extract_tensor::<f32>()
    }
    .map_err(|err| ScorerError::InvalidOutput(err.to_string()))?;

    let (_shape, slice) = scores;
    let onnx_score = *slice
        .first()
        .ok_or_else(|| ScorerError::InvalidOutput("empty anomaly score".into()))?;
    // sklearn / ONNX Isolation Forest scores are higher when the row is more normal.
    Ok(-onnx_score)
}

fn sibling_anomaly_path(classifier_path: &Path) -> PathBuf {
    classifier_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("tier1_anomaly.onnx")
}

fn sibling_sidecar_path(classifier_path: &Path) -> PathBuf {
    classifier_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("tier1_model_sidecar.json")
}

fn load_sidecar(path: &Path) -> (f32, f32) {
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<ModelSidecar>(&raw).ok())
        .map(|sidecar| (sidecar.anomaly_raw_low, sidecar.anomaly_raw_high))
        .unwrap_or((0.0, 1.0))
}

pub fn default_model_candidates() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(explicit) = std::env::var("TIER1_ONNX_PATH") {
        paths.push(PathBuf::from(explicit));
    }
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    paths.push(manifest.join("../../ml_pipeline/tier1_classifier.onnx"));
    paths.push(manifest.join("testdata/tier1_classifier.onnx"));
    paths
}

pub fn default_model_path() -> Option<PathBuf> {
    default_model_candidates()
        .into_iter()
        .find(|path| path.exists())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::features::FeatureFixtureFile;
    use std::time::Instant;

    fn load_fixtures() -> FeatureFixtureFile {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../schemas/tier1_feature_fixtures.json");
        let raw = fs::read_to_string(path).expect("read fixtures");
        serde_json::from_str(&raw).expect("parse fixtures")
    }

    #[test]
    fn heuristic_fallback_flags_attack_fixtures() {
        let fixtures = load_fixtures();
        let mut scorer = HeuristicScorer;
        for case in fixtures.cases {
            let features = extract_features(&case.window);
            let risk = scorer.score(&features).unwrap();
            if case.id == "malicious_ransomware_burst" || case.id == "malicious_encoded_powershell"
            {
                assert!(
                    risk >= HIGH_RISK_THRESHOLD,
                    "{} heuristic risk {risk}",
                    case.id
                );
            }
            if case.label == "benign" {
                assert!(risk < ALERT_THRESHOLD, "{} heuristic risk {risk}", case.id);
            }
        }
    }

    #[test]
    fn default_scorer_is_deterministic() {
        let mut first = Tier1Scorer::load_default();
        let mut second = Tier1Scorer::load_default();
        let features = [0.0f32; TIER1_FEATURE_COUNT];
        let a = first.score(&features).unwrap();
        let b = second.score(&features).unwrap();
        assert!((a - b).abs() < 1e-6);
        assert_eq!(first.backend_name(), second.backend_name());
    }

    #[test]
    fn onnx_scores_thousand_vectors_and_flags_attacks() {
        let Some(model_path) = default_model_path() else {
            eprintln!(
                "skipping ONNX end-to-end test: train with python ml_pipeline/train_tier1_onnx.py"
            );
            return;
        };

        let mut scorer = Tier1Scorer::from_model_path(&model_path).expect("load ONNX model");
        assert_eq!(scorer.backend_name(), "onnx");

        let fixtures = load_fixtures();
        for case in &fixtures.cases {
            let features = extract_features(&case.window);
            let risk = scorer.score(&features).unwrap();
            if case.id == "malicious_ransomware_burst" || case.id == "malicious_encoded_powershell"
            {
                assert!(
                    risk >= HIGH_RISK_THRESHOLD,
                    "{} ONNX risk {risk} < {HIGH_RISK_THRESHOLD}",
                    case.id
                );
            }
            if case.label == "benign" {
                assert!(
                    risk < ALERT_THRESHOLD,
                    "{} benign ONNX risk {risk} >= {ALERT_THRESHOLD}",
                    case.id
                );
            }
        }

        let mut batch = Vec::with_capacity(1000);
        for i in 0..1000 {
            let mut features = [0.0f32; TIER1_FEATURE_COUNT];
            features[0] = if i % 2 == 0 { 1.0 } else { 0.0 };
            features[6] = (i % 200) as f32;
            features[7] = 3.0 + (i % 10) as f32 * 0.1;
            features[14] = (i % 20) as f32;
            features[19] = 2.0;
            batch.push(features);
        }

        let started = Instant::now();
        for features in &batch {
            let _ = scorer.score(features).unwrap();
        }
        let elapsed = started.elapsed();
        assert!(
            elapsed.as_millis() < 500,
            "scored 1000 vectors in {} ms (limit 500 ms)",
            elapsed.as_millis()
        );
    }
}
