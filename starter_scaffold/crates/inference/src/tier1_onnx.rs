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
    fn score_source(&self) -> common::ipc::ScoreSource {
        common::ipc::ScoreSource::Other
    }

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
    fn score_source(&self) -> common::ipc::ScoreSource {
        common::ipc::ScoreSource::Heuristic
    }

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
    Fallback(Tier1BackendStatus),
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
            backend: Backend::Fallback(status),
        }
    }

    /// Status for a future service/UI response, without file paths or runtime error details.
    pub fn backend_status(&self) -> Tier1BackendStatus {
        match self.backend {
            Backend::Onnx { .. } => Tier1BackendStatus::OnnxLoaded,
            Backend::Fallback(status) => status,
        }
    }

    pub fn backend_name(&self) -> &'static str {
        match self.backend {
            Backend::Onnx { .. } => "onnx",
            Backend::Fallback(_) => "heuristic_fallback",
        }
    }

    /// Explicit diagnostics load. Keep the optional Isolation Forest out of
    /// the always-on service, which only uses the classifier probability.
    pub fn from_model_path(path: impl AsRef<Path>) -> Result<Self, ScorerError> {
        let path = path.as_ref();
        let mut scorer = Self::from_classifier_path(path)?;
        let diagnostic = sibling_anomaly_path(path);
        if diagnostic.is_file() {
            if let Backend::Onnx {
                anomaly,
                anomaly_low,
                anomaly_high,
                ..
            } = &mut scorer.backend
            {
                *anomaly = cpu_session(&diagnostic).ok();
                (*anomaly_low, *anomaly_high) = load_sidecar(&sibling_sidecar_path(path));
            }
        }
        Ok(scorer)
    }

    /// Load only the risk classifier. Never inspect sibling files here.
    pub fn from_classifier_path(path: impl AsRef<Path>) -> Result<Self, ScorerError> {
        ensure_runtime()?;
        let classifier = cpu_session(path.as_ref())?;
        validate_classifier(&classifier.inputs, &classifier.outputs)?;
        Ok(Self {
            backend: Backend::Onnx {
                classifier,
                anomaly: None,
                anomaly_low: 0.0,
                anomaly_high: 1.0,
            },
        })
    }

    /// Select a classifier for the service, falling back to local heuristics.
    pub fn load_default() -> Self {
        Self::load_from_candidates(default_model_candidates())
    }

    /// Try paths in order; report when fallback is due to absence or a load error.
    pub fn load_from_candidates(candidates: impl IntoIterator<Item = PathBuf>) -> Self {
        let mut unavailable = false;
        for candidate in candidates {
            if matches!(candidate.try_exists(), Ok(false)) {
                continue;
            }
            if let Ok(scorer) = Self::from_classifier_path(&candidate) {
                return scorer;
            }
            unavailable = true;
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
            Backend::Fallback(_) => Ok(None),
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
    fn score_source(&self) -> common::ipc::ScoreSource {
        match &self.backend {
            Backend::Onnx { .. } => common::ipc::ScoreSource::Onnx,
            Backend::Fallback(_) => common::ipc::ScoreSource::Heuristic,
        }
    }

    fn score(&mut self, features: &[f32; TIER1_FEATURE_COUNT]) -> Result<f32, ScorerError> {
        match &mut self.backend {
            Backend::Fallback(_) => HeuristicScorer.score(features),
            Backend::Onnx { classifier, .. } => {
                // Architecture contract: LightGBM ONNX is the Tier 1 risk_score.
                // Isolation Forest remains available through `anomaly_score`.
                run_classifier(classifier, features)
            }
        }
    }
}

fn anomaly_to_unit(raw: f32, low: f32, high: f32) -> f32 {
    let span = (high - low).max(1e-6);
    ((raw - low) / span).clamp(0.0, 1.0)
}

fn feature_tensor(features: &[f32; TIER1_FEATURE_COUNT]) -> Result<Array2<f32>, ScorerError> {
    Array2::from_shape_vec((1, TIER1_FEATURE_COUNT), features.to_vec())
        .map_err(|err| ScorerError::Inference(err.to_string()))
}

const PROBABILITIES: &str = "probabilities";

/// The exporter disables ZipMap and uses a dynamic batch. Reject incompatible
/// sessions during selection so load_default can try the next local candidate.
fn validate_classifier(
    inputs: &[ort::session::Input],
    outputs: &[ort::session::Output],
) -> Result<(), ScorerError> {
    fn matrix(value: &ort::value::ValueType, width: i64) -> bool {
        value.tensor_type() == Some(ort::tensor::TensorElementType::Float32)
            && value
                .tensor_shape()
                .is_some_and(|shape| matches!(&shape[..], [1 | -1, n] if *n == width))
    }
    if inputs.len() != 1 || !matrix(&inputs[0].input_type, TIER1_FEATURE_COUNT as i64) {
        return Err(ScorerError::ModelLoad(
            "expected one float32 Tier 1 feature matrix".into(),
        ));
    }
    let mut named = outputs.iter().filter(|output| output.name == PROBABILITIES);
    if !named
        .next()
        .is_some_and(|output| matrix(&output.output_type, 2))
        || named.next().is_some()
    {
        return Err(ScorerError::ModelLoad(
            "expected one binary float32 probabilities matrix".into(),
        ));
    }
    Ok(())
}

fn positive_probability(shape: &[i64], values: &[f32]) -> Result<f32, ScorerError> {
    // Each service call scores exactly one row. Allow float32 rounding in
    // complementary class probabilities without modifying the decision score.
    if shape != [1, 2]
        || values.len() != 2
        || !values.iter().all(|v| (0.0..=1.0).contains(v))
        || (values[0] + values[1] - 1.0).abs() > 1e-5
    {
        return Err(ScorerError::InvalidOutput(
            "invalid binary probabilities".into(),
        ));
    }
    Ok(values[1])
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

    let (shape, values) = outputs
        .get(PROBABILITIES)
        .ok_or_else(|| ScorerError::InvalidOutput("missing probabilities".into()))?
        .try_extract_tensor::<f32>()
        .map_err(|_| ScorerError::InvalidOutput("expected float32 probabilities".into()))?;
    positive_probability(shape, values)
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

fn default_runtime_name() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "onnxruntime.dll"
    }
    #[cfg(target_os = "macos")]
    {
        "libonnxruntime.dylib"
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        "libonnxruntime.so"
    }
}

/// Candidate ONNX Runtime shared libraries. Compile does not download a runtime.
pub fn runtime_library_candidates() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(explicit) = std::env::var("ORT_DYLIB_PATH") {
        if !explicit.is_empty() {
            paths.push(PathBuf::from(explicit));
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            paths.push(dir.join(default_runtime_name()));
        }
    }
    paths.push(PathBuf::from(default_runtime_name()));
    paths
}

pub fn runtime_library_path() -> Option<PathBuf> {
    runtime_library_candidates()
        .into_iter()
        .find(|path| path.exists())
}

// Single-row tree inference does not need a pool per CPU core.
fn cpu_session(path: &Path) -> Result<Session, ScorerError> {
    Session::builder()
        .and_then(|builder| builder.with_parallel_execution(false))
        .and_then(|builder| builder.with_intra_threads(1))
        .and_then(|builder| builder.with_inter_threads(1))
        .and_then(|builder| builder.commit_from_file(path))
        .map_err(|err| ScorerError::ModelLoad(format!("{}: {err}", path.display())))
}

fn ensure_runtime() -> Result<(), ScorerError> {
    static INIT: OnceLock<bool> = OnceLock::new();
    let Some(path) = runtime_library_path() else {
        return Err(ScorerError::ModelLoad(
            "ONNX Runtime library not found; set ORT_DYLIB_PATH to libonnxruntime.so / onnxruntime.dll"
                .into(),
        ));
    };
    // A pre-existing environment cannot be assumed to have disabled telemetry.
    // Cache the policy result so subsequent sessions reuse our own environment.
    let configured = INIT.get_or_init(|| {
        matches!(
            ort::init_from(path.to_string_lossy().as_ref())
                .with_telemetry(false)
                .commit(),
            Ok(true)
        )
    });
    if !configured {
        return Err(ScorerError::ModelLoad(
            "offline ONNX initialization unavailable".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::features::FeatureFixtureFile;
    use std::time::Instant;

    #[test]
    fn classifier_contract_checks_batch_width_type_and_output_identity() {
        use ort::session::{Input, Output};
        use ort::tensor::{Shape, SymbolicDimensions, TensorElementType};
        use ort::value::ValueType;
        let matrix = |ty, dims: [i64; 2]| ValueType::Tensor {
            ty,
            shape: Shape::new(dims),
            dimension_symbols: SymbolicDimensions::new([String::new(), String::new()]),
        };
        let float = TensorElementType::Float32;
        let mut input = Input {
            name: "float_input".into(),
            input_type: matrix(float, [-1, 20]),
        };
        let output = |name: &str, ty, dims| Output {
            name: name.into(),
            output_type: matrix(ty, dims),
        };
        let valid = || output("probabilities", float, [-1, 2]);
        let row = std::slice::from_ref(&input);
        assert!(validate_classifier(
            row,
            &[output("label", TensorElementType::Int64, [1, 1]), valid()]
        )
        .is_ok());
        assert!(validate_classifier(&[], &[valid()]).is_err());
        for outputs in [
            vec![],
            vec![valid(), valid()],
            vec![output("other", float, [1, 2])],
            vec![output("probabilities", TensorElementType::Int64, [1, 2])],
            vec![output("probabilities", float, [1, 1])],
            vec![output("probabilities", float, [2, 2])],
        ] {
            assert!(matches!(
                validate_classifier(row, &outputs),
                Err(ScorerError::ModelLoad(_))
            ));
        }
        input.input_type = matrix(float, [1, 19]);
        assert!(validate_classifier(&[input], &[valid()]).is_err());
    }

    #[test]
    fn class_one_preserves_thresholds_and_rejects_invalid_rows() {
        for p in [
            0.0,
            ALERT_THRESHOLD.next_down(),
            ALERT_THRESHOLD,
            HIGH_RISK_THRESHOLD,
            1.0,
        ] {
            assert_eq!(positive_probability(&[1, 2], &[1.0 - p, p]).unwrap(), p);
        }
        for shape in [&[2][..], &[2, 1], &[2, 2], &[]] {
            assert!(positive_probability(shape, &[0.4, 0.6]).is_err());
        }
        for values in [
            &[][..],
            &[0.9],
            &[0.2, 0.8, 0.0],
            &[f32::NAN, 0.7],
            &[0.0, f32::INFINITY],
            &[-0.01, 1.01],
            &[0.7, 0.7],
        ] {
            assert!(matches!(
                positive_probability(&[1, 2], values),
                Err(ScorerError::InvalidOutput(_))
            ));
        }
    }

    fn load_fixtures() -> FeatureFixtureFile {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../schemas/tier1_feature_fixtures.json");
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
    fn missing_model_path_returns_load_error() {
        let missing = PathBuf::from("/tmp/403-missing-tier1-classifier.onnx");
        let err = Tier1Scorer::from_model_path(&missing).unwrap_err();
        let message = err.to_string();
        assert!(
            message.contains("ONNX Runtime library not found") || message.contains("missing"),
            "{message}"
        );
    }

    #[test]
    fn heuristic_scores_stay_in_unit_interval() {
        let mut scorer = HeuristicScorer;
        for features in [[0.0f32; TIER1_FEATURE_COUNT], [1.0f32; TIER1_FEATURE_COUNT]] {
            let risk = scorer.score(&features).unwrap();
            assert!((0.0..=1.0).contains(&risk), "risk {risk}");
        }
    }

    /// Live ONNX scoring. Skips unless both `tier1_classifier.onnx` and a local
    /// ONNX Runtime library (`ORT_DYLIB_PATH`) are present. Compile does not
    /// download the runtime.
    #[test]
    fn onnx_scores_thousand_vectors_and_flags_attacks() {
        let Some(model_path) = default_model_path() else {
            eprintln!(
                "skipping ONNX end-to-end test: train with python ml_pipeline/train_tier1_onnx.py"
            );
            return;
        };

        if runtime_library_path().is_none() {
            eprintln!(
                "skipping ONNX end-to-end test: set ORT_DYLIB_PATH to a local ONNX Runtime library"
            );
            return;
        }

        let mut scorer = Tier1Scorer::from_classifier_path(&model_path).expect("load ONNX model");
        assert_eq!(
            scorer.anomaly_score(&[0.0; TIER1_FEATURE_COUNT]).unwrap(),
            None
        );
        assert_eq!(scorer.backend_name(), "onnx");
        assert_eq!(scorer.score_source(), common::ipc::ScoreSource::Onnx);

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
