//! Local inference for 403: Tier 1 ONNX scoring and Tier 2 SLM triage.
//!
//! Python training (`ml_pipeline/features.py`) and this crate share
//! `schemas/tier1_feature_fixtures.json` so the 20-float vector cannot drift.
//! Tier 2 stays unloaded until a Tier 1 alert and never leaves the machine.

pub use tier1_onnx::Tier1BackendStatus;

pub mod features;
pub mod file_model;
pub mod tier1_onnx;
pub mod tier2_slm;

pub use common::RecommendedAction;
pub use features::{extract_features, FeatureWindow};
pub use tier1_onnx::{HeuristicScorer, RiskScorer, Tier1Scorer};
pub use tier2_slm::{
    build_llama_cpp_args, build_tier2_prompt, detect_hardware_backend, parse_tier2_verdict,
    sanitize_telemetry_field, should_invoke_tier2, HardwareBackend, LlamaCppSidecar, ManualClock,
    MockTier2Backend, Tier2Backend, Tier2Clock, Tier2Engine, Tier2Error, Tier2ModelConfig,
    Tier2Request, Tier2Telemetry, COMMAND_LINE_CAP, DEFAULT_IDLE_UNLOAD, PATH_CAP, SHORT_FIELD_CAP,
    TIER2_ALERT_THRESHOLD,
};
