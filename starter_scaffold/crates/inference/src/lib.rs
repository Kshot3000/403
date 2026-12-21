//! Tier 1 inference: zero-skew feature extraction and ONNX scoring.
//!
//! Python training (`ml_pipeline/features.py`) and this crate share
//! `schemas/tier1_feature_fixtures.json` so the 20-float vector cannot drift.

pub use tier1_onnx::Tier1BackendStatus;

pub mod features;
pub mod tier1_onnx;

pub use features::{extract_features, FeatureWindow};
pub use tier1_onnx::{HeuristicScorer, RiskScorer, Tier1Scorer};
