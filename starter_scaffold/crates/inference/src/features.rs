//! Zero-skew Tier 1 feature extractor.
//!
//! Index order is locked to `schemas/tier1_feature_vector.schema.json` (0..19)
//! and must stay identical to `starter_scaffold/ml_pipeline/features.py`.

use common::{is_lolbin_image, is_office_or_browser_image, TIER1_FEATURE_COUNT};
use serde::Deserialize;

/// UTF-8 command-line length is clipped to this schema maximum.
pub const CMDLINE_LENGTH_CLIP: f32 = 4096.0;
const LINEAGE_DEPTH_MIN: f32 = 1.0;
const LINEAGE_DEPTH_MAX: f32 = 20.0;

const FEATURE_EPSILON: f32 = 1e-5;

/// Canonical fixture document used by Python and Rust parity tests.
#[derive(Debug, Deserialize)]
pub struct FeatureFixtureFile {
    pub feature_count: usize,
    pub epsilon: Option<f32>,
    pub cases: Vec<FeatureFixtureCase>,
}

#[derive(Debug, Deserialize)]
pub struct FeatureFixtureCase {
    pub id: String,
    pub label: String,
    pub window: FeatureWindow,
    pub expected_features: Vec<f32>,
}

/// Telemetry window consumed by the extractor.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct FeatureWindow {
    #[serde(default)]
    pub process: ProcessWindow,
    #[serde(default)]
    pub parent_image_name: Option<String>,
    #[serde(default)]
    pub metrics_window_60s: Option<MetricsWindow>,
    #[serde(default)]
    pub network_detail: Option<NetworkWindow>,
    #[serde(default)]
    pub baseline: Option<BaselineWindow>,
    #[serde(default)]
    pub image_name: Option<String>,
    #[serde(default)]
    pub image_path: Option<String>,
    #[serde(default)]
    pub command_line: Option<String>,
    #[serde(default)]
    pub is_signed: Option<bool>,
    #[serde(default)]
    pub signer_name: Option<String>,
    #[serde(default)]
    pub integrity_level: Option<String>,
    #[serde(default)]
    pub lineage: Vec<String>,
    #[serde(default)]
    pub dns_domain: Option<String>,
    #[serde(default)]
    pub seen_in_7day_baseline: Option<bool>,
    #[serde(default)]
    pub domain_seen_in_baseline: Option<bool>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ProcessWindow {
    #[serde(default)]
    pub image_name: Option<String>,
    #[serde(default)]
    pub image_path: Option<String>,
    #[serde(default)]
    pub command_line: Option<String>,
    #[serde(default)]
    pub is_signed: Option<bool>,
    #[serde(default)]
    pub signer_name: Option<String>,
    #[serde(default)]
    pub integrity_level: Option<String>,
    #[serde(default)]
    pub lineage: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct MetricsWindow {
    #[serde(default)]
    pub child_processes_spawned: f32,
    #[serde(default)]
    pub files_modified_count: f32,
    #[serde(default)]
    pub files_renamed_count: f32,
    #[serde(default)]
    pub avg_written_file_entropy: f32,
    #[serde(default)]
    pub unique_external_ips: f32,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct NetworkWindow {
    #[serde(default)]
    pub dns_domain: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct BaselineWindow {
    #[serde(default)]
    pub seen_in_7day_baseline: Option<bool>,
    #[serde(default)]
    pub domain_seen_in_baseline: Option<bool>,
}

// The Office/browser and LOLBIN image sets live in `common`
// (`OFFICE_OR_BROWSER_IMAGE_NAMES` / `LOLBIN_IMAGE_NAMES`) as the single
// canonical copy shared with the service guardrails and mirrored by
// `ml_pipeline/features.py`. Do not reintroduce private copies here —
// they drifted from the guardrail sets once already.

/// Shannon entropy of a byte buffer, clamped to 0.0..=8.0.
pub fn shannon_entropy_bytes(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &byte in data {
        counts[byte as usize] += 1;
    }
    let length = data.len() as f64;
    let mut entropy = 0.0f64;
    for &count in &counts {
        if count > 0 {
            let probability = count as f64 / length;
            entropy -= probability * probability.log2();
        }
    }
    (entropy as f32).clamp(0.0, 8.0)
}

pub fn normalize_windows_path(path: &str) -> String {
    path.replace('/', "\\").to_lowercase()
}

pub fn image_basename(name_or_path: &str) -> String {
    let normalized = normalize_windows_path(name_or_path);
    let trimmed = normalized.trim_end_matches('\\');
    trimmed.rsplit('\\').next().unwrap_or(trimmed).to_string()
}

fn cmdline_tokens(command_line: &str) -> Vec<String> {
    command_line
        .to_lowercase()
        .replace(['=', ':', '"', '\''], " ")
        .split_whitespace()
        .map(ToOwned::to_owned)
        .collect()
}

pub fn has_encoded_command_flag(command_line: &str) -> bool {
    let tokens = cmdline_tokens(command_line);
    const FLAGS: &[&str] = &[
        "-encodedcommand",
        "-encode",
        "-encod",
        "-enco",
        "-enc",
        "-en",
        "/encodedcommand",
        "/enc",
        "/en",
    ];
    for (index, token) in tokens.iter().enumerate() {
        if FLAGS.contains(&token.as_str()) {
            return true;
        }
        if token == "-e" {
            if let Some(payload) = tokens.get(index + 1) {
                if payload.len() >= 8
                    && payload
                        .chars()
                        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '+' | '/' | '='))
                {
                    return true;
                }
            }
        }
    }
    let lowered = command_line.to_lowercase();
    lowered.contains("-encodedcommand") || lowered.contains("-enc ") || lowered.contains("-enc:")
}

pub fn has_hidden_window_flag(command_line: &str) -> bool {
    let tokens = cmdline_tokens(command_line);
    for (index, token) in tokens.iter().enumerate() {
        if matches!(
            token.as_str(),
            "-windowstyle" | "-window" | "-w" | "/windowstyle" | "/w"
        ) {
            if let Some(next) = tokens.get(index + 1) {
                if next == "hidden" || next == "hide" {
                    return true;
                }
            }
        }
        if token == "-windowstylehidden" || token == "-whidden" {
            return true;
        }
    }
    let lowered = command_line.to_lowercase();
    lowered.contains("windowstyle hidden") || lowered.contains("-w hidden")
}

pub fn has_url_in_cmdline(command_line: &str) -> bool {
    let lowered = command_line.to_lowercase();
    lowered.contains("http://") || lowered.contains("https://") || lowered.contains("ftp://")
}

pub fn is_temp_or_appdata_path(image_path: &str) -> bool {
    let path = normalize_windows_path(image_path);
    const MARKERS: &[&str] = &[
        "\\temp\\",
        "\\tmp\\",
        "\\appdata\\",
        "\\users\\public\\",
        "\\local settings\\temp\\",
        "%temp%",
        "%appdata%",
        "%localappdata%",
    ];
    MARKERS.iter().any(|marker| path.contains(marker))
        || path.starts_with("%temp%")
        || path.starts_with("%appdata%")
}

pub fn is_system32_path(image_path: &str) -> bool {
    let path = normalize_windows_path(image_path);
    path.contains("\\windows\\system32\\") || path.contains("\\windows\\syswow64\\")
}

pub fn is_microsoft_signer(signer_name: Option<&str>, is_signed: bool) -> bool {
    if !is_signed {
        return false;
    }
    signer_name
        .map(|name| name.to_lowercase().contains("microsoft"))
        .unwrap_or(false)
}

fn parent_image_from_window(window: &FeatureWindow) -> String {
    if let Some(explicit) = window.parent_image_name.as_deref() {
        if !explicit.is_empty() {
            return explicit.to_string();
        }
    }
    let lineage = if !window.process.lineage.is_empty() {
        &window.process.lineage
    } else {
        &window.lineage
    };
    if lineage.len() >= 2 {
        lineage[lineage.len() - 2].clone()
    } else {
        String::new()
    }
}

pub fn integrity_numeric(level: Option<&str>) -> f32 {
    match level.map(|value| value.trim().to_lowercase()) {
        Some(value) if value == "untrusted" => 0.0,
        Some(value) if value == "low" => 1.0,
        Some(value) if value == "medium" => 2.0,
        Some(value) if value == "high" => 3.0,
        Some(value) if value == "system" => 5.0,
        Some(value) if value == "unknown" => 2.0,
        Some(value) => value.parse::<f32>().unwrap_or(2.0).clamp(0.0, 5.0),
        None => 2.0,
    }
}

fn first_nonempty<'a>(primary: Option<&'a str>, fallback: Option<&'a str>) -> &'a str {
    match primary {
        Some(value) if !value.is_empty() => value,
        _ => fallback.unwrap_or(""),
    }
}

/// Extract the locked 20-float vector from a telemetry window.
pub fn extract_features(window: &FeatureWindow) -> [f32; TIER1_FEATURE_COUNT] {
    let image_name = first_nonempty(
        window.process.image_name.as_deref(),
        window.image_name.as_deref(),
    );
    let image_path = first_nonempty(
        window.process.image_path.as_deref(),
        window.image_path.as_deref(),
    );
    let command_line = first_nonempty(
        window.process.command_line.as_deref(),
        window.command_line.as_deref(),
    );
    let is_signed = window
        .process
        .is_signed
        .or(window.is_signed)
        .unwrap_or(false);
    let signer_name = window
        .process
        .signer_name
        .as_deref()
        .or(window.signer_name.as_deref());
    let lineage = if !window.process.lineage.is_empty() {
        window.process.lineage.as_slice()
    } else {
        window.lineage.as_slice()
    };
    let integrity = window
        .process
        .integrity_level
        .as_deref()
        .or(window.integrity_level.as_deref());

    let parent_name = image_basename(&parent_image_from_window(window));
    let child_name = image_basename(if image_name.is_empty() {
        image_path
    } else {
        image_name
    });

    let cmdline_bytes = command_line.as_bytes();
    let cmdline_length = (cmdline_bytes.len() as f32).min(CMDLINE_LENGTH_CLIP);
    let lineage_depth = if lineage.is_empty() {
        LINEAGE_DEPTH_MIN
    } else {
        (lineage.len() as f32).clamp(LINEAGE_DEPTH_MIN, LINEAGE_DEPTH_MAX)
    };

    let metrics = window.metrics_window_60s.clone().unwrap_or_default();
    let dns_domain = window
        .network_detail
        .as_ref()
        .and_then(|detail| detail.dns_domain.as_deref())
        .or(window.dns_domain.as_deref())
        .unwrap_or("")
        .trim();

    let domain_seen = if let Some(flag) = window
        .baseline
        .as_ref()
        .and_then(|baseline| baseline.domain_seen_in_baseline)
        .or(window.domain_seen_in_baseline)
    {
        if flag {
            1.0
        } else {
            0.0
        }
    } else if dns_domain.is_empty() {
        1.0
    } else {
        0.0
    };

    let seen_baseline = window
        .baseline
        .as_ref()
        .and_then(|baseline| baseline.seen_in_7day_baseline)
        .or(window.seen_in_7day_baseline)
        .unwrap_or(false);

    let avg_entropy = metrics.avg_written_file_entropy.clamp(0.0, 8.0);

    [
        if is_signed { 1.0 } else { 0.0 },
        if is_microsoft_signer(signer_name, is_signed) {
            1.0
        } else {
            0.0
        },
        if is_temp_or_appdata_path(image_path) {
            1.0
        } else {
            0.0
        },
        if is_system32_path(image_path) {
            1.0
        } else {
            0.0
        },
        if is_office_or_browser_image(&parent_name) {
            1.0
        } else {
            0.0
        },
        if is_lolbin_image(&child_name) {
            1.0
        } else {
            0.0
        },
        cmdline_length,
        shannon_entropy_bytes(cmdline_bytes),
        if has_encoded_command_flag(command_line) {
            1.0
        } else {
            0.0
        },
        if has_hidden_window_flag(command_line) {
            1.0
        } else {
            0.0
        },
        if has_url_in_cmdline(command_line) {
            1.0
        } else {
            0.0
        },
        lineage_depth,
        if seen_baseline { 1.0 } else { 0.0 },
        metrics.child_processes_spawned,
        metrics.files_modified_count,
        metrics.files_renamed_count,
        avg_entropy,
        metrics.unique_external_ips,
        domain_seen,
        integrity_numeric(integrity),
    ]
}

pub fn features_match(actual: &[f32], expected: &[f32], epsilon: f32) -> bool {
    actual.len() == expected.len()
        && actual
            .iter()
            .zip(expected.iter())
            .all(|(got, want)| (got - want).abs() <= epsilon)
}

pub fn fixture_epsilon(file: &FeatureFixtureFile) -> f32 {
    file.epsilon.unwrap_or(FEATURE_EPSILON)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    fn fixture_path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../schemas/tier1_feature_fixtures.json")
    }

    #[test]
    fn extractor_matches_canonical_fixtures() {
        let raw = fs::read_to_string(fixture_path()).expect("read fixtures");
        let fixtures: FeatureFixtureFile = serde_json::from_str(&raw).expect("parse fixtures");
        assert_eq!(fixtures.feature_count, TIER1_FEATURE_COUNT);
        let epsilon = fixture_epsilon(&fixtures);
        for case in fixtures.cases {
            let actual = extract_features(&case.window);
            assert_eq!(
                case.expected_features.len(),
                TIER1_FEATURE_COUNT,
                "{}",
                case.id
            );
            assert!(
                features_match(&actual, &case.expected_features, epsilon),
                "{} mismatch\nactual={:?}\nexpected={:?}",
                case.id,
                actual,
                case.expected_features
            );
        }
    }

    #[test]
    fn every_canonical_parent_and_lolbin_flags_its_feature() {
        // Locks this extractor to common's canonical sets: every listed
        // parent must set feature 4 and every listed child feature 5.
        for parent in common::OFFICE_OR_BROWSER_IMAGE_NAMES {
            let window = FeatureWindow {
                parent_image_name: Some(parent.to_string()),
                process: ProcessWindow {
                    image_name: Some("child.exe".into()),
                    lineage: vec![parent.to_string(), "child.exe".into()],
                    ..ProcessWindow::default()
                },
                ..FeatureWindow::default()
            };
            assert_eq!(extract_features(&window)[4], 1.0, "parent {parent}");
        }
        for child in common::LOLBIN_IMAGE_NAMES {
            let window = FeatureWindow {
                process: ProcessWindow {
                    image_name: Some(child.to_string()),
                    ..ProcessWindow::default()
                },
                ..FeatureWindow::default()
            };
            assert_eq!(extract_features(&window)[5], 1.0, "child {child}");
        }
    }

    #[test]
    fn shannon_entropy_bounds() {
        assert_eq!(shannon_entropy_bytes(b""), 0.0);
        assert_eq!(shannon_entropy_bytes(b"AAAA"), 0.0);
        let uniform: Vec<u8> = (0..=255).collect();
        assert!((shannon_entropy_bytes(&uniform) - 8.0).abs() < 1e-5);
    }

    #[test]
    fn empty_window_still_emits_twenty_features() {
        let features = extract_features(&FeatureWindow::default());
        assert_eq!(features.len(), TIER1_FEATURE_COUNT);
        assert_eq!(features[6], 0.0);
        assert_eq!(features[11], 1.0);
        assert_eq!(features[18], 1.0);
        assert_eq!(features[19], 2.0);
    }

    #[test]
    fn cmdline_length_clips_at_4096() {
        let window = FeatureWindow {
            process: ProcessWindow {
                image_name: Some("cmd.exe".into()),
                image_path: Some(r"C:\Windows\System32\cmd.exe".into()),
                command_line: Some("A".repeat(5000)),
                is_signed: Some(true),
                signer_name: Some("Microsoft Windows".into()),
                integrity_level: Some("medium".into()),
                lineage: vec!["cmd.exe".into()],
            },
            ..FeatureWindow::default()
        };
        let features = extract_features(&window);
        assert_eq!(features[6], 4096.0);
    }

    #[test]
    fn fixture_json_rejects_invalid_payload() {
        let err = serde_json::from_str::<FeatureFixtureFile>("{\"cases\":[]}").unwrap_err();
        assert!(err.to_string().contains("feature_count") || err.is_data());
    }
}
