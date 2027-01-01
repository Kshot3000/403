//! Shared data contracts for the local AI PC security system.
//!
//! Field names and types follow `schemas/telemetry_event.schema.json`,
//! `schemas/tier1_feature_vector.schema.json`, and
//! `schemas/tier2_triage_verdict.schema.json`. Do not rename fields without
//! updating those schemas and every downstream consumer.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub mod guard;
pub mod identifiers;
pub mod ipc;
pub mod meaning;

pub use identifiers::{
    in_windows_folder, is_lolbin_image, is_office_or_browser_image,
    is_protected_containment_target, is_protected_os_pid, is_protected_os_process,
    keeps_windows_usable, process_file_name, BASELINE_DB_PATH, FIREWALL_RULE_PREFIX, IPC_PIPE_NAME,
    LEARNING_MODE_DAYS, LOLBIN_IMAGE_NAMES, OFFICE_OR_BROWSER_IMAGE_NAMES, PROTECTED_OS_PIDS,
    PROTECTED_OS_PROCESSES, QUARANTINE_VAULT_DIR, SERVICE_BINARY, SERVICE_NAME, UI_BINARY,
};
pub use ipc::{
    read_frame, write_frame, AlertRecord, ContainmentLedgerRecord, ContainmentLedgerStatus,
    IpcRequest, IpcResponse, IpcRollbackError, QuarantineRecord, IPC_MAX_FRAME_BYTES,
};

/// Number of floats in the Tier 1 ONNX input vector.
pub const TIER1_FEATURE_COUNT: usize = 20;

/// Named index map matching `schemas/tier1_feature_vector.schema.json`.
pub mod tier1_feature_index {
    pub const IS_SIGNED: usize = 0;
    pub const IS_MICROSOFT_SIGNED: usize = 1;
    pub const IS_RUNNING_FROM_TEMP_OR_APPDATA: usize = 2;
    pub const IS_RUNNING_FROM_SYSTEM32: usize = 3;
    pub const PARENT_IS_OFFICE_OR_BROWSER: usize = 4;
    pub const CHILD_IS_LOLBIN: usize = 5;
    pub const CMDLINE_LENGTH: usize = 6;
    pub const CMDLINE_SHANNON_ENTROPY: usize = 7;
    pub const HAS_ENCODED_COMMAND_FLAG: usize = 8;
    pub const HAS_HIDDEN_WINDOW_FLAG: usize = 9;
    pub const HAS_URL_IN_CMDLINE: usize = 10;
    pub const LINEAGE_DEPTH: usize = 11;
    pub const SEEN_IN_7DAY_BASELINE: usize = 12;
    pub const CHILD_SPAWN_RATE_60S: usize = 13;
    pub const FILES_MODIFIED_60S: usize = 14;
    pub const FILES_RENAMED_60S: usize = 15;
    pub const AVG_WRITTEN_FILE_ENTROPY: usize = 16;
    pub const UNIQUE_EXTERNAL_IPS_60S: usize = 17;
    pub const DOMAIN_SEEN_IN_BASELINE: usize = 18;
    pub const INTEGRITY_LEVEL_NUMERIC: usize = 19;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    ProcessStart,
    ProcessStop,
    FileWriteBurst,
    NetworkConnect,
    NetworkDisconnect,
    DnsQuery,
    PowershellScriptBlock,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrityLevel {
    Untrusted,
    Low,
    Medium,
    High,
    System,
    Unknown,
}

impl IntegrityLevel {
    /// Numeric encoding used by Tier 1 feature index 19 (`0=untrusted..5=system`).
    /// `unknown` maps to `2.0` (medium) so missing labels stay conservative.
    pub fn as_numeric(self) -> f32 {
        match self {
            Self::Untrusted => 0.0,
            Self::Low => 1.0,
            Self::Medium => 2.0,
            Self::High => 3.0,
            Self::System => 5.0,
            Self::Unknown => 2.0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkProtocol {
    TCP,
    UDP,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub image_name: String,
    pub image_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_line: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub is_signed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integrity_level: Option<IntegrityLevel>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lineage: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct WindowMetrics60s {
    #[serde(default)]
    pub child_processes_spawned: u32,
    #[serde(default)]
    pub files_modified_count: u32,
    #[serde(default)]
    pub files_renamed_count: u32,
    #[serde(default)]
    pub avg_written_file_entropy: f32,
    #[serde(default)]
    pub unique_external_ips: u32,
    #[serde(default)]
    pub outbound_bytes_total: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NetworkDetail {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<NetworkProtocol>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_domain: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScriptDetail {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script_snippet_truncated: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub obfuscation_score: Option<f32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TelemetryEvent {
    pub event_id: Uuid,
    pub timestamp_utc: DateTime<Utc>,
    pub event_type: EventType,
    pub process: ProcessInfo,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics_window_60s: Option<WindowMetrics60s>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_detail: Option<NetworkDetail>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script_detail: Option<ScriptDetail>,
}

/// JSON object matching `schemas/tier1_feature_vector.schema.json`.
/// Production ONNX inference consumes `features` in this exact index order.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tier1FeatureVector {
    pub features: [f32; TIER1_FEATURE_COUNT],
}

impl Default for Tier1FeatureVector {
    fn default() -> Self {
        Self {
            features: [0.0; TIER1_FEATURE_COUNT],
        }
    }
}

impl Tier1FeatureVector {
    pub fn from_array(features: [f32; TIER1_FEATURE_COUNT]) -> Self {
        Self { features }
    }

    pub fn as_array(&self) -> &[f32; TIER1_FEATURE_COUNT] {
        &self.features
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictLevel {
    Benign,
    Suspicious,
    Malicious,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MitreTactic {
    None,
    Execution,
    Persistence,
    PrivilegeEscalation,
    DefenseEvasion,
    CredentialAccess,
    Discovery,
    CommandAndControl,
    Exfiltration,
    ImpactRansomware,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainmentAction {
    LogOnly,
    PromptUser,
    SuspendProcessTree,
    BlockOutboundIp,
    QuarantineFile,
}

/// Fixed Tier 2 action set. The SLM may only emit these five values.
/// This is the same locked enum as [`ContainmentAction`].
pub type RecommendedAction = ContainmentAction;

impl ContainmentAction {
    /// Every action the Tier 2 grammar and JSON schema allow.
    pub const ALL: [Self; 5] = [
        Self::LogOnly,
        Self::PromptUser,
        Self::SuspendProcessTree,
        Self::BlockOutboundIp,
        Self::QuarantineFile,
    ];

    /// Schema / GBNF string for this action.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::LogOnly => "log_only",
            Self::PromptUser => "prompt_user",
            Self::SuspendProcessTree => "suspend_process_tree",
            Self::BlockOutboundIp => "block_outbound_ip",
            Self::QuarantineFile => "quarantine_file",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tier2TriageVerdict {
    pub verdict: VerdictLevel,
    pub confidence: f32,
    pub mitre_tactic: MitreTactic,
    pub recommended_action: ContainmentAction,
    pub plain_english_summary: String,
    pub key_indicators: Vec<String>,
}

impl Tier2TriageVerdict {
    /// Schema bounds that serde alone does not enforce.
    pub fn validate(&self) -> Result<(), String> {
        if !(0.0..=1.0).contains(&self.confidence) {
            return Err(format!(
                "confidence {} is outside 0.0..=1.0",
                self.confidence
            ));
        }
        if self.plain_english_summary.chars().count() > 280 {
            return Err("plain_english_summary exceeds 280 characters".to_string());
        }
        if !(1..=4).contains(&self.key_indicators.len()) {
            return Err(format!(
                "key_indicators length {} is outside 1..=4",
                self.key_indicators.len()
            ));
        }
        for (idx, indicator) in self.key_indicators.iter().enumerate() {
            if indicator.chars().count() > 120 {
                return Err(format!("key_indicators[{idx}] exceeds 120 characters"));
            }
        }
        Ok(())
    }
}

/// Shannon entropy of a byte buffer, clamped to the schema range 0.0..=8.0.
pub fn shannon_entropy(data: &[u8]) -> f32 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f32;
    let entropy: f32 = counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f32 / len;
            -p * p.log2()
        })
        .sum();
    entropy.clamp(0.0, 8.0)
}

/// Sanitizes untrusted telemetry strings before inserting into XML-delimited LLM prompts.
pub fn sanitize_for_prompt(input: &str, max_len: usize) -> String {
    let cleaned: String = input
        .chars()
        .filter(|c| !c.is_control() || *c == ' ')
        .take(max_len)
        .collect();
    cleaned.replace('<', "[LT]").replace('>', "[GT]")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shannon_entropy_empty_is_zero() {
        assert_eq!(shannon_entropy(b""), 0.0);
    }

    #[test]
    fn shannon_entropy_constant_bytes_is_zero() {
        assert_eq!(shannon_entropy(&[0x41; 64]), 0.0);
    }

    #[test]
    fn shannon_entropy_uniform_alphabet_is_eight() {
        let data: Vec<u8> = (0..=255).collect();
        let entropy = shannon_entropy(&data);
        assert!((entropy - 8.0).abs() < 1e-5, "entropy={entropy}");
    }

    #[test]
    fn sanitize_for_prompt_strips_controls_and_xml_breakouts() {
        let raw = "ok\u{0007}<untrusted>\nmore>";
        let cleaned = sanitize_for_prompt(raw, 1024);
        assert_eq!(cleaned, "ok[LT]untrusted[GT]more[GT]");
    }

    #[test]
    fn integrity_level_numeric_matches_schema_map() {
        assert_eq!(IntegrityLevel::Untrusted.as_numeric(), 0.0);
        assert_eq!(IntegrityLevel::Low.as_numeric(), 1.0);
        assert_eq!(IntegrityLevel::Medium.as_numeric(), 2.0);
        assert_eq!(IntegrityLevel::High.as_numeric(), 3.0);
        assert_eq!(IntegrityLevel::System.as_numeric(), 5.0);
    }

    #[test]
    fn tier2_validate_rejects_out_of_range_confidence() {
        let verdict = Tier2TriageVerdict {
            verdict: VerdictLevel::Suspicious,
            confidence: 1.5,
            mitre_tactic: MitreTactic::Execution,
            recommended_action: ContainmentAction::PromptUser,
            plain_english_summary: "Encoded PowerShell launched from a user folder.".to_string(),
            key_indicators: vec!["encoded command".to_string()],
        };
        assert!(verdict.validate().is_err());
    }

    #[test]
    fn recommended_action_matches_locked_schema_strings() {
        let expected = [
            "log_only",
            "prompt_user",
            "suspend_process_tree",
            "block_outbound_ip",
            "quarantine_file",
        ];
        let actual: Vec<&str> = RecommendedAction::ALL.iter().map(|a| a.as_str()).collect();
        assert_eq!(actual, expected);
        for action in RecommendedAction::ALL {
            let json = serde_json::to_value(action).unwrap();
            assert_eq!(json, action.as_str());
        }
    }

    #[test]
    fn tier2_validate_accepts_schema_bounds() {
        let verdict = Tier2TriageVerdict {
            verdict: VerdictLevel::Malicious,
            confidence: 0.91,
            mitre_tactic: MitreTactic::ImpactRansomware,
            recommended_action: ContainmentAction::SuspendProcessTree,
            plain_english_summary: "A process wrote many high-entropy files in a few seconds."
                .to_string(),
            key_indicators: vec![
                "high-entropy writes".to_string(),
                "unsigned binary".to_string(),
            ],
        };
        assert!(verdict.validate().is_ok());
    }
}
