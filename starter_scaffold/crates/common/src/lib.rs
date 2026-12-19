use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventType {
    ProcessStart,
    ProcessStop,
    FileWriteBurst,
    NetworkConnect,
    DnsQuery,
    PowershellScriptBlock,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrityLevel {
    Untrusted,
    Low,
    Medium,
    High,
    System,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub image_name: String,
    pub image_path: String,
    pub command_line: String,
    pub sha256: Option<String>,
    pub is_signed: bool,
    pub signer_name: Option<String>,
    pub integrity_level: IntegrityLevel,
    pub lineage: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WindowMetrics60s {
    pub child_processes_spawned: u32,
    pub files_modified_count: u32,
    pub files_renamed_count: u32,
    pub avg_written_file_entropy: f32,
    pub unique_external_ips: u32,
    pub outbound_bytes_total: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkDetail {
    pub remote_ip: String,
    pub remote_port: u16,
    pub protocol: String,
    pub dns_domain: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryEvent {
    pub event_id: Uuid,
    pub timestamp_utc: DateTime<Utc>,
    pub event_type: EventType,
    pub process: ProcessInfo,
    pub metrics_window_60s: WindowMetrics60s,
    pub network_detail: Option<NetworkDetail>,
}

/// Exact 20-element feature vector matching schemas/tier1_feature_vector.schema.json
pub type Tier1FeatureVector = [f32; 20];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum VerdictLevel {
    Benign,
    Suspicious,
    Malicious,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ContainmentAction {
    LogOnly,
    PromptUser,
    SuspendProcessTree,
    BlockOutboundIp,
    QuarantineFile,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Tier2TriageVerdict {
    pub verdict: VerdictLevel,
    pub confidence: f32,
    pub mitre_tactic: MitreTactic,
    pub recommended_action: ContainmentAction,
    pub plain_english_summary: String,
    pub key_indicators: Vec<String>,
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
