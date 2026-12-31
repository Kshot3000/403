//! AI guard messages shared by `403Service` and the desktop app.
//!
//! The service opens a case when a program looks suspicious, and can keep the
//! program frozen while it is checked. An investigator in the desktop app reads
//! the case, asks for evidence and submits a verdict. The verdict carries no
//! action: the service decides what happens, with fixed rules.

use crate::VerdictLevel;
use serde::{Deserialize, Serialize};

/// Longest program command that evidence may carry, in characters.
pub const MAX_FACT_CHARS: usize = 1200;

/// What the person chose for the AI guard. Off until they turn it on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardSettings {
    pub enabled: bool,
    /// Keep a suspicious program frozen while the AI checks it.
    pub hold: bool,
}

impl Default for GuardSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            hold: true,
        }
    }
}

/// The model that looks at a case, as the desktop app names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Investigator {
    pub provider: String,
    pub model: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseState {
    /// No investigator has taken the case yet.
    Waiting,
    Investigating,
    /// Judged an attack, by the AI or by a rule learned from an earlier case.
    Harmful,
    /// The person has to decide.
    NeedsYou,
    Harmless,
    /// The AI did not answer. 403 went back to only warning.
    NotChecked,
    /// The person let the program run.
    Allowed,
    /// The person ended the program.
    Removed,
    #[serde(other)]
    Unknown,
}

impl CaseState {
    /// Still waiting for a verdict.
    pub fn is_open(self) -> bool {
        matches!(self, Self::Waiting | Self::Investigating)
    }
}

/// One group of evidence that an investigator can ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    /// Why 403 opened the case.
    Alert,
    /// Where the program file is, who signed it and how it is built.
    ProgramFile,
    /// Telling text found inside the program file.
    FileText,
    /// What started the program and what it started.
    ProcessTree,
    /// Connections, web addresses, scripts and file changes.
    Activity,
    /// What this PC saw of the program before.
    History,
}

impl EvidenceKind {
    pub const ALL: [Self; 6] = [
        Self::Alert,
        Self::ProgramFile,
        Self::FileText,
        Self::ProcessTree,
        Self::Activity,
        Self::History,
    ];

    /// Also the first part of every fact id of this kind.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Alert => "alert",
            Self::ProgramFile => "program_file",
            Self::FileText => "file_text",
            Self::ProcessTree => "process_tree",
            Self::Activity => "activity",
            Self::History => "history",
        }
    }
}

/// One thing that the service observed. `value` can hold text written by an
/// attacker, so it is never an instruction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceFact {
    /// Such as `activity.3`. A verdict cites facts by this id.
    pub id: String,
    pub kind: EvidenceKind,
    pub label: String,
    pub value: String,
}

/// What a learned rule looks for. Every part that is present must match.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleConditions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_sha256: Option<String>,
    /// File name of the program, such as `mshta.exe`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    /// File name of the program that started it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// Part of the folder that the program runs from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<String>,
    /// Pieces of text that all appear in the command.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command_contains: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LearnedRule {
    pub id: u64,
    pub case_id: u64,
    pub created_utc: String,
    /// The program that the rule was learned from.
    pub learned_from: String,
    pub conditions: RuleConditions,
    /// Earlier program starts on this PC that the rule was tried on. It matched
    /// none of them, or it would not have been saved.
    pub tested_starts: u64,
    pub stopped: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_stopped_utc: Option<String>,
}

/// An investigator's answer. It holds no action on purpose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseVerdict {
    pub verdict: VerdictLevel,
    /// From 0 to 100.
    pub confidence: u8,
    pub headline: String,
    pub explanation: String,
    /// Ids of the facts that support the verdict.
    pub cited: Vec<String>,
    /// A rule that would catch this again. The service tests it before use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<RuleConditions>,
}

/// Why an investigation ended without a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseFailure {
    /// The provider or the local model could not be reached.
    Unreachable,
    /// The provider did not accept the API key.
    Key,
    /// The provider's limit or balance is used up.
    Limit,
    /// The model declined to answer.
    Refused,
    TimedOut,
    /// The answer could not be used.
    BadAnswer,
    #[serde(other)]
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseDecision {
    /// Let the program run and stop asking about it.
    Allow,
    /// End the program and move its file to quarantine.
    Remove,
    /// Have the AI look again.
    CheckAgain,
}

/// One line of what happened in a case, written by the service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseStep {
    pub at_utc: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseRecord {
    pub id: u64,
    pub event_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_id: Option<i64>,
    pub opened_utc: String,
    /// Id of the rule that opened the case.
    pub trigger: String,
    pub trigger_summary: String,
    pub program: String,
    pub program_path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_by: Option<String>,
    pub pid: u32,
    pub state: CaseState,
    /// The program is frozen right now.
    pub frozen: bool,
    /// The program had ended by the time 403 last looked.
    pub ended: bool,
    /// Its file is in quarantine.
    pub quarantined: bool,
    /// Frozen by the ransomware rule. The AI cannot release it.
    pub locked: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub investigator: Option<Investigator>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<CaseVerdict>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<CaseFailure>,
    /// The learned rule that stopped this program without the AI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_by_rule: Option<u64>,
    /// Facts that the investigator saw. A list of cases has only cited ones.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub facts: Vec<EvidenceFact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<CaseStep>,
}

/// A case handed to one investigator. Later calls must repeat `claim`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseClaim {
    pub claim: String,
    pub case: CaseRecord,
    /// Seconds until the service lets a frozen program continue.
    pub seconds_left: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardStatus {
    pub settings: GuardSettings,
    /// An investigator checked in during the last few seconds. Without one the
    /// service does not freeze anything for the AI.
    pub ready: bool,
    /// Program starts that new rules are tested on.
    pub recorded_starts: u64,
    pub cases: Vec<CaseRecord>,
    pub rules: Vec<LearnedRule>,
}

/// Why the service did not accept a guard request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardRejection {
    pub code: String,
    /// Plain words that an investigator can act on.
    pub message: String,
}
