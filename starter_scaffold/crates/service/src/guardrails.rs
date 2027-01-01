//! Deterministic high-signal guardrail rules with a ransomware fast-path.
//!
//! Learning Mode logs anomalies without aggressive auto-blocking, except rule 4
//! which always marks an immediate `SuspendProcessTree` override before Tier 2.

use common::{
    is_lolbin_image, is_office_or_browser_image, shannon_entropy, ContainmentAction, ProcessInfo,
};

/// Command-line Shannon entropy threshold for encoded PowerShell.
pub const ENCODED_PS_ENTROPY_THRESHOLD: f32 = 4.5;
/// Existing files scrambled within the window that trip the ransomware
/// fast-path (`> 20`). New files never count, see `Dispatcher::judge_write`.
pub const RANSOMWARE_MUTATION_THRESHOLD: u32 = 20;
/// Average written-file entropy that trips the ransomware fast-path (`> 7.2`).
pub const RANSOMWARE_ENTROPY_THRESHOLD: f32 = 7.2;
/// Burst window used by the ransomware fast-path.
pub const RANSOMWARE_WINDOW_SECS: i64 = 3;

// Rule 1's parent/child image sets are common's canonical
// `OFFICE_OR_BROWSER_IMAGE_NAMES` / `LOLBIN_IMAGE_NAMES`, shared with the
// Tier 1 extractor. This module previously kept private copies that had
// drifted: the parents missed `msaccess.exe`/`visio.exe` and the children
// missed `pwsh.exe`/`cscript.exe`/`rundll32.exe`/`certutil.exe`, so those
// spawns scored in Tier 1 but never fired this deterministic rule.

/// One guardrail rule identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardrailRule {
    OfficeBrowserLolbinSpawn,
    EncodedPowershellEntropy,
    UnsignedUserWritablePath,
    RansomwareFastPath,
    CredentialAccess,
    PasswordDumpCommand,
    BackupDeletionCommand,
    DownloadAndRun,
    ProtectionTurnedOff,
}

impl GuardrailRule {
    pub fn id(self) -> &'static str {
        match self {
            Self::OfficeBrowserLolbinSpawn => "office_browser_lolbin_spawn",
            Self::EncodedPowershellEntropy => "encoded_powershell_entropy",
            Self::UnsignedUserWritablePath => "unsigned_user_writable_path",
            Self::RansomwareFastPath => "ransomware_fast_path",
            Self::CredentialAccess => "credential_access",
            Self::PasswordDumpCommand => "password_dump_command",
            Self::BackupDeletionCommand => "backup_deletion_command",
            Self::DownloadAndRun => "download_and_run",
            Self::ProtectionTurnedOff => "protection_turned_off",
        }
    }

    /// Rules that judge a command line, which stays the same for a process.
    pub(crate) fn is_attack_command(self) -> bool {
        matches!(
            self,
            Self::PasswordDumpCommand
                | Self::BackupDeletionCommand
                | Self::DownloadAndRun
                | Self::ProtectionTurnedOff
        )
    }

    pub fn severity(self) -> &'static str {
        match self {
            Self::RansomwareFastPath
            | Self::CredentialAccess
            | Self::PasswordDumpCommand
            | Self::BackupDeletionCommand => "critical",
            Self::EncodedPowershellEntropy
            | Self::OfficeBrowserLolbinSpawn
            | Self::DownloadAndRun
            | Self::ProtectionTurnedOff => "high",
            Self::UnsignedUserWritablePath => "medium",
        }
    }
}

/// Telemetry snapshot consumed by the rule engine.
#[derive(Debug, Clone)]
pub struct GuardrailObservation {
    pub process: ProcessInfo,
    pub parent_image_name: Option<String>,
    pub mutation_count_3s: u32,
    pub avg_entropy_3s: f32,
    pub opened_lsass_handle: bool,
}

/// One matched rule.
#[derive(Debug, Clone, PartialEq)]
pub struct GuardrailHit {
    pub rule: GuardrailRule,
    pub summary: String,
    pub fast_path_override: bool,
}

/// Combined decision after Learning Mode and allowlist policy.
#[derive(Debug, Clone, PartialEq)]
pub struct GuardrailDecision {
    pub hits: Vec<GuardrailHit>,
    pub action: ContainmentAction,
    pub fast_path_override: bool,
    pub learning_mode: bool,
}

impl GuardrailDecision {
    pub fn triggered(&self) -> bool {
        !self.hits.is_empty()
    }
}

/// Evaluates every rule against `observation`.
pub fn evaluate(observation: &GuardrailObservation, learning_mode: bool) -> GuardrailDecision {
    let mut hits = Vec::new();

    if let Some(hit) = rule_office_browser_lolbin(observation) {
        hits.push(hit);
    }
    if let Some(hit) = rule_encoded_powershell(observation) {
        hits.push(hit);
    }
    if let Some(hit) = rule_unsigned_user_writable(observation) {
        hits.push(hit);
    }
    if let Some(hit) = rule_ransomware_fast_path(observation) {
        hits.push(hit);
    }
    if let Some(hit) = rule_credential_access(observation) {
        hits.push(hit);
    }
    if let Some(command) = observation.process.command_line.as_deref() {
        let found = crate::attack_commands::matches(&observation.process.image_name, command);
        hits.extend(found.into_iter().map(|(rule, summary)| GuardrailHit {
            rule,
            summary: summary.to_string(),
            fast_path_override: false,
        }));
    }

    let ransomware = hits
        .iter()
        .any(|hit| hit.rule == GuardrailRule::RansomwareFastPath);
    let process = &observation.process;
    let protected = !hits.is_empty()
        && !crate::guard::may_hold(process.pid, &process.image_name, &process.image_path);

    let (action, fast_path_override) = if hits.is_empty() || protected {
        (ContainmentAction::LogOnly, false)
    } else if ransomware {
        (ContainmentAction::SuspendProcessTree, true)
    } else if learning_mode {
        (ContainmentAction::LogOnly, false)
    } else {
        (ContainmentAction::PromptUser, false)
    };

    GuardrailDecision {
        hits,
        action,
        fast_path_override,
        learning_mode,
    }
}

fn rule_office_browser_lolbin(observation: &GuardrailObservation) -> Option<GuardrailHit> {
    let parent = observation.parent_image_name.as_deref()?;
    if !is_office_or_browser(parent) {
        return None;
    }
    if !is_lolbin_child(&observation.process.image_name) {
        return None;
    }
    Some(GuardrailHit {
        rule: GuardrailRule::OfficeBrowserLolbinSpawn,
        summary: format!(
            "{} spawned {} ",
            file_name(parent),
            file_name(&observation.process.image_name)
        )
        .trim()
        .to_string(),
        fast_path_override: false,
    })
}

fn rule_encoded_powershell(observation: &GuardrailObservation) -> Option<GuardrailHit> {
    if !is_powershell(&observation.process.image_name) {
        return None;
    }
    let cmdline = observation.process.command_line.as_deref()?;
    if !has_encoded_command_flag(cmdline) {
        return None;
    }
    let entropy = shannon_entropy(cmdline.as_bytes());
    if entropy <= ENCODED_PS_ENTROPY_THRESHOLD {
        return None;
    }
    Some(GuardrailHit {
        rule: GuardrailRule::EncodedPowershellEntropy,
        summary: format!(
            "PowerShell encoded command with Shannon entropy {entropy:.2} > {ENCODED_PS_ENTROPY_THRESHOLD}"
        ),
        fast_path_override: false,
    })
}

fn rule_unsigned_user_writable(observation: &GuardrailObservation) -> Option<GuardrailHit> {
    if observation.process.is_signed {
        return None;
    }
    if !is_user_writable_exec_path(&observation.process.image_path) {
        return None;
    }
    Some(GuardrailHit {
        rule: GuardrailRule::UnsignedUserWritablePath,
        summary: format!(
            "Unsigned binary executing from {}",
            observation.process.image_path
        ),
        fast_path_override: false,
    })
}

/// The ransomware rule itself, shared with the collector's urgent lane.
pub(crate) fn is_ransomware_burst(mutation_count_3s: u32, avg_entropy_3s: f32) -> bool {
    mutation_count_3s > RANSOMWARE_MUTATION_THRESHOLD
        && avg_entropy_3s > RANSOMWARE_ENTROPY_THRESHOLD
}

fn rule_ransomware_fast_path(observation: &GuardrailObservation) -> Option<GuardrailHit> {
    if !is_ransomware_burst(observation.mutation_count_3s, observation.avg_entropy_3s) {
        return None;
    }
    Some(GuardrailHit {
        rule: GuardrailRule::RansomwareFastPath,
        summary: format!(
            "Scrambled {} existing files within {RANSOMWARE_WINDOW_SECS} seconds (randomness {:.2} of 8)",
            observation.mutation_count_3s, observation.avg_entropy_3s
        ),
        fast_path_override: true,
    })
}

fn rule_credential_access(observation: &GuardrailObservation) -> Option<GuardrailHit> {
    let vssadmin = observation
        .process
        .command_line
        .as_deref()
        .map(is_vssadmin_delete_shadows)
        .unwrap_or(false);
    if !observation.opened_lsass_handle && !vssadmin {
        return None;
    }
    let summary = if observation.opened_lsass_handle && vssadmin {
        "Process opened an lsass.exe handle and invoked vssadmin delete shadows".to_string()
    } else if observation.opened_lsass_handle {
        "Process opened a handle to lsass.exe".to_string()
    } else {
        "Process invoked vssadmin delete shadows".to_string()
    };
    Some(GuardrailHit {
        rule: GuardrailRule::CredentialAccess,
        summary,
        fast_path_override: false,
    })
}

pub fn is_office_or_browser(name_or_path: &str) -> bool {
    is_office_or_browser_image(name_or_path)
}

pub fn is_lolbin_child(name_or_path: &str) -> bool {
    is_lolbin_image(name_or_path)
}

pub fn is_powershell(name_or_path: &str) -> bool {
    let name = file_name(name_or_path);
    name.eq_ignore_ascii_case("powershell.exe") || name.eq_ignore_ascii_case("pwsh.exe")
}

pub fn has_encoded_command_flag(command_line: &str) -> bool {
    command_line.split_whitespace().any(|token| {
        let flag = token
            .trim_start_matches('-')
            .trim_start_matches('/')
            .split([':', '='])
            .next()
            .unwrap_or("")
            .to_ascii_lowercase();
        flag == "enc" || (flag.starts_with("enc") && "encodedcommand".starts_with(&flag))
    })
}

pub fn is_user_writable_exec_path(path: &str) -> bool {
    let normalized = normalize_windows_path(path);
    normalized.contains(r"\appdata\")
        || normalized.contains(r"\temp\")
        || normalized.contains(r"\users\public\")
        || normalized.starts_with(r"c:\users\public\")
}

pub fn is_vssadmin_delete_shadows(command_line: &str) -> bool {
    let lower = command_line.to_ascii_lowercase();
    lower.contains("vssadmin") && lower.contains("delete") && lower.contains("shadow")
}

fn file_name(name_or_path: &str) -> &str {
    name_or_path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(name_or_path)
        .trim()
}

fn normalize_windows_path(path: &str) -> String {
    path.replace('/', "\\").to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::IntegrityLevel;

    fn process(name: &str, path: &str, cmdline: Option<&str>, signed: bool) -> ProcessInfo {
        ProcessInfo {
            pid: 4242,
            ppid: 1000,
            image_name: name.to_string(),
            image_path: path.to_string(),
            command_line: cmdline.map(ToString::to_string),
            sha256: None,
            is_signed: signed,
            signer_name: None,
            integrity_level: Some(IntegrityLevel::Medium),
            lineage: Vec::new(),
        }
    }

    fn observation(process: ProcessInfo) -> GuardrailObservation {
        GuardrailObservation {
            process,
            parent_image_name: None,
            mutation_count_3s: 0,
            avg_entropy_3s: 0.0,
            opened_lsass_handle: false,
        }
    }

    #[test]
    fn rule1_office_spawning_powershell() {
        let mut obs = observation(process(
            "powershell.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Some("powershell.exe"),
            true,
        ));
        obs.parent_image_name = Some("winword.exe".to_string());
        let decision = evaluate(&obs, false);
        assert!(decision
            .hits
            .iter()
            .any(|hit| hit.rule == GuardrailRule::OfficeBrowserLolbinSpawn));
        assert_eq!(decision.action, ContainmentAction::PromptUser);
    }

    #[test]
    fn rule1_browser_spawning_mshta() {
        let mut obs = observation(process(
            "mshta.exe",
            r"C:\Windows\System32\mshta.exe",
            Some("mshta.exe"),
            true,
        ));
        obs.parent_image_name =
            Some(r"C:\Program Files\Google\Chrome\Application\chrome.exe".into());
        let decision = evaluate(&obs, true);
        assert!(decision.triggered());
        assert_eq!(decision.action, ContainmentAction::LogOnly);
        assert!(!decision.fast_path_override);
    }

    #[test]
    fn rule1_covers_every_canonical_parent_and_lolbin_child() {
        // Regression for the set drift fixed by moving both lists to
        // common: msaccess.exe/visio.exe parents and pwsh/cscript/
        // rundll32/certutil children previously never fired rule 1.
        for parent in common::OFFICE_OR_BROWSER_IMAGE_NAMES {
            for child in common::LOLBIN_IMAGE_NAMES {
                let mut obs = observation(process(
                    child,
                    r"C:\Windows\System32\child.exe",
                    Some(child),
                    true,
                ));
                obs.parent_image_name = Some(parent.to_string());
                assert!(
                    evaluate(&obs, false)
                        .hits
                        .iter()
                        .any(|hit| hit.rule == GuardrailRule::OfficeBrowserLolbinSpawn),
                    "expected rule 1 for {parent} -> {child}"
                );
            }
        }
    }

    #[test]
    fn rule1_ignores_explorer_parent() {
        let mut obs = observation(process(
            "cmd.exe",
            r"C:\Windows\System32\cmd.exe",
            Some("cmd.exe"),
            true,
        ));
        obs.parent_image_name = Some("explorer.exe".to_string());
        assert!(!evaluate(&obs, false).triggered());
    }

    #[test]
    fn rule2_encoded_powershell_high_entropy() {
        let payload = "SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkALgBEAG8AdwBuAGwAbwBhAGQAUwB0AHIAaQBuAGcAKAAnAGgAdAB0AHAAOgAvAC8AZQB4AGEAbQBwAGwAZQAuAHQAZQBzAHQALwBhACcAKQA=";
        let cmdline = format!("powershell.exe -NoP -W Hidden -enc {payload}");
        assert!(shannon_entropy(cmdline.as_bytes()) > ENCODED_PS_ENTROPY_THRESHOLD);
        let obs = observation(process(
            "powershell.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Some(&cmdline),
            true,
        ));
        let decision = evaluate(&obs, false);
        assert!(decision
            .hits
            .iter()
            .any(|hit| hit.rule == GuardrailRule::EncodedPowershellEntropy));
    }

    #[test]
    fn rule2_requires_encoded_flag_and_entropy() {
        let low = observation(process(
            "powershell.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Some("powershell.exe -enc AAAA"),
            true,
        ));
        assert!(!evaluate(&low, false)
            .hits
            .iter()
            .any(|hit| hit.rule == GuardrailRule::EncodedPowershellEntropy));

        let encoding_flag = observation(process(
            "powershell.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            Some("powershell.exe -encoding utf8 Get-Process"),
            true,
        ));
        assert!(!has_encoded_command_flag(
            encoding_flag.process.command_line.as_deref().unwrap()
        ));
    }

    #[test]
    fn rule3_unsigned_temp_appdata_public() {
        for path in [
            r"C:\Users\Kshot\AppData\Local\Temp\dropper.exe",
            r"C:\Users\Kshot\AppData\Roaming\dropper.exe",
            r"C:\Users\Public\dropper.exe",
        ] {
            let obs = observation(process("dropper.exe", path, Some("dropper.exe"), false));
            let decision = evaluate(&obs, false);
            assert!(
                decision
                    .hits
                    .iter()
                    .any(|hit| hit.rule == GuardrailRule::UnsignedUserWritablePath),
                "expected rule 3 for {path}"
            );
        }
    }

    #[test]
    fn rule3_ignores_signed_or_program_files() {
        let signed = observation(process(
            "dropper.exe",
            r"C:\Users\Public\dropper.exe",
            None,
            true,
        ));
        assert!(!evaluate(&signed, false).triggered());

        let program_files = observation(process(
            "app.exe",
            r"C:\Program Files\Vendor\app.exe",
            None,
            false,
        ));
        assert!(!evaluate(&program_files, false).triggered());
    }

    #[test]
    fn rule4_ransomware_fast_path_overrides_learning_mode() {
        let mut obs = observation(process(
            "locker.exe",
            r"C:\Users\Public\locker.exe",
            Some("locker.exe"),
            false,
        ));
        obs.mutation_count_3s = 21;
        obs.avg_entropy_3s = 7.21;
        let decision = evaluate(&obs, true);
        assert!(decision.fast_path_override);
        assert_eq!(decision.action, ContainmentAction::SuspendProcessTree);
        assert!(decision
            .hits
            .iter()
            .any(|hit| hit.rule == GuardrailRule::RansomwareFastPath));
    }

    #[test]
    fn rule4_requires_strict_thresholds() {
        let mut obs = observation(process("writer.exe", r"C:\Tools\writer.exe", None, true));
        obs.mutation_count_3s = 20;
        obs.avg_entropy_3s = 7.9;
        assert!(!evaluate(&obs, false)
            .hits
            .iter()
            .any(|hit| hit.rule == GuardrailRule::RansomwareFastPath));

        obs.mutation_count_3s = 80;
        obs.avg_entropy_3s = 7.2;
        assert!(!evaluate(&obs, false)
            .hits
            .iter()
            .any(|hit| hit.rule == GuardrailRule::RansomwareFastPath));
    }

    #[test]
    fn rule5_lsass_handle_and_vssadmin() {
        let mut lsass = observation(process(
            "mimikatz.exe",
            r"C:\Users\Public\mimikatz.exe",
            Some("mimikatz.exe"),
            false,
        ));
        lsass.opened_lsass_handle = true;
        let decision = evaluate(&lsass, false);
        assert!(decision
            .hits
            .iter()
            .any(|hit| hit.rule == GuardrailRule::CredentialAccess));

        let vss = observation(process(
            "vssadmin.exe",
            r"C:\Windows\System32\vssadmin.exe",
            Some("vssadmin.exe delete shadows /all /quiet"),
            true,
        ));
        assert!(evaluate(&vss, true)
            .hits
            .iter()
            .any(|hit| hit.rule == GuardrailRule::CredentialAccess));
        assert_eq!(evaluate(&vss, true).action, ContainmentAction::LogOnly);
    }

    #[test]
    fn protected_os_process_is_never_suspended() {
        let mut obs = observation(process(
            "lsass.exe",
            r"C:\Windows\System32\lsass.exe",
            Some("lsass.exe"),
            true,
        ));
        obs.mutation_count_3s = 80;
        obs.avg_entropy_3s = 7.8;
        let decision = evaluate(&obs, false);
        assert!(decision.triggered());
        assert_eq!(decision.action, ContainmentAction::LogOnly);
        assert!(!decision.fast_path_override);
    }

    #[test]
    fn protected_kernel_pids_are_never_suspended() {
        for pid in [0_u32, 4] {
            let mut proc = process(
                "locker.exe",
                r"C:\Users\Public\locker.exe",
                Some("locker.exe"),
                false,
            );
            proc.pid = pid;
            let mut obs = observation(proc);
            obs.mutation_count_3s = 80;
            obs.avg_entropy_3s = 7.8;
            let decision = evaluate(&obs, false);
            assert!(decision.triggered());
            assert_eq!(decision.action, ContainmentAction::LogOnly);
            assert!(!decision.fast_path_override);
        }
    }

    #[test]
    fn encoded_flag_accepts_powershell_prefixes() {
        assert!(has_encoded_command_flag("powershell -enc AAAA"));
        assert!(has_encoded_command_flag("powershell -EncodedCommand AAAA"));
        assert!(has_encoded_command_flag("powershell -enco AAAA"));
        assert!(!has_encoded_command_flag("powershell -encoding utf8"));
        assert!(!has_encoded_command_flag("powershell Get-Process"));
    }
}
