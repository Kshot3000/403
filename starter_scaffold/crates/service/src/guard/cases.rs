//! Cases, and the fixed rules for what happens in them.
//!
//! An AI reads files and commands that an attacker wrote, so its answer is
//! treated as advice. What it can cause is limited here:
//!
//! - It never picks an action. It says how sure it is and which facts it used.
//! - "Harmless" only releases a program that was frozen for the AI to look at.
//!   A program frozen by the ransomware rule stays frozen.
//! - "Harmful" needs two facts that the service itself collected, and leads
//!   only to steps that one click undoes. Ending a program is up to the person.
//! - No answer in time releases the program, as if the AI guard were off.

use super::evidence::{self, clean, FileQuestion};
use super::journal::Journal;
use super::rules::{self, Seen};
use super::store::GuardStore;
use crate::baseline::NewAlert;
use crate::guardrails::GuardrailRule;
use crate::pipeline::PipelineOutcome;
use crate::runtime::{ServiceRuntime, SharedRuntime};
use anyhow::{anyhow, Result};
use chrono::{DateTime, Duration, Utc};
use common::guard::*;
use common::{
    is_protected_containment_target, is_protected_os_process, process_file_name, ContainmentAction,
    ContainmentLedgerRecord, ContainmentLedgerStatus, EventType, TelemetryEvent, VerdictLevel,
};
use containment::ProcessController;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use uuid::Uuid;

/// A program is never frozen longer than this without a verdict.
const HOLD_SECONDS: i64 = 180;
/// The desktop app checks in every few seconds.
const READY_SECONDS: i64 = 15;
/// After this long, a case without a verdict is closed.
const GIVE_UP_MINUTES: i64 = 15;
/// Limits what a hosted model can cost, and how often programs are frozen.
const CASES_PER_HOUR: usize = 20;
/// The same thing is not looked at again so soon after an open question.
const REPEAT_MINUTES: i64 = 10;
/// How sure the AI must be before 403 acts on its answer.
const SURE: u8 = 70;
const MAX_HEADLINE_CHARS: usize = 140;
const MAX_EXPLANATION_CHARS: usize = 900;
const MAX_CITED: usize = 10;
const LISTED_CASES: usize = 40;

/// Windows programs that the desktop or many other programs depend on.
const NEVER_HELD: &[&str] = &[
    "explorer.exe",
    "svchost.exe",
    "dwm.exe",
    "sihost.exe",
    "fontdrvhost.exe",
    "taskhostw.exe",
    "runtimebroker.exe",
    "conhost.exe",
    "logonui.exe",
    "consent.exe",
    "trustedinstaller.exe",
    "tiworker.exe",
];

/// A case with what only the service needs to know about it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Case {
    pub record: CaseRecord,
    pub opened: DateTime<Utc>,
    /// Start of the program's run, or the first event seen from it.
    pub started: DateTime<Utc>,
    pub claim: Option<String>,
    pub fingerprint: String,
    pub sha256: Option<String>,
    pub signed: bool,
    pub signer: Option<String>,
    /// Ledger ids of the freezes that belong to this case.
    pub holds: Vec<String>,
    pub quarantine: Option<String>,
    /// Frozen after an earlier look, so a failed second look must not free it.
    pub keep_frozen: bool,
}

impl Case {
    /// 403 may let it continue by itself when the AI does not answer.
    fn releases_itself(&self) -> bool {
        self.record.frozen && !self.record.locked && !self.keep_frozen
    }

    fn step(&mut self, now: DateTime<Utc>, text: impl Into<String>) {
        self.record.steps.push(CaseStep {
            at_utc: now.to_rfc3339(),
            text: text.into(),
        });
    }

    fn seen(&self) -> Seen<'_> {
        Seen {
            path: &self.record.program_path,
            parent: self.record.started_by.as_deref().unwrap_or(""),
            command: self.record.command.as_deref().unwrap_or(""),
            sha256: self.sha256.as_deref(),
        }
    }

    /// Only an unsigned program outside the Windows folder is its own culprit.
    /// A Windows tool is innocent of what it was told to do.
    fn file_is_culprit(&self) -> bool {
        !self.signed && !evidence::in_windows_folder(&self.record.program_path)
    }

    fn list_view(&self) -> CaseRecord {
        let mut record = self.record.clone();
        let cited = record.verdict.as_ref().map(|verdict| &verdict.cited);
        let keep = |fact: &EvidenceFact| cited.is_some_and(|cited| cited.contains(&fact.id));
        let facts = std::mem::take(&mut record.facts);
        let facts = facts.into_iter().filter(keep).collect();
        record.facts = facts;
        record
    }
}

pub struct Guard {
    pub(super) store: GuardStore,
    pub(super) journal: Journal,
    /// Oldest first.
    pub(super) cases: Vec<Case>,
    rules: Vec<LearnedRule>,
    settings: GuardSettings,
    checked_in: Option<DateTime<Utc>>,
}

impl Guard {
    pub(crate) fn open(folder: &Path) -> Result<Self> {
        Self::with_store(GuardStore::open(folder)?)
    }

    /// Forgets everything when the service stops.
    pub fn in_memory() -> Result<Self> {
        Self::with_store(GuardStore::in_memory()?)
    }

    fn with_store(store: GuardStore) -> Result<Self> {
        Ok(Self {
            journal: Journal::default(),
            cases: store.cases()?,
            rules: store.rules()?,
            settings: store.settings()?,
            checked_in: None,
            store,
        })
    }

    fn ready(&self, now: DateTime<Utc>) -> bool {
        self.checked_in
            .is_some_and(|at| (now - at).num_seconds().abs() <= READY_SECONDS)
    }

    fn position(&self, id: u64) -> Option<usize> {
        self.cases.iter().position(|case| case.record.id == id)
    }

    fn save(&self, index: usize) -> Result<()> {
        self.store.save_case(&self.cases[index])
    }

    pub(crate) fn prune(&self, now: DateTime<Utc>) -> Result<()> {
        self.store.prune(now)
    }
}

fn reject(code: &str, message: impl Into<String>) -> GuardRejection {
    GuardRejection {
        code: code.to_string(),
        message: message.into(),
    }
}

fn internal(err: anyhow::Error) -> GuardRejection {
    tracing::warn!(error = %err, "AI guard request failed");
    reject("internal", "403 could not do that")
}

type Answer<T> = std::result::Result<T, GuardRejection>;

/// The same thing happening again: the same file, or the same command.
fn fingerprint(trigger: &str, event: &TelemetryEvent, parent: Option<&str>) -> String {
    let process = &event.process;
    let about_file = matches!(
        trigger,
        crate::file_scan::RULE_ID | "unsigned_user_writable_path"
    );
    let parts = match (about_file, process.sha256.as_deref()) {
        (true, Some(sha)) => ["file", sha, "", ""],
        (true, None) => ["path", process.image_path.as_str(), "", ""],
        (false, sha) => [
            sha.unwrap_or(&process.image_path),
            trigger,
            parent.unwrap_or(""),
            process.command_line.as_deref().unwrap_or(""),
        ],
    };
    let mut hash = Sha256::new();
    for part in parts {
        hash.update((part.len() as u64).to_le_bytes());
        hash.update(part);
    }
    hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Freezing these would lock the PC or 403 itself, which helps nobody.
pub(crate) fn may_hold(pid: u32, name: &str, path: &str) -> bool {
    if is_protected_containment_target(pid, name) || is_protected_os_process(path) {
        return false;
    }
    let name = process_file_name(name);
    if evidence::in_windows_folder(path)
        && NEVER_HELD
            .iter()
            .any(|safe| safe.eq_ignore_ascii_case(name))
    {
        return false;
    }
    // 403 itself, which has to stay able to undo a freeze.
    let ours = std::env::current_exe().ok();
    let ours = ours.as_deref().and_then(Path::parent);
    let theirs = crate::etw_collector::kernel_file::resolve_sample_path(path);
    let theirs = theirs.as_deref().and_then(Path::parent);
    cfg!(not(windows)) || ours.is_none() || ours != theirs
}

struct Trigger<'a> {
    rule: &'a str,
    summary: &'a str,
    alert_id: Option<i64>,
    /// Strong enough to freeze the program while the AI looks.
    strong: bool,
}

/// The event with its file's hash, and its path with a drive letter.
fn readable(event: &TelemetryEvent) -> TelemetryEvent {
    let mut event = crate::image_hash::event_with_image_sha256(event).into_owned();
    event.process.image_path = evidence::drive_path(&event.process.image_path).into_owned();
    event
}

/// Called for every event, after the rules have run.
pub(crate) fn after_event(
    runtime: &mut ServiceRuntime,
    event: &TelemetryEvent,
    parent: Option<&str>,
    outcome: &PipelineOutcome,
    running: bool,
    now: DateTime<Utc>,
) -> Result<()> {
    if !runtime.guard.settings.enabled {
        return Ok(());
    }
    runtime.guard.journal.record(event);
    if event.event_type == EventType::ProcessStop {
        return program_ended(runtime, event.process.pid, now);
    }
    // Most events are neither a start nor an alert.
    if event.event_type != EventType::ProcessStart && outcome.decision.hits.is_empty() {
        return Ok(());
    }
    let containment = outcome.containment.as_ref();
    let event = &readable(event);
    if event.event_type == EventType::ProcessStart {
        runtime.guard.store.record_start(
            &event.process.image_path,
            parent.unwrap_or(""),
            event.process.command_line.as_deref().unwrap_or(""),
            now,
        )?;
        if containment.is_none() && stop_known(runtime, event, parent, running, now)? {
            return Ok(());
        }
    }
    let Some(hit) =
        outcome
            .decision
            .hits
            .iter()
            .max_by_key(|hit| match (hit.rule, hit.rule.severity()) {
                (GuardrailRule::RansomwareFastPath, _) => 3,
                (_, "critical") => 2,
                (_, "high") => 1,
                _ => 0,
            })
    else {
        return Ok(());
    };
    let trigger = Trigger {
        rule: hit.rule.id(),
        summary: &hit.summary,
        alert_id: outcome.alert_ids.first().copied(),
        strong: hit.rule.severity() != "medium",
    };
    open_case(runtime, event, parent, trigger, containment, running, now)
}

fn program_ended(runtime: &mut ServiceRuntime, pid: u32, now: DateTime<Utc>) -> Result<()> {
    let guard = &mut runtime.guard;
    let Some(program) = guard.journal.get(pid) else {
        return Ok(());
    };
    let found = guard.cases.iter().rposition(|case| {
        case.record.pid == pid && case.started == program.started && !case.record.ended
    });
    if let Some(index) = found {
        let case = &mut guard.cases[index];
        case.record.ended = true;
        case.record.frozen = false;
        case.step(now, "The program ended");
        guard.save(index)?;
    }
    Ok(())
}

/// Called when the file model dislikes a program file.
pub(crate) fn after_file_alert(
    runtime: &mut ServiceRuntime,
    event: &TelemetryEvent,
    summary: &str,
    alert_id: i64,
    now: DateTime<Utc>,
) -> Result<()> {
    if !runtime.guard.settings.enabled {
        return Ok(());
    }
    let running = runtime
        .guard
        .journal
        .same_run(event.process.pid, event.timestamp_utc)
        .is_some_and(|program| program.ended.is_none());
    let parent = event.process.lineage.iter().rev().nth(1).cloned();
    let event = &readable(event);
    let trigger = Trigger {
        rule: crate::file_scan::RULE_ID,
        summary,
        alert_id: Some(alert_id),
        strong: true,
    };
    open_case(
        runtime,
        event,
        parent.as_deref(),
        trigger,
        None,
        running,
        now,
    )
}

fn new_case(
    guard: &Guard,
    event: &TelemetryEvent,
    parent: Option<&str>,
    trigger: &Trigger<'_>,
    running: bool,
    now: DateTime<Utc>,
) -> Result<Case> {
    let process = &event.process;
    let started = guard
        .journal
        .get(process.pid)
        .map_or(event.timestamp_utc, |program| program.started);
    Ok(Case {
        record: CaseRecord {
            id: guard.store.new_case_id()?,
            event_id: event.event_id.to_string(),
            alert_id: trigger.alert_id,
            opened_utc: now.to_rfc3339(),
            trigger: trigger.rule.to_string(),
            trigger_summary: clean(trigger.summary, MAX_FACT_CHARS),
            program: clean(&process.image_name, 260),
            program_path: process.image_path.clone(),
            command: process.command_line.clone(),
            started_by: parent.map(ToString::to_string),
            pid: process.pid,
            state: CaseState::Waiting,
            frozen: false,
            ended: !running,
            quarantined: false,
            locked: false,
            investigator: None,
            verdict: None,
            failure: None,
            stopped_by_rule: None,
            facts: Vec::new(),
            steps: Vec::new(),
        },
        opened: now,
        started,
        claim: None,
        fingerprint: fingerprint(trigger.rule, event, parent),
        sha256: process.sha256.clone(),
        signed: process.is_signed,
        signer: process.signer_name.clone(),
        holds: Vec::new(),
        quarantine: None,
        keep_frozen: false,
    })
}

#[allow(clippy::too_many_arguments)]
fn open_case(
    runtime: &mut ServiceRuntime,
    event: &TelemetryEvent,
    parent: Option<&str>,
    trigger: Trigger<'_>,
    containment: Option<&ContainmentLedgerRecord>,
    running: bool,
    now: DateTime<Utc>,
) -> Result<()> {
    let ransomware = trigger.rule == GuardrailRule::RansomwareFastPath.id();
    let guard = &mut runtime.guard;
    let same_run = |case: &Case| {
        case.record.pid == event.process.pid
            && guard
                .journal
                .get(event.process.pid)
                .is_some_and(|program| program.started == case.started)
    };
    if let Some(index) = guard.cases.iter().rposition(same_run) {
        // One case for each run of a program. Ransomware is the exception: it
        // takes the decision to release away from the AI.
        let case = &mut guard.cases[index];
        if !ransomware || case.record.locked {
            return Ok(());
        }
        if case.record.frozen || containment.is_some() {
            if let Some(action) = containment {
                case.holds.push(action.action_id.clone());
            }
            case.record.frozen = true;
            case.record.locked = true;
            case.record.trigger = trigger.rule.to_string();
            case.record.trigger_summary = trigger.summary.to_string();
            if !case.record.state.is_open() {
                case.record.state = CaseState::Waiting;
                case.record.verdict = None;
                case.claim = None;
                case.opened = now;
            }
            case.step(
                now,
                "The ransomware rule stopped it. Only you can let it continue",
            );
            guard.save(index)?;
        }
        return Ok(());
    }
    if ransomware && containment.is_none() {
        // Released by the person, protected, or already gone.
        return Ok(());
    }

    let mut case = new_case(guard, event, parent, &trigger, running, now)?;
    if !ransomware {
        let recent = now - Duration::minutes(REPEAT_MINUTES);
        let repeat = guard.cases.iter().any(|other| {
            other.fingerprint == case.fingerprint
                && (other.record.state.is_open() || other.opened > recent)
        });
        let hour = now - Duration::hours(1);
        let busy = guard.cases.iter().filter(|case| case.opened > hour).count() >= CASES_PER_HOUR;
        if repeat || busy || guard.store.is_cleared(&case.fingerprint, now)? {
            if busy {
                tracing::warn!(
                    proc = %event.process.image_name,
                    "Too many cases in the last hour, so the AI guard skips this one"
                );
            }
            return Ok(());
        }
    }
    case.step(now, format!("403 noticed it: {}", trigger.summary));
    let hold = trigger.strong
        && guard.settings.hold
        && guard.ready(now)
        && running
        // The person let this run of it continue.
        && !runtime.engine.process_mut().is_released(event.process.pid);
    if let Some(action) = containment {
        case.holds.push(action.action_id.clone());
        case.record.frozen = true;
        case.record.locked = ransomware;
        case.step(now, "Frozen right away by the ransomware rule");
    } else if hold && freeze(runtime, &mut case, now) {
        case.step(now, "Frozen while the AI checks it");
    }
    keep(runtime, case)
}

fn keep(runtime: &mut ServiceRuntime, case: Case) -> Result<()> {
    let guard = &mut runtime.guard;
    guard.store.save_case(&case)?;
    guard.cases.push(case);
    if guard.cases.len() > 200 {
        guard.cases.remove(0);
    }
    Ok(())
}

/// Freezes the program of a case. The person can undo it like any other freeze.
fn freeze(runtime: &mut ServiceRuntime, case: &mut Case, now: DateTime<Utc>) -> bool {
    let record = &case.record;
    if !may_hold(record.pid, &record.program, &record.program_path) {
        return false;
    }
    let frozen = crate::pipeline::freeze_program(
        runtime,
        &record.event_id,
        record.alert_id,
        record.pid,
        &record.program,
        &record.program_path,
        now,
    );
    match frozen {
        Ok(action) => {
            case.holds.push(action.action_id);
            case.record.frozen = true;
            true
        }
        Err(err) => {
            tracing::warn!(proc = %case.record.program, error = %err, "Could not freeze");
            false
        }
    }
}

/// Undoes every freeze of a case. True when none is left.
///
/// The rules keep watching a program that 403 released by itself. Otherwise an
/// attacker who talks the AI into "harmless" would also be safe from the
/// ransomware rule.
fn release(runtime: &mut ServiceRuntime, case: &mut Case) -> bool {
    let mut pids = vec![case.record.pid];
    for action_id in &case.holds {
        if let Ok(Some(action)) = runtime.store.get_containment_action(action_id) {
            if let Some(root) = action.target_pid {
                let frozen = runtime.engine.process().frozen_under(root);
                pids.extend(frozen.iter().map(|identity| identity.pid));
            }
        }
    }
    let released = undo_holds(runtime, case);
    runtime.engine.process_mut().forget_released(&pids);
    released
}

fn undo_holds(runtime: &mut ServiceRuntime, case: &mut Case) -> bool {
    let mut released = true;
    for action_id in &case.holds {
        let active = matches!(
            runtime.store.get_containment_action(action_id),
            Ok(Some(action)) if action.status == ContainmentLedgerStatus::Active
        );
        if active {
            if let Err(error) = crate::ipc::undo(runtime, action_id) {
                tracing::warn!(error = %error.message, "Could not release a program");
                released = false;
            }
        }
    }
    case.record.frozen = !released;
    released
}

/// Stops a program that a learned rule knows, without asking an AI.
fn stop_known(
    runtime: &mut ServiceRuntime,
    event: &TelemetryEvent,
    parent: Option<&str>,
    running: bool,
    now: DateTime<Utc>,
) -> Result<bool> {
    let process = &event.process;
    let seen = Seen {
        path: &process.image_path,
        parent: parent.unwrap_or(""),
        command: process.command_line.as_deref().unwrap_or(""),
        sha256: process.sha256.as_deref(),
    };
    let guard = &mut runtime.guard;
    let Some(rule) = guard
        .rules
        .iter_mut()
        .find(|rule| rules::matches(&rule.conditions, seen))
    else {
        return Ok(false);
    };
    if !may_hold(process.pid, &process.image_name, &process.image_path) {
        return Ok(false);
    }
    rule.stopped += 1;
    rule.last_stopped_utc = Some(now.to_rfc3339());
    let rule = rule.clone();
    guard.store.save_rule(&rule)?;

    let summary = format!("Matches a rule that 403 learned from case {}", rule.case_id);
    let learning_mode = runtime.store.is_learning_mode(now)?;
    let alert_id = runtime.store.insert_alert(NewAlert {
        event_id: &event.event_id.to_string(),
        timestamp: event.timestamp_utc,
        rule_id: "learned_rule",
        severity: "high",
        pid: Some(process.pid),
        image_name: Some(&process.image_name),
        summary: &summary,
        action_taken: ContainmentAction::SuspendProcessTree,
        learning_mode,
        fast_path_override: false,
    })?;
    runtime.lineages.record(event, &[alert_id]);

    let trigger = Trigger {
        rule: "learned_rule",
        summary: &summary,
        alert_id: Some(alert_id),
        strong: true,
    };
    // A program that keeps starting itself adds to one case.
    let recent = now - Duration::minutes(REPEAT_MINUTES);
    let known = runtime.guard.cases.iter().rposition(|case| {
        case.record.stopped_by_rule == Some(rule.id)
            && case.record.state == CaseState::Harmful
            && case.opened > recent
            && case.record.program_path == process.image_path
    });
    let mut case = new_case(&runtime.guard, event, parent, &trigger, running, now)?;
    if running && freeze(runtime, &mut case, now) {
        case.step(
            now,
            format!("{summary}. Frozen as it started, without asking the AI"),
        );
    } else {
        case.step(now, format!("{summary}. It had already ended"));
    }
    if let Some(index) = known {
        let first = &mut runtime.guard.cases[index];
        first.holds.append(&mut case.holds);
        first.record.frozen |= case.record.frozen;
        first.step(now, "It started again, and was stopped again");
        first.record.steps.truncate(40);
        return runtime.guard.save(index).map(|()| true);
    }
    case.record.state = CaseState::Harmful;
    case.record.stopped_by_rule = Some(rule.id);
    keep(runtime, case)?;
    Ok(true)
}

/// Runs every second or so. Releases programs whose check takes too long.
pub(crate) fn tick(runtime: &mut ServiceRuntime, now: DateTime<Utc>) -> Result<()> {
    let ready = runtime.guard.ready(now);
    for index in 0..runtime.guard.cases.len() {
        let case = &runtime.guard.cases[index];
        if !case.record.state.is_open() {
            continue;
        }
        let waited = now - case.opened;
        let late = waited > Duration::seconds(HOLD_SECONDS) || waited < Duration::zero() || !ready;
        let holds = case.releases_itself();
        let gone = waited > Duration::minutes(GIVE_UP_MINUTES) || (!ready && holds);
        if !(late && holds || gone) {
            continue;
        }
        let mut case = case.clone();
        if holds && late && release(runtime, &mut case) {
            case.step(now, "Released, because the AI did not answer in time");
        }
        if gone {
            close_unchecked(&mut case, CaseFailure::TimedOut);
        }
        runtime.guard.cases[index] = case;
        runtime.guard.save(index)?;
    }
    Ok(())
}

fn close_unchecked(case: &mut Case, failure: CaseFailure) {
    case.claim = None;
    case.record.failure = Some(failure);
    case.record.state = if case.record.frozen {
        CaseState::NeedsYou
    } else {
        CaseState::NotChecked
    };
}

/// After a restart nobody is working on the open cases any more.
pub(crate) fn recover(runtime: &mut ServiceRuntime, now: DateTime<Utc>) -> Result<()> {
    for index in 0..runtime.guard.cases.len() {
        if !runtime.guard.cases[index].record.state.is_open() {
            continue;
        }
        let mut case = runtime.guard.cases[index].clone();
        if case.releases_itself() && release(runtime, &mut case) {
            case.step(now, "Released, because 403 restarted during the check");
        }
        close_unchecked(&mut case, CaseFailure::Other);
        runtime.guard.cases[index] = case;
        runtime.guard.save(index)?;
    }
    Ok(())
}

pub(crate) fn status(runtime: &ServiceRuntime, now: DateTime<Utc>) -> Answer<GuardStatus> {
    let guard = &runtime.guard;
    Ok(GuardStatus {
        settings: guard.settings,
        ready: guard.ready(now),
        recorded_starts: guard.store.start_count().map_err(internal)?,
        cases: guard
            .cases
            .iter()
            .rev()
            .take(LISTED_CASES)
            .map(Case::list_view)
            .collect(),
        rules: guard.rules.clone(),
    })
}

pub(crate) fn set_settings(
    runtime: &mut ServiceRuntime,
    settings: GuardSettings,
    now: DateTime<Utc>,
) -> Answer<GuardStatus> {
    runtime
        .guard
        .store
        .save_settings(settings)
        .map_err(internal)?;
    let turned_off = runtime.guard.settings.enabled && !settings.enabled;
    runtime.guard.settings = settings;
    if turned_off {
        runtime.guard.checked_in = None;
        for index in 0..runtime.guard.cases.len() {
            let mut case = runtime.guard.cases[index].clone();
            if !case.record.state.is_open() {
                continue;
            }
            if case.releases_itself() && release(runtime, &mut case) {
                case.step(now, "Released, because the AI guard was turned off");
            }
            close_unchecked(&mut case, CaseFailure::Other);
            runtime.guard.cases[index] = case;
            runtime.guard.save(index).map_err(internal)?;
        }
        runtime.guard.store.forget_starts().map_err(internal)?;
    }
    status(runtime, now)
}

pub(crate) fn get(runtime: &ServiceRuntime, id: u64) -> Answer<CaseRecord> {
    let guard = &runtime.guard;
    guard
        .position(id)
        .map(|index| guard.cases[index].record.clone())
        .ok_or_else(|| reject("unknown_case", "there is no such case"))
}

pub(crate) fn claim(
    runtime: &mut ServiceRuntime,
    investigator: Investigator,
    take: bool,
    now: DateTime<Utc>,
) -> Answer<Option<CaseClaim>> {
    let guard = &mut runtime.guard;
    if !guard.settings.enabled {
        return Ok(None);
    }
    guard.checked_in = Some(now);
    if !take {
        return Ok(None);
    }
    // A frozen program goes first, because someone may be waiting for it.
    let next = guard
        .cases
        .iter()
        .enumerate()
        .filter(|(_, case)| case.record.state == CaseState::Waiting)
        .min_by_key(|(index, case)| (!case.record.frozen, *index))
        .map(|(index, _)| index);
    let Some(index) = next else {
        return Ok(None);
    };
    let claim = Uuid::new_v4().to_string();
    let case = &mut guard.cases[index];
    let investigator = Investigator {
        provider: clean(&investigator.provider, 40),
        model: clean(&investigator.model, 120),
    };
    case.claim = Some(claim.clone());
    case.record.state = CaseState::Investigating;
    case.step(now, format!("{} started to look at it", investigator.model));
    case.record.investigator = Some(investigator);
    let left = HOLD_SECONDS - (now - case.opened).num_seconds();
    let record = case.record.clone();
    guard.save(index).map_err(internal)?;
    Ok(Some(CaseClaim {
        claim,
        case: record,
        seconds_left: left.clamp(0, HOLD_SECONDS) as u32,
    }))
}

fn claimed(guard: &Guard, id: u64, claim: &str) -> Answer<usize> {
    let index = guard
        .position(id)
        .ok_or_else(|| reject("unknown_case", "there is no such case"))?;
    let case = &guard.cases[index];
    if case.record.state != CaseState::Investigating || case.claim.as_deref() != Some(claim) {
        return Err(reject("not_yours", "this case is closed or was given away"));
    }
    Ok(index)
}

/// Collects one kind of evidence. Files are read without the lock.
pub(crate) fn evidence(
    runtime: &SharedRuntime,
    id: u64,
    claim: &str,
    kind: EvidenceKind,
    now: DateTime<Utc>,
) -> Answer<Vec<EvidenceFact>> {
    let lock = || {
        runtime
            .lock()
            .map_err(|_| internal(anyhow!("service runtime lock poisoned")))
    };
    let (lines, question) = {
        let mut runtime = lock()?;
        runtime.guard.checked_in = Some(now);
        let index = claimed(&runtime.guard, id, claim)?;
        let known: Vec<_> = runtime.guard.cases[index]
            .record
            .facts
            .iter()
            .filter(|fact| fact.kind == kind)
            .cloned()
            .collect();
        if !known.is_empty() {
            return Ok(known);
        }
        let guard = &runtime.guard;
        let case = &guard.cases[index];
        let question = matches!(kind, EvidenceKind::ProgramFile | EvidenceKind::FileText)
            .then(|| FileQuestion::about(case, &runtime.store))
            .transpose()
            .map_err(internal)?;
        let lines = match kind {
            EvidenceKind::Alert => evidence::alert(case, now),
            EvidenceKind::ProcessTree => evidence::process_tree(case, &guard.journal),
            EvidenceKind::Activity => {
                evidence::activity(case, &guard.journal, &runtime.store).map_err(internal)?
            }
            EvidenceKind::History => {
                evidence::history(case, &guard.store, &runtime.store, &guard.cases)
                    .map_err(internal)?
            }
            EvidenceKind::ProgramFile | EvidenceKind::FileText => Vec::new(),
        };
        (lines, question)
    };
    let lines = match (question, kind) {
        (Some(question), EvidenceKind::FileText) => question.text(),
        (Some(question), _) => question.file(),
        (None, _) => lines,
    };
    let facts = evidence::number(kind, lines);
    let mut runtime = lock()?;
    // The case can close while a file is read.
    let index = claimed(&runtime.guard, id, claim)?;
    let case = &mut runtime.guard.cases[index];
    case.record.facts.retain(|fact| fact.kind != kind);
    case.record.facts.extend(facts.iter().cloned());
    let looked_at = match kind {
        EvidenceKind::Alert => "the alert",
        EvidenceKind::ProgramFile => "the program file",
        EvidenceKind::FileText => "the text inside the file",
        EvidenceKind::ProcessTree => "what started it",
        EvidenceKind::Activity => "what it did",
        EvidenceKind::History => "its past on this PC",
    };
    case.step(now, format!("The AI looked at {looked_at}"));
    runtime.guard.save(index).map_err(internal)?;
    Ok(facts)
}

pub(crate) fn fail(
    runtime: &mut ServiceRuntime,
    id: u64,
    claim: &str,
    failure: CaseFailure,
    now: DateTime<Utc>,
) -> Answer<CaseRecord> {
    let index = claimed(&runtime.guard, id, claim)?;
    let mut case = runtime.guard.cases[index].clone();
    if case.releases_itself() && release(runtime, &mut case) {
        case.step(now, "Released, because the AI could not check it");
    } else if case.record.frozen {
        case.step(
            now,
            "The AI could not check it. It stays frozen until you decide",
        );
    } else {
        case.step(now, "The AI could not check it");
    }
    close_unchecked(&mut case, failure);
    finish(runtime, index, case)
}

fn finish(runtime: &mut ServiceRuntime, index: usize, case: Case) -> Answer<CaseRecord> {
    let record = case.record.clone();
    runtime.guard.cases[index] = case;
    runtime.guard.save(index).map_err(internal)?;
    Ok(record)
}

/// Takes the AI's answer, checks it, and does what the fixed rules say.
pub(crate) fn submit(
    runtime: &mut ServiceRuntime,
    id: u64,
    claim: &str,
    verdict: CaseVerdict,
    now: DateTime<Utc>,
) -> Answer<CaseRecord> {
    let index = claimed(&runtime.guard, id, claim)?;
    let mut case = runtime.guard.cases[index].clone();
    let mut verdict = check_answer(&case, verdict)?;
    // Kept apart, so that the record never shows an untested rule as fact.
    let suggested = verdict.rule.take();
    let sure = verdict.confidence >= SURE;
    let outside_alert = verdict
        .cited
        .iter()
        .any(|id| !id.starts_with(EvidenceKind::Alert.as_str()));
    let supported = verdict.cited.len() >= 2 && outside_alert;
    let level = verdict.verdict;
    case.claim = None;
    case.record.verdict = Some(verdict);
    refresh_ended(runtime, &mut case);

    match level {
        VerdictLevel::Malicious if sure && supported => {
            case.record.state = CaseState::Harmful;
            case.step(now, "The AI says it is harmful");
            stop(runtime, &mut case, now);
            learn(runtime, &mut case, suggested, now).map_err(internal)?;
        }
        VerdictLevel::Benign if sure && !case.record.locked => {
            case.record.state = CaseState::Harmless;
            case.step(now, "The AI says it is harmless");
            if case.record.frozen && release(runtime, &mut case) {
                case.step(now, "Released");
            }
            runtime
                .guard
                .store
                .clear(&case.fingerprint, now)
                .map_err(internal)?;
        }
        VerdictLevel::Benign if case.record.locked => {
            case.record.state = CaseState::NeedsYou;
            case.step(
                now,
                "The AI says it is harmless. The ransomware rule stopped it, so only you can let it continue",
            );
        }
        _ => {
            case.record.state = CaseState::NeedsYou;
            let why = if level == VerdictLevel::Malicious && sure {
                "The AI says it is harmful, but gave too little evidence"
            } else {
                "The AI is not sure"
            };
            let then = if case.record.frozen {
                "It stays frozen until you decide"
            } else {
                "You decide"
            };
            case.step(now, format!("{why}. {then}"));
        }
    }
    finish(runtime, index, case)
}

fn check_answer(case: &Case, verdict: CaseVerdict) -> Answer<CaseVerdict> {
    let headline = clean(&verdict.headline, MAX_HEADLINE_CHARS);
    let explanation = clean(&verdict.explanation, MAX_EXPLANATION_CHARS);
    if headline.is_empty() || explanation.is_empty() {
        return Err(reject(
            "bad_verdict",
            "headline and explanation must not be empty",
        ));
    }
    if verdict.confidence > 100 {
        return Err(reject("bad_verdict", "confidence must be from 0 to 100"));
    }
    let mut cited: Vec<String> = Vec::new();
    for id in verdict.cited {
        if !case.record.facts.iter().any(|fact| fact.id == id) {
            return Err(reject(
                "bad_verdict",
                format!(
                    "there is no fact {}. Cite only ids of facts that you were given",
                    clean(&id, 40)
                ),
            ));
        }
        if !cited.contains(&id) {
            cited.push(id);
        }
    }
    if cited.is_empty() {
        return Err(reject(
            "bad_verdict",
            "cite the ids of the facts that support the verdict",
        ));
    }
    cited.truncate(MAX_CITED);
    Ok(CaseVerdict {
        headline,
        explanation,
        cited,
        ..verdict
    })
}

fn refresh_ended(runtime: &ServiceRuntime, case: &mut Case) {
    if !case.record.frozen {
        case.record.ended = runtime
            .guard
            .journal
            .same_run(case.record.pid, case.started)
            .is_none_or(|program| program.ended.is_some());
    }
}

/// Everything that 403 may do on the AI's word. One click undoes each step.
fn stop(runtime: &mut ServiceRuntime, case: &mut Case, now: DateTime<Utc>) {
    if !case.record.frozen && !case.record.ended {
        let text = if freeze(runtime, case, now) {
            "Frozen"
        } else {
            "It could not be frozen, so it may still be running"
        };
        case.step(now, text);
    } else if case.record.frozen {
        case.step(now, "It stays frozen");
    }
    // The file of a running program can't be moved. It is moved when the
    // person ends the program.
    if case.record.ended && !case.record.frozen {
        quarantine(runtime, case, now);
    }
}

fn quarantine(runtime: &mut ServiceRuntime, case: &mut Case, now: DateTime<Utc>) {
    if !case.file_is_culprit() || case.record.quarantined {
        return;
    }
    let path = &case.record.program_path;
    let Some(sha) = case.sha256.clone() else {
        return;
    };
    // Something else can sit at that path by now.
    let mut current = common::ProcessInfo {
        image_path: path.clone(),
        ..blank_process()
    };
    crate::image_hash::fill_missing_sha256(&mut current);
    if current.sha256.as_deref() != Some(sha.as_str()) {
        return;
    }
    match crate::pipeline::quarantine_program_file(runtime, &case.record.event_id, path, now) {
        Ok(action) => {
            case.quarantine = Some(action.action_id);
            case.record.quarantined = true;
            case.step(now, "Its file is in quarantine");
        }
        Err(err) => {
            tracing::warn!(error = %err, "Could not quarantine a program file");
            case.step(now, "Its file could not be moved to quarantine");
        }
    }
}

fn blank_process() -> common::ProcessInfo {
    common::ProcessInfo {
        pid: 0,
        ppid: 0,
        image_name: String::new(),
        image_path: String::new(),
        command_line: None,
        sha256: None,
        is_signed: false,
        signer_name: None,
        integrity_level: None,
        lineage: Vec::new(),
    }
}

/// Remembers the attack, so that the next time needs no AI.
fn learn(
    runtime: &mut ServiceRuntime,
    case: &mut Case,
    suggested: Option<RuleConditions>,
    now: DateTime<Utc>,
) -> Result<()> {
    if let Some(sha) = case.sha256.clone().filter(|_| case.file_is_culprit()) {
        let conditions = RuleConditions {
            file_sha256: Some(sha),
            ..RuleConditions::default()
        };
        if add_rule(runtime, case, conditions, 0, now)? {
            case.step(now, "Learned its file. It will be stopped as it starts");
        }
        runtime.guard.store.unclear(&case.fingerprint)?;
    }
    let Some(suggested) = suggested.filter(|rule| *rule != RuleConditions::default()) else {
        return Ok(());
    };
    let rule = match rules::tidy(&suggested) {
        Ok(rule) => rule,
        Err(why) => {
            case.step(now, format!("The AI's rule was not used: {why}"));
            return Ok(());
        }
    };
    if !rules::matches(&rule, case.seen()) {
        case.step(
            now,
            "The AI's rule was not used: it would not have caught this program",
        );
        return Ok(());
    }
    let mut normal = runtime.guard.store.starts()?;
    // Earlier attacks are not normal, so a rule may match them.
    normal.retain(|start| {
        !runtime.guard.cases.iter().any(|other| {
            matches!(other.record.state, CaseState::Harmful | CaseState::Removed)
                && other.record.program_path == start.path
                && other.record.command.as_deref().unwrap_or("") == start.command
        })
    });
    let trial = rules::try_on(&rule, case.seen(), &normal);
    if trial.matched > 0 {
        case.step(
            now,
            format!(
                "The AI's rule was not used: it also matched {} normal program starts on this PC",
                trial.matched
            ),
        );
    } else if trial.tested < rules::MIN_TEST_STARTS {
        case.step(
            now,
            format!(
                "The AI's rule was not used: this PC has recorded only {} program starts to test it on",
                trial.tested
            ),
        );
    } else if add_rule(runtime, case, rule, trial.tested, now)? {
        case.step(
            now,
            format!(
                "Learned a rule. It matched none of {} earlier program starts on this PC",
                trial.tested
            ),
        );
    }
    Ok(())
}

fn add_rule(
    runtime: &mut ServiceRuntime,
    case: &Case,
    conditions: RuleConditions,
    tested_starts: u64,
    now: DateTime<Utc>,
) -> Result<bool> {
    let guard = &mut runtime.guard;
    if guard.rules.iter().any(|rule| rule.conditions == conditions) {
        return Ok(false);
    }
    let rule = guard.store.add_rule(LearnedRule {
        id: 0,
        case_id: case.record.id,
        created_utc: now.to_rfc3339(),
        learned_from: case.record.program.clone(),
        conditions,
        tested_starts,
        stopped: 0,
        last_stopped_utc: None,
    })?;
    guard.rules.push(rule);
    Ok(true)
}

pub(crate) fn forget_rule(
    runtime: &mut ServiceRuntime,
    id: u64,
    now: DateTime<Utc>,
) -> Answer<GuardStatus> {
    runtime.guard.store.remove_rule(id).map_err(internal)?;
    runtime.guard.rules.retain(|rule| rule.id != id);
    status(runtime, now)
}

/// What the person decided. Unlike the AI, they can end a program and can
/// release one that the ransomware rule froze.
pub(crate) fn decide(
    runtime: &mut ServiceRuntime,
    id: u64,
    decision: CaseDecision,
    now: DateTime<Utc>,
) -> Answer<CaseRecord> {
    let index = runtime
        .guard
        .position(id)
        .ok_or_else(|| reject("unknown_case", "there is no such case"))?;
    let mut case = runtime.guard.cases[index].clone();
    match decision {
        CaseDecision::Allow => {
            if !undo_holds(runtime, &mut case) {
                return Err(reject(
                    "release_failed",
                    "the program could not be released",
                ));
            }
            if let Some(action_id) = case.quarantine.clone() {
                if case.record.quarantined {
                    crate::ipc::undo(runtime, &action_id)
                        .map_err(|error| reject("restore_failed", error.message))?;
                }
            }
            case.quarantine = None;
            case.record.quarantined = false;
            allow(runtime, &mut case, now).map_err(internal)?;
            case.step(now, "You let it run");
        }
        CaseDecision::Remove => {
            refresh_ended(runtime, &mut case);
            if !case.record.frozen && !case.record.ended {
                freeze(runtime, &mut case, now);
            }
            if case.record.frozen {
                end(runtime, &mut case, now)?;
            }
            quarantine(runtime, &mut case, now);
            case.record.state = CaseState::Removed;
            learn(runtime, &mut case, None, now).map_err(internal)?;
        }
        CaseDecision::CheckAgain => {
            if case.record.state.is_open() {
                return Err(reject("already_open", "the AI is already looking at it"));
            }
            case.opened = now;
            case.keep_frozen = case.record.frozen;
            case.record.state = CaseState::Waiting;
            case.record.verdict = None;
            case.record.failure = None;
            // What it did since then counts too.
            case.record.facts.clear();
            case.step(now, "You asked the AI to look again");
        }
    }
    if case.record.state != CaseState::Waiting {
        case.claim = None;
    }
    finish(runtime, index, case)
}

fn allow(runtime: &mut ServiceRuntime, case: &mut Case, now: DateTime<Utc>) -> Result<()> {
    case.record.state = CaseState::Allowed;
    let guard = &mut runtime.guard;
    guard.store.clear(&case.fingerprint, now)?;
    // Rules that came from this case, or that stopped it, were wrong.
    let wrong: Vec<u64> = guard
        .rules
        .iter()
        .filter(|rule| {
            rule.case_id == case.record.id
                || case.record.stopped_by_rule == Some(rule.id)
                || (rule.conditions.file_sha256.is_some()
                    && rule.conditions.file_sha256 == case.sha256)
        })
        .map(|rule| rule.id)
        .collect();
    for id in wrong {
        guard.store.remove_rule(id)?;
        guard.rules.retain(|rule| rule.id != id);
        case.step(now, "Forgot the rule that came from it");
    }
    Ok(())
}

/// Ends every program that was frozen with this case.
fn end(runtime: &mut ServiceRuntime, case: &mut Case, now: DateTime<Utc>) -> Answer<()> {
    for action_id in case.holds.clone() {
        let action = runtime
            .store
            .get_containment_action(&action_id)
            .map_err(internal)?;
        let Some(action) = action.filter(|a| a.status == ContainmentLedgerStatus::Active) else {
            continue;
        };
        let Some(root) = action.target_pid else {
            continue;
        };
        for frozen in runtime.engine.process().frozen_under(root) {
            let ended = runtime.engine.terminate(
                case.record.event_id.as_str(),
                frozen.pid,
                Some(&frozen.image_name),
                Some(&frozen.image_path)
                    .filter(|path| !path.is_empty())
                    .map(String::as_str),
                false,
            );
            if let Err(err) = ended {
                tracing::warn!(pid = frozen.pid, error = %err, "Could not end a program");
                if frozen.pid == root {
                    return Err(reject("end_failed", "the program could not be ended"));
                }
            }
        }
        // There is nothing left to resume.
        runtime
            .store
            .mark_containment_rolled_back(&action_id, now)
            .map_err(internal)?;
    }
    case.record.frozen = false;
    case.record.ended = true;
    case.step(now, "You ended it");
    // Windows can need a moment before the file of an ended program is free.
    if cfg!(windows) {
        std::thread::sleep(std::time::Duration::from_millis(150));
    }
    Ok(())
}

/// The person undid a freeze or a quarantine from the list of actions.
pub(crate) fn person_undid(runtime: &mut ServiceRuntime, action_id: &str, now: DateTime<Utc>) {
    let found = runtime.guard.cases.iter().position(|case| {
        case.quarantine.as_deref() == Some(action_id)
            || case.holds.iter().any(|hold| hold == action_id)
    });
    let Some(index) = found else {
        return;
    };
    let mut case = runtime.guard.cases[index].clone();
    if case.quarantine.as_deref() == Some(action_id) {
        case.record.quarantined = false;
        case.quarantine = None;
    } else {
        undo_holds(runtime, &mut case);
    }
    case.claim = None;
    case.step(now, "You let it run");
    let saved = allow(runtime, &mut case, now);
    runtime.guard.cases[index] = case;
    if let Err(err) = saved.and_then(|()| runtime.guard.save(index)) {
        tracing::warn!(error = %err, "Could not save a decision");
    }
}
