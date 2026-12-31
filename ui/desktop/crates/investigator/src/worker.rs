//! Runs in the background of `403.exe`: tells the service that an AI is ready,
//! takes cases, and answers the "AI guard" page.

use crate::agent::{investigate, CaseFile, Helper, Model, Rejected, Stopped};
use crate::exam;
use crate::http::Http;
use crate::keys::{looks_like_a_key, KeyStore};
use crate::provider::{Choice, Provider};
use crate::redact::Redactor;
use crate::wire::{self, Failure};
use common::guard::{
    CaseClaim, CaseDecision, CaseFailure, CaseRecord, CaseState, CaseVerdict, EvidenceFact,
    EvidenceKind, GuardSettings, GuardStatus,
};
use common::{IpcRequest, IpcResponse};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

const TICK: Duration = Duration::from_secs(2);
/// After trouble with the provider, 403 only warns for this long. Freezing a
/// program for an AI that can't answer would help nobody.
const PAUSE: Duration = Duration::from_secs(60);
/// The service lets a frozen program continue after three minutes. A later
/// answer still counts, and a model on a slow PC may need longer.
const HOSTED_TIME: Duration = Duration::from_secs(165);
const LOCAL_TIME: Duration = Duration::from_secs(600);

/// A connection to `403Service`.
pub trait Service: Send + Sync {
    fn ask(&self, request: &IpcRequest) -> Result<IpcResponse, String>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Trouble {
    pub failure: CaseFailure,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl From<Failure> for Trouble {
    fn from(failure: Failure) -> Self {
        Self {
            failure: failure.kind,
            detail: failure.detail,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ExamAnswer {
    pub title: &'static str,
    pub right: bool,
    pub verdict: CaseVerdict,
    pub seconds: u64,
}

/// The check of a model that the person wants to use.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Exam {
    pub choice: Choice,
    pub running: bool,
    pub passed: bool,
    pub answers: Vec<ExamAnswer>,
    pub trouble: Option<Trouble>,
}

#[derive(Default)]
struct State {
    choice: Option<Choice>,
    running: usize,
    paused_until: Option<Instant>,
    trouble: Option<Trouble>,
    exam: Option<Exam>,
    /// Goes up with each exam, so that an old one can't change anything.
    exam_number: u64,
    /// Findings that the person was already told about.
    told: Option<HashSet<u64>>,
}

pub struct Parts {
    pub service: Box<dyn Service>,
    pub http: Box<dyn Http>,
    pub helper: Box<dyn Helper>,
    pub keys: Box<dyn KeyStore>,
    /// Remembers which model was chosen. Never holds a key.
    pub file: PathBuf,
    /// Names that online models never get to see.
    pub person: Option<String>,
    pub computer: Option<String>,
}

struct Inner {
    parts: Parts,
    state: Mutex<State>,
    stop: AtomicBool,
}

#[derive(Clone)]
pub struct Worker(Arc<Inner>);

/// What the page asks for.
#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Ask {
    Status,
    Set {
        enabled: bool,
        hold: bool,
    },
    Case {
        id: u64,
    },
    Decide {
        id: u64,
        decision: CaseDecision,
    },
    Forget {
        rule: u64,
    },
    /// Lists models. Uses the saved key when none is given.
    Models {
        provider: Provider,
        #[serde(default)]
        key: Option<String>,
    },
    /// Tests a model and, when it passes, starts to use it.
    Use {
        provider: Provider,
        model: String,
        #[serde(default)]
        key: Option<String>,
    },
    /// Deletes a saved key.
    ForgetKey {
        provider: Provider,
    },
}

struct Busy<'a>(&'a Worker);

impl Drop for Busy<'_> {
    fn drop(&mut self) {
        self.0.state().running -= 1;
    }
}

impl Worker {
    pub fn new(parts: Parts) -> Self {
        let choice = std::fs::read(&parts.file)
            .ok()
            .and_then(|data| serde_json::from_slice::<Choice>(&data).ok())
            .filter(Choice::is_valid);
        Self(Arc::new(Inner {
            parts,
            state: Mutex::new(State {
                choice,
                ..State::default()
            }),
            stop: AtomicBool::new(false),
        }))
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.0.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn parts(&self) -> &Parts {
        &self.0.parts
    }

    /// Checks in with the service until `stop`.
    pub fn start(&self) {
        let worker = self.clone();
        thread::spawn(move || {
            while !worker.0.stop.load(Ordering::Relaxed) {
                worker.tick();
                thread::sleep(TICK);
            }
        });
    }

    pub fn stop(&self) {
        self.0.stop.store(true, Ordering::Relaxed);
    }

    /// The model and key to use now, if there is no reason to wait.
    fn usable(&self) -> Option<(Choice, String)> {
        let choice = {
            let state = self.state();
            if state
                .paused_until
                .is_some_and(|until| Instant::now() < until)
            {
                return None;
            }
            state.choice.clone()?
        };
        let key = self.key_for(choice.provider)?;
        Some((choice, key))
    }

    /// Empty for a model on this PC. `None` when something is missing.
    fn key_for(&self, provider: Provider) -> Option<String> {
        match provider {
            _ if provider.is_hosted() => self.parts().keys.load(provider),
            Provider::BuiltIn => self.parts().helper.is_ready().then(String::new),
            _ => Some(String::new()),
        }
    }

    /// Returns the thread that took a case, so that tests can wait for it.
    fn tick(&self) -> Option<thread::JoinHandle<()>> {
        let (choice, key) = self.usable()?;
        let take = {
            let state = self.state();
            let testing = state.exam.as_ref().is_some_and(|exam| exam.running);
            if choice.provider.is_hosted() {
                state.running < 2
            } else {
                // One at a time, or this PC gets slow.
                state.running == 0 && !testing
            }
        };
        let asked = self.parts().service.ask(&IpcRequest::ClaimCase {
            investigator: (&choice).into(),
            take,
        });
        let Ok(IpcResponse::CaseClaimed { claim: Some(claim) }) = asked else {
            return None;
        };
        self.state().running += 1;
        let worker = self.clone();
        Some(thread::spawn(move || {
            // Counts down after a crash too, or no case would be taken again.
            let _busy = Busy(&worker);
            worker.look_into(&claim, &choice, &key);
        }))
    }

    fn look_into(&self, claim: &CaseClaim, choice: &Choice, key: &str) {
        let mut file = Remote {
            service: self.parts().service.as_ref(),
            id: claim.case.id,
            claim: &claim.claim,
        };
        let names = Redactor::new(self.parts().person.clone(), self.parts().computer.clone());
        let time = if choice.provider.is_hosted() {
            HOSTED_TIME
        } else {
            LOCAL_TIME
        };
        match investigate(&self.model(choice, key), &mut file, names, time) {
            Ok(_) => self.state().trouble = None,
            Err(Stopped::Over) => {}
            Err(Stopped::Failed(failure)) => {
                let _ = self.parts().service.ask(&IpcRequest::FailCase {
                    case_id: claim.case.id,
                    claim: claim.claim.clone(),
                    failure: failure.kind,
                });
                let mut state = self.state();
                if matches!(
                    failure.kind,
                    CaseFailure::Key | CaseFailure::Limit | CaseFailure::Unreachable
                ) {
                    state.paused_until = Some(Instant::now() + PAUSE);
                }
                state.trouble = Some(failure.into());
            }
        }
    }

    fn model<'a>(&'a self, choice: &'a Choice, key: &'a str) -> Model<'a> {
        Model {
            http: self.parts().http.as_ref(),
            helper: self.parts().helper.as_ref(),
            choice,
            key,
        }
    }

    pub fn answer(&self, ask: Ask) -> Result<Value, String> {
        match ask {
            Ask::Status => Ok(self.status()),
            Ask::Set { enabled, hold } => {
                self.guard(&IpcRequest::SetGuard {
                    settings: GuardSettings { enabled, hold },
                })?;
                Ok(self.status())
            }
            Ask::Case { id } => match self.service(&IpcRequest::GetCase { case_id: id })? {
                IpcResponse::Case { case } => Ok(json!(case)),
                _ => Err(NO_SENSE.into()),
            },
            Ask::Decide { id, decision } => {
                self.service(&IpcRequest::DecideCase {
                    case_id: id,
                    decision,
                })?;
                Ok(self.status())
            }
            Ask::Forget { rule } => {
                self.service(&IpcRequest::ForgetRule { rule_id: rule })?;
                Ok(self.status())
            }
            Ask::Models { provider, key } => {
                let key = self.given_or_saved(provider, key)?;
                match wire::models(self.parts().http.as_ref(), provider, &key) {
                    Ok(models) => Ok(json!({"models": models})),
                    Err(failure) => Ok(json!({"trouble": Trouble::from(failure)})),
                }
            }
            Ask::Use {
                provider,
                model,
                key,
            } => {
                let choice = Choice { provider, model };
                if !choice.is_valid() {
                    return Err("choose a model first".into());
                }
                let new_key = key.is_some();
                let key = self.given_or_saved(provider, key)?;
                self.examine(choice, key, new_key);
                Ok(self.status())
            }
            Ask::ForgetKey { provider } => {
                self.parts().keys.remove(provider)?;
                Ok(self.status())
            }
        }
    }

    fn given_or_saved(&self, provider: Provider, key: Option<String>) -> Result<String, String> {
        match key.map(|key| key.trim().to_string()) {
            Some(key) if looks_like_a_key(&key) => Ok(key),
            Some(_) => Err("that does not look like an API key".into()),
            None => self.key_for(provider).ok_or_else(|| match provider {
                Provider::BuiltIn => "download Gemma first".to_string(),
                _ => "paste an API key first".to_string(),
            }),
        }
    }

    fn service(&self, request: &IpcRequest) -> Result<IpcResponse, String> {
        match self.parts().service.ask(request)? {
            IpcResponse::GuardRejected { error } => Err(error.message),
            IpcResponse::Error { message } => Err(message),
            answer => Ok(answer),
        }
    }

    fn guard(&self, request: &IpcRequest) -> Result<GuardStatus, String> {
        match self.service(request)? {
            IpcResponse::Guard { status } => Ok(status),
            _ => Err(NO_SENSE.into()),
        }
    }

    fn status(&self) -> Value {
        let guard = self.guard(&IpcRequest::GetGuard).ok();
        let keys: Vec<_> = Provider::ALL
            .into_iter()
            .filter(|provider| provider.is_hosted() && self.parts().keys.load(*provider).is_some())
            .collect();
        let choice = self.state().choice.clone();
        let missing = choice
            .as_ref()
            .is_some_and(|choice| self.key_for(choice.provider).is_none());
        let state = self.state();
        json!({
            "guard": guard,
            "choice": choice,
            // The chosen model lost its key, or its file.
            "missing": missing,
            "saved_keys": keys,
            "trouble": state.trouble,
            "exam": state.exam,
        })
    }

    /// Tests the model on two made-up cases before 403 relies on it.
    fn examine(&self, choice: Choice, key: String, save_key: bool) -> thread::JoinHandle<()> {
        let number = {
            let mut state = self.state();
            state.exam_number += 1;
            state.exam = Some(Exam {
                choice: choice.clone(),
                running: true,
                passed: false,
                answers: Vec::new(),
                trouble: None,
            });
            state.exam_number
        };
        let worker = self.clone();
        thread::spawn(move || {
            let time = if choice.provider.is_hosted() {
                HOSTED_TIME
            } else {
                LOCAL_TIME
            };
            let mut failed = None;
            for question in &exam::QUESTIONS {
                let started = Instant::now();
                match exam::answer(&worker.model(&choice, &key), question, time) {
                    Ok(verdict) => {
                        let mut state = worker.state();
                        if state.exam_number != number {
                            return;
                        }
                        if let Some(exam) = &mut state.exam {
                            exam.answers.push(ExamAnswer {
                                title: question.title,
                                right: exam::is_right(question, verdict.verdict),
                                verdict,
                                seconds: started.elapsed().as_secs(),
                            });
                        }
                    }
                    Err(Stopped::Failed(failure)) => {
                        failed = Some(failure);
                        break;
                    }
                    Err(Stopped::Over) => {
                        failed = Some(CaseFailure::Other.into());
                        break;
                    }
                }
            }
            worker.finish_exam(number, &choice, save_key.then_some(key.as_str()), failed);
        })
    }

    fn finish_exam(
        &self,
        number: u64,
        choice: &Choice,
        key: Option<&str>,
        failed: Option<Failure>,
    ) {
        {
            let mut state = self.state();
            if state.exam_number != number {
                return;
            }
            let Some(exam) = &mut state.exam else { return };
            exam.running = false;
            exam.passed = failed.is_none()
                && exam.answers.len() == exam::QUESTIONS.len()
                && exam.answers.iter().all(|answer| answer.right);
            exam.trouble = failed.map(Into::into);
            if !exam.passed {
                return;
            }
        }
        if let Err(why) = self.start_using(choice, key) {
            if let Some(exam) = &mut self.state().exam {
                exam.passed = false;
                exam.trouble = Some(Trouble {
                    failure: CaseFailure::Other,
                    detail: Some(why),
                });
            }
        }
    }

    fn start_using(&self, choice: &Choice, key: Option<&str>) -> Result<(), String> {
        if let Some(key) = key {
            self.parts().keys.save(choice.provider, key)?;
        }
        if let Some(folder) = self.parts().file.parent() {
            std::fs::create_dir_all(folder).map_err(|why| why.to_string())?;
        }
        let data = serde_json::to_vec(choice).map_err(|why| why.to_string())?;
        std::fs::write(&self.parts().file, data).map_err(|why| why.to_string())?;
        {
            let mut state = self.state();
            state.choice = Some(choice.clone());
            state.trouble = None;
            state.paused_until = None;
        }
        let settings = self.guard(&IpcRequest::GetGuard)?.settings;
        self.guard(&IpcRequest::SetGuard {
            settings: GuardSettings {
                enabled: true,
                ..settings
            },
        })?;
        Ok(())
    }

    /// Whether 403 found something since the last call that the person should
    /// see. What was there when 403 opened is not news.
    pub fn has_news(&self) -> bool {
        let Ok(status) = self.guard(&IpcRequest::GetGuard) else {
            return false;
        };
        let open: HashSet<u64> = status
            .cases
            .iter()
            .filter(|case| needs_attention(case))
            .map(|case| case.id)
            .collect();
        let mut state = self.state();
        let news = state
            .told
            .as_ref()
            .is_some_and(|told| open.iter().any(|id| !told.contains(id)));
        state.told = Some(open);
        news
    }
}

const NO_SENSE: &str = "403Service gave an unexpected answer";

fn needs_attention(case: &CaseRecord) -> bool {
    matches!(case.state, CaseState::Harmful | CaseState::NeedsYou)
}

/// A real case, read and answered through the service.
struct Remote<'a> {
    service: &'a dyn Service,
    id: u64,
    claim: &'a str,
}

impl Remote<'_> {
    fn ask(&self, request: &IpcRequest) -> Result<IpcResponse, Rejected> {
        match self.service.ask(request) {
            Ok(IpcResponse::GuardRejected { error }) if error.code == "bad_verdict" => {
                Err(Rejected::Fix(error.message))
            }
            Ok(IpcResponse::GuardRejected { .. } | IpcResponse::Error { .. }) | Err(_) => {
                Err(Rejected::Over)
            }
            Ok(answer) => Ok(answer),
        }
    }
}

impl CaseFile for Remote<'_> {
    fn evidence(&mut self, kind: EvidenceKind) -> Result<Vec<EvidenceFact>, Rejected> {
        match self.ask(&IpcRequest::CaseEvidence {
            case_id: self.id,
            claim: self.claim.to_string(),
            kind,
        })? {
            IpcResponse::Evidence { facts } => Ok(facts),
            _ => Err(Rejected::Over),
        }
    }

    fn submit(&mut self, verdict: CaseVerdict) -> Result<(), Rejected> {
        self.ask(&IpcRequest::SubmitVerdict {
            case_id: self.id,
            claim: self.claim.to_string(),
            verdict,
        })
        .map(|_| ())
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
