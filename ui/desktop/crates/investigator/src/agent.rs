//! One investigation, from the first fact to an accepted verdict.

use crate::http::Http;
use crate::prompt;
use crate::provider::{Choice, Style};
use crate::redact::Redactor;
use crate::wire::{ask_local, Conversation, Failure, ToolCall, ToolResult, Turn};
use common::guard::{CaseFailure, CaseVerdict, EvidenceFact, EvidenceKind, RuleConditions};
use common::VerdictLevel;
use serde::Deserialize;
use serde_json::Value;
use std::time::{Duration, Instant};

const MAX_TURNS: usize = 12;
/// How often a model may hand in an answer that can't be used.
const MAX_BAD_ANSWERS: usize = 3;
/// With less time than this there is no point in asking again.
const MIN_TIME: Duration = Duration::from_secs(5);
/// Evidence that fits what a local model can read, in characters.
const LOCAL_EVIDENCE_CHARS: usize = 28_000;
const HELPER_EVIDENCE_CHARS: usize = 8_000;
const HELPER_FACT_CHARS: usize = 600;

/// Why the service did not take a verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejected {
    /// The model can correct this.
    Fix(String),
    /// The case was closed, given to another investigator, or is unreachable.
    Over,
}

/// The service's side of one case. It can only be read and answered.
pub trait CaseFile {
    fn evidence(&mut self, kind: EvidenceKind) -> Result<Vec<EvidenceFact>, Rejected>;
    fn submit(&mut self, verdict: CaseVerdict) -> Result<(), Rejected>;
}

/// Gemma in `403-ask.exe`.
pub trait Helper: Send + Sync {
    fn is_ready(&self) -> bool;
    fn ask(
        &self,
        system: &str,
        user: &str,
        grammar: &str,
        time: Duration,
    ) -> Result<String, CaseFailure>;
}

/// Everything that one model needs to work.
pub struct Model<'a> {
    pub http: &'a dyn Http,
    pub helper: &'a dyn Helper,
    pub choice: &'a Choice,
    pub key: &'a str,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Stopped {
    Failed(Failure),
    /// Nobody waits for an answer any more.
    Over,
}

impl<T: Into<Failure>> From<T> for Stopped {
    fn from(failure: T) -> Self {
        Self::Failed(failure.into())
    }
}

/// Looks into a case until the service takes a verdict.
pub fn investigate(
    model: &Model<'_>,
    case: &mut dyn CaseFile,
    mut names: Redactor,
    time: Duration,
) -> Result<CaseVerdict, Stopped> {
    if !model.choice.provider.is_hosted() {
        // Nothing leaves this PC, so there is nothing to hide.
        names = Redactor::off();
    }
    let mut work = Work {
        case,
        names,
        end: Instant::now() + time,
        bad_answers: 0,
    };
    if model.choice.provider.is_hosted() {
        work.with_tools(model)
    } else {
        work.with_one_answer(model)
    }
}

struct Work<'a> {
    case: &'a mut dyn CaseFile,
    names: Redactor,
    end: Instant,
    bad_answers: usize,
}

impl Work<'_> {
    fn time_left(&self) -> Result<Duration, Stopped> {
        let left = self.end.saturating_duration_since(Instant::now());
        if left < MIN_TIME {
            return Err(CaseFailure::TimedOut.into());
        }
        Ok(left)
    }

    fn read(&mut self, kind: EvidenceKind) -> Result<String, Stopped> {
        let mut facts = self.case.evidence(kind).map_err(|_| Stopped::Over)?;
        for fact in &mut facts {
            fact.value = self.names.hide(&fact.value);
        }
        Ok(format!("{}\n{}", kind.as_str(), prompt::facts(&facts)))
    }

    fn with_tools(&mut self, model: &Model<'_>) -> Result<CaseVerdict, Stopped> {
        let tools = prompt::tools();
        let mut talk = Conversation::new(model.choice, model.key, prompt::for_tools(), &tools);
        let alert = self.read(EvidenceKind::Alert)?;
        let tree = self.read(EvidenceKind::ProcessTree)?;
        talk.say(&format!(
            "{alert}\n{tree}\nYou have {} seconds.",
            self.time_left()?.as_secs()
        ));
        for _ in 0..MAX_TURNS {
            let calls = match talk.next(model.http, self.time_left()?)? {
                Turn::Again => {
                    self.bad_answer()?;
                    continue;
                }
                Turn::Talk => {
                    self.bad_answer()?;
                    talk.say("Call submit_verdict to answer.");
                    continue;
                }
                Turn::Calls(calls) => calls,
            };
            let mut results = Vec::new();
            for call in calls {
                match self.run(&call)? {
                    Ran::Accepted(verdict) => return Ok(verdict),
                    Ran::Result(text) => results.push(ToolResult {
                        id: call.id,
                        text,
                        failed: false,
                    }),
                    Ran::Mistake(text) => results.push(ToolResult {
                        id: call.id,
                        text,
                        failed: true,
                    }),
                }
            }
            talk.give(results);
        }
        Err(CaseFailure::BadAnswer.into())
    }

    fn run(&mut self, call: &ToolCall) -> Result<Ran, Stopped> {
        match call.name.as_str() {
            prompt::GET_EVIDENCE => {
                #[derive(Deserialize)]
                struct Wanted {
                    kinds: Vec<EvidenceKind>,
                }
                let Ok(wanted) = serde_json::from_value::<Wanted>(call.arguments.clone()) else {
                    self.bad_answer()?;
                    return Ok(Ran::Mistake("kinds must be a list of known kinds".into()));
                };
                let mut text = String::new();
                for kind in EvidenceKind::ALL {
                    if wanted.kinds.contains(&kind) {
                        text.push_str(&self.read(kind)?);
                        text.push('\n');
                    }
                }
                text.push_str(&format!("{} seconds left.", self.time_left()?.as_secs()));
                Ok(Ran::Result(text))
            }
            prompt::SUBMIT_VERDICT => match self.submit(call.arguments.clone())? {
                Ok(verdict) => Ok(Ran::Accepted(verdict)),
                Err(why) => Ok(Ran::Mistake(why)),
            },
            _ => {
                self.bad_answer()?;
                Ok(Ran::Mistake("there is no such tool".into()))
            }
        }
    }

    /// The inner error is for the model to correct.
    fn submit(&mut self, answer: Value) -> Result<Result<CaseVerdict, String>, Stopped> {
        let why = match self.read_verdict(answer) {
            Ok(verdict) => match self.case.submit(verdict.clone()) {
                Ok(()) => return Ok(Ok(verdict)),
                Err(Rejected::Fix(why)) => why,
                Err(Rejected::Over) => return Err(Stopped::Over),
            },
            Err(why) => why,
        };
        self.bad_answer()?;
        Ok(Err(why))
    }

    fn read_verdict(&self, answer: Value) -> Result<CaseVerdict, String> {
        #[derive(Deserialize)]
        struct Given {
            verdict: VerdictLevel,
            confidence: f64,
            headline: String,
            explanation: String,
            cited: Vec<String>,
            #[serde(default)]
            rule: RuleParts,
        }
        #[derive(Default, Deserialize)]
        #[serde(default)]
        struct RuleParts {
            program: String,
            parent: String,
            folder: String,
            command_contains: Vec<String>,
        }
        let given: Given = serde_json::from_value(answer)
            .map_err(|why| format!("the answer is not valid: {why}"))?;
        // Some models give a share of 1.
        let confidence = if given.confidence > 0.0 && given.confidence < 1.0 {
            given.confidence * 100.0
        } else {
            given.confidence
        };
        if !(0.0..=100.0).contains(&confidence) {
            return Err("confidence must be from 0 to 100".to_string());
        }
        let shown = |text: &str| self.names.show(text);
        let part = |text: &str| (!text.trim().is_empty()).then(|| shown(text));
        let rule = RuleConditions {
            file_sha256: None,
            program: part(&given.rule.program),
            parent: part(&given.rule.parent),
            folder: part(&given.rule.folder),
            command_contains: given
                .rule
                .command_contains
                .iter()
                .filter_map(|piece| part(piece))
                .collect(),
        };
        let has_rule = given.verdict == VerdictLevel::Malicious
            && !rule.command_contains.is_empty()
            // The real value never left the PC, so this could not match.
            && !rule.command_contains.iter().any(|piece| piece.contains("[secret]"));
        Ok(CaseVerdict {
            verdict: given.verdict,
            confidence: confidence.round() as u8,
            headline: shown(&given.headline),
            explanation: shown(&given.explanation),
            cited: given
                .cited
                .iter()
                .map(|id| id.trim_matches(['[', ']', ' ']).to_string())
                .collect(),
            rule: has_rule.then_some(rule),
        })
    }

    fn bad_answer(&mut self) -> Result<(), Stopped> {
        self.bad_answers += 1;
        if self.bad_answers >= MAX_BAD_ANSWERS {
            return Err(CaseFailure::BadAnswer.into());
        }
        Ok(())
    }

    fn with_one_answer(&mut self, model: &Model<'_>) -> Result<CaseVerdict, Stopped> {
        let helper = model.choice.provider.style() == Style::Helper;
        let evidence = self.all_evidence(helper)?;
        let system = prompt::for_one_answer(!helper);
        let form = prompt::verdict_form();
        let mut correction = String::new();
        loop {
            let question = format!("{evidence}{correction}");
            let time = self.time_left()?;
            let answer = if helper {
                model
                    .helper
                    .ask(&system, &question, prompt::GRAMMAR, time)?
            } else {
                ask_local(model.http, model.choice, &system, &question, &form, time)?
            };
            let why = match json_in(&answer) {
                Some(answer) => match self.submit(answer)? {
                    Ok(verdict) => return Ok(verdict),
                    Err(why) => why,
                },
                None => {
                    self.bad_answer()?;
                    "it was not a whole JSON object".to_string()
                }
            };
            correction = format!("\nYour last answer could not be used: {why}.\n");
        }
    }

    /// The most telling kinds come first, because the end may not fit.
    fn all_evidence(&mut self, helper: bool) -> Result<String, Stopped> {
        let (room, fact_room) = if helper {
            (HELPER_EVIDENCE_CHARS, HELPER_FACT_CHARS)
        } else {
            (LOCAL_EVIDENCE_CHARS, usize::MAX)
        };
        let mut text = String::new();
        let mut used = 0;
        let mut left_out = 0;
        for kind in [
            EvidenceKind::Alert,
            EvidenceKind::ProcessTree,
            EvidenceKind::ProgramFile,
            EvidenceKind::Activity,
            EvidenceKind::History,
            EvidenceKind::FileText,
        ] {
            let mut facts = self.case.evidence(kind).map_err(|_| Stopped::Over)?;
            let all = facts.len();
            facts.retain_mut(|fact| {
                if fact.value.chars().count() > fact_room {
                    fact.value = fact.value.chars().take(fact_room).collect();
                    fact.value.push_str(" (cut short)");
                }
                let size = fact.value.chars().count() + fact.label.len() + 20;
                let fits = used + size <= room;
                used += if fits { size } else { 0 };
                fits
            });
            left_out += all - facts.len();
            text.push_str(&format!("{}\n{}\n", kind.as_str(), prompt::facts(&facts)));
        }
        if left_out > 0 {
            text.push_str(&format!("{left_out} more facts did not fit.\n"));
        }
        Ok(text)
    }
}

enum Ran {
    Accepted(CaseVerdict),
    Result(String),
    Mistake(String),
}

/// The JSON object in an answer that may have words or marks around it.
fn json_in(answer: &str) -> Option<Value> {
    // A thinking model can write its thoughts first.
    let answer = answer.rsplit("</think>").next()?;
    let (start, end) = (answer.find('{')?, answer.rfind('}')?);
    serde_json::from_str(answer.get(start..=end)?).ok()
}
