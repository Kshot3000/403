//! Lets a model judge made-up cases with the AI guard's own code.
//! `evals/ai_guard/run.py` starts it. Reads one case per line, as
//! `{"id": "...", "facts": [["alert", "Command", "..."]]}`, and writes one
//! answer per line.

use common::guard::{CaseFailure, EvidenceKind};
use common::meaning;
use investigator::exam::Paper;
use investigator::redact::Redactor;
use investigator::{http::Curl, investigate, Choice, Helper, Model, Provider};
use serde::Deserialize;
use serde_json::json;
use std::io::{BufRead, Write};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[derive(Deserialize)]
struct Case {
    id: String,
    facts: Vec<(EvidenceKind, String, String)>,
}

/// `403-ask` and its model file, from `ASK_EXE` and `ASK_MODEL`.
struct Ask;

impl Helper for Ask {
    fn is_ready(&self) -> bool {
        true
    }

    fn ask(
        &self,
        system: &str,
        user: &str,
        grammar: &str,
        _: Duration,
    ) -> Result<String, CaseFailure> {
        let run = || -> std::io::Result<String> {
            let mut child = Command::new(std::env::var("ASK_EXE").expect("ASK_EXE"))
                .arg(std::env::var("ASK_MODEL").expect("ASK_MODEL"))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?;
            let request = json!({"system": system, "user": user, "grammar": grammar});
            child
                .stdin
                .take()
                .expect("stdin")
                .write_all(request.to_string().as_bytes())?;
            Ok(String::from_utf8_lossy(&child.wait_with_output()?.stdout).into())
        };
        run().map_err(|_| CaseFailure::Unreachable)
    }
}

/// The facts that the service adds by itself (see guard/evidence.rs).
fn knowledge(case: &Case) -> Vec<(EvidenceKind, &'static str)> {
    let value = |wanted: &str| {
        let found = case.facts.iter().find(|(_, label, _)| label == wanted);
        found.map_or("", |(_, _, value)| value.as_str())
    };
    let count = |label: &str| value(label).parse().unwrap_or(0);
    let path = value("Path");
    let randomness = value("Randomness of the new contents");
    let randomness = randomness.split(' ').next().and_then(|n| n.parse().ok());
    let commands = meaning::of_command(value("Command"));
    let mut known: Vec<_> = commands
        .into_iter()
        .map(|text| (EvidenceKind::Alert, text))
        .collect();
    let signed = value("Signature").starts_with("signed");
    let start = meaning::of_start(path, value("Started by"), signed);
    known.extend(start.map(|text| (EvidenceKind::ProcessTree, text)));
    known.extend(meaning::of_folder(path).map(|text| (EvidenceKind::ProgramFile, text)));
    let changes = meaning::of_changes(
        path,
        count("Files changed in a minute"),
        count("Files renamed"),
        randomness.unwrap_or(0.0),
    );
    known.extend(changes.map(|text| (EvidenceKind::Activity, text)));
    known
}

fn main() {
    let mut args = std::env::args().skip(1);
    let provider = args.next().expect("a provider, such as built_in");
    let provider: Provider = serde_json::from_value(json!(provider)).expect("a known provider");
    let mut choice = Choice::usual(provider);
    if let Some(model) = args.next() {
        choice.model = model;
    }
    let key = std::env::var("API_KEY").unwrap_or_default();
    for line in std::io::stdin().lock().lines() {
        let case: Case = serde_json::from_str(&line.expect("a line")).expect("a case");
        let mut paper = Paper::default();
        for (kind, label, value) in &case.facts {
            paper.add(*kind, label, value);
        }
        for (kind, known) in knowledge(&case) {
            paper.add(kind, meaning::LABEL, known);
        }
        let model = Model {
            http: &Curl,
            helper: &Ask,
            choice: &choice,
            key: &key,
        };
        let started = Instant::now();
        let time = Duration::from_secs(600);
        let result = investigate(&model, &mut paper, Redactor::off(), time);
        let answer = match &result {
            Ok(verdict) => json!(verdict),
            Err(why) => json!({"stopped": format!("{why:?}")}),
        };
        println!(
            "{}",
            json!({"id": case.id, "seconds": started.elapsed().as_secs(), "answer": answer})
        );
    }
}
