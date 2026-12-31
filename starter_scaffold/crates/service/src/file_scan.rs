//! Checks the file of each unsigned program that starts with the file model.
//!
//! Reading and scoring a file can take a while, so this runs on its own thread
//! and never delays the rules. It only raises an alert. With the AI guard on,
//! the alert opens a case, which can freeze the program while an AI checks it.

use crate::baseline::NewAlert;
use crate::runtime::SharedRuntime;
use anyhow::{anyhow, Result};
use chrono::Utc;
use common::ipc::{AlertScore, ScoreSource};
use common::{ContainmentAction, EventType, TelemetryEvent};
use inference::file_model::FileModel;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

pub(crate) const RULE_ID: &str = "harmful_file_model";
const SUMMARY: &str = "The detection model says this unsigned program file looks harmful";
const QUEUE: usize = 256;
const MAX_REMEMBERED: usize = 2048;
/// One alert per file in this time, however often the program starts.
const REPEAT_ALERT: Duration = Duration::from_secs(10 * 60);

pub(crate) struct FileScanner {
    sender: Option<SyncSender<TelemetryEvent>>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl FileScanner {
    pub(crate) fn start(runtime: SharedRuntime) -> Self {
        let (sender, receiver) = sync_channel(QUEUE);
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let worker = std::thread::Builder::new()
            .name("403-file-scan".to_string())
            .spawn(move || scan_files(&runtime, &receiver, &stopped));
        if let Err(err) = &worker {
            tracing::warn!(error = %err, "Program files will not be checked");
        }
        Self {
            sender: Some(sender),
            stop,
            worker: worker.ok(),
        }
    }

    /// Queue the program file when an unsigned program starts.
    pub(crate) fn offer(&self, event: &TelemetryEvent) {
        if event.event_type != EventType::ProcessStart || event.process.is_signed {
            return;
        }
        if let Some(sender) = &self.sender {
            if sender.try_send(event.clone()).is_err() {
                tracing::warn!(proc = %event.process.image_name, "Program file not checked");
            }
        }
    }
}

impl Drop for FileScanner {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.sender = None;
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

struct Checked {
    length: u64,
    modified: SystemTime,
    score: Option<f32>,
    alerted: Option<Instant>,
}

fn scan_files(runtime: &SharedRuntime, queue: &Receiver<TelemetryEvent>, stop: &AtomicBool) {
    let mut known: HashMap<String, Checked> = HashMap::new();
    for event in queue {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        if let Err(err) = scan(runtime, &event, &mut known) {
            tracing::warn!(error = %err, "Program file alert was not saved");
        }
    }
}

fn scan(
    runtime: &SharedRuntime,
    event: &TelemetryEvent,
    known: &mut HashMap<String, Checked>,
) -> Result<()> {
    let model = FileModel::shared();
    scan_with(runtime, event, known, model.alert_threshold(), |data| {
        model.score(data)
    })
}

fn scan_with(
    runtime: &SharedRuntime,
    event: &TelemetryEvent,
    known: &mut HashMap<String, Checked>,
    alert_threshold: f32,
    score: impl Fn(&[u8]) -> Option<f32>,
) -> Result<()> {
    let path = &event.process.image_path;
    let Some((length, modified)) = crate::image_hash::image_stamp(path) else {
        return Ok(());
    };
    let unchanged = |file: &Checked| file.length == length && file.modified == modified;
    if !known.get(path).is_some_and(unchanged) {
        if known.len() >= MAX_REMEMBERED {
            known.clear();
        }
        let started = Instant::now();
        let score = crate::image_hash::read_image(path).and_then(|data| score(&data));
        tracing::info!(
            proc = %event.process.image_name,
            score,
            milliseconds = started.elapsed().as_millis() as u64,
            "Checked program file"
        );
        let file = Checked {
            length,
            modified,
            score,
            alerted: None,
        };
        known.insert(path.clone(), file);
    }
    let Some(file) = known.get_mut(path) else {
        return Ok(());
    };
    let Some(score) = file.score.filter(|score| *score >= alert_threshold) else {
        return Ok(());
    };
    if file.alerted.is_some_and(|at| at.elapsed() < REPEAT_ALERT) {
        return Ok(());
    }
    raise_alert(runtime, event, score)?;
    file.alerted = Some(Instant::now());
    Ok(())
}

fn raise_alert(runtime: &SharedRuntime, event: &TelemetryEvent, score: f32) -> Result<()> {
    let mut runtime = runtime
        .lock()
        .map_err(|_| anyhow!("service runtime lock poisoned"))?;
    let now = Utc::now();
    let learning_mode = runtime.store.is_learning_mode(now)?;
    let id = runtime.store.insert_scored_alert(
        NewAlert {
            event_id: &event.event_id.to_string(),
            timestamp: event.timestamp_utc,
            rule_id: RULE_ID,
            severity: "high",
            pid: Some(event.process.pid),
            image_name: Some(event.process.image_name.as_str()),
            summary: SUMMARY,
            action_taken: if learning_mode {
                ContainmentAction::LogOnly
            } else {
                ContainmentAction::PromptUser
            },
            learning_mode,
            fast_path_override: false,
        },
        Some(AlertScore {
            value: score,
            source: ScoreSource::FileModel,
        }),
    )?;
    runtime.lineages.record(event, &[id]);
    crate::guard::after_file_alert(&mut runtime, event, SUMMARY, id, now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::ServiceRuntime;
    use common::ProcessInfo;
    use std::cell::Cell;
    use std::sync::Mutex;
    use uuid::Uuid;

    struct Folder(std::path::PathBuf);

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn setup() -> (Folder, SharedRuntime, TelemetryEvent) {
        let folder = std::env::temp_dir().join(format!("403-scan-{}", Uuid::new_v4().simple()));
        std::fs::create_dir_all(&folder).unwrap();
        let program = folder.join("tool.exe");
        std::fs::write(&program, b"first version").unwrap();
        let runtime = ServiceRuntime::open_in_memory(folder.join("vault")).unwrap();
        let event = TelemetryEvent {
            event_id: Uuid::new_v4(),
            timestamp_utc: Utc::now(),
            event_type: EventType::ProcessStart,
            process: ProcessInfo {
                pid: 4242,
                ppid: 1000,
                image_name: "tool.exe".to_string(),
                image_path: program.to_string_lossy().into_owned(),
                command_line: None,
                sha256: None,
                is_signed: false,
                signer_name: None,
                integrity_level: None,
                lineage: vec!["explorer.exe".to_string(), "tool.exe".to_string()],
            },
            metrics_window_60s: None,
            network_detail: None,
            script_detail: None,
        };
        (Folder(folder), Arc::new(Mutex::new(runtime)), event)
    }

    fn alerts(runtime: &SharedRuntime) -> Vec<common::AlertRecord> {
        runtime.lock().unwrap().store.list_alerts(10).unwrap()
    }

    #[test]
    fn a_harmful_file_raises_one_alert_and_is_scored_once() {
        let (_folder, runtime, event) = setup();
        let mut known = HashMap::new();
        let scored = Cell::new(0);
        let score = |_: &[u8]| {
            scored.set(scored.get() + 1);
            Some(0.99)
        };
        for _ in 0..3 {
            scan_with(&runtime, &event, &mut known, 0.9, score).unwrap();
        }
        let alerts = alerts(&runtime);
        assert_eq!((alerts.len(), scored.get()), (1, 1));
        assert_eq!(alerts[0].rule_id, RULE_ID);
        let expected = AlertScore {
            value: 0.99,
            source: ScoreSource::FileModel,
        };
        assert_eq!(alerts[0].tier1, Some(expected));

        // A changed file is a different program.
        std::fs::write(&event.process.image_path, b"second, longer version").unwrap();
        scan_with(&runtime, &event, &mut known, 0.9, score).unwrap();
        assert_eq!(scored.get(), 2);
    }

    #[test]
    fn safe_unreadable_and_missing_files_raise_nothing() {
        let (_folder, runtime, mut event) = setup();
        let mut known = HashMap::new();
        scan_with(&runtime, &event, &mut known, 0.9, |_| Some(0.89)).unwrap();
        known.clear();
        scan_with(&runtime, &event, &mut known, 0.9, |_| None).unwrap();
        event.process.image_path.push_str(".gone");
        scan_with(&runtime, &event, &mut known, 0.9, |_| Some(1.0)).unwrap();
        assert!(alerts(&runtime).is_empty());
    }

    #[test]
    fn only_unsigned_starts_are_checked() {
        let (sender, receiver) = sync_channel(4);
        let scanner = FileScanner {
            sender: Some(sender),
            stop: Arc::new(AtomicBool::new(false)),
            worker: None,
        };
        let (_folder, _runtime, mut event) = setup();
        scanner.offer(&event);
        event.process.is_signed = true;
        scanner.offer(&event);
        event.process.is_signed = false;
        event.event_type = EventType::ProcessStop;
        scanner.offer(&event);
        assert_eq!(receiver.try_iter().count(), 1);
    }
}
