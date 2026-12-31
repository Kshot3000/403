//! A short memory of what each program did, so that a case has something to
//! look at. Kept in the service's memory only, with fixed limits.

use chrono::{DateTime, Duration, Utc};
use common::{EventType, TelemetryEvent, WindowMetrics60s};
use std::collections::{HashMap, VecDeque};

const MAX_PROGRAMS: usize = 2048;
const MAX_NOTES: usize = 60;
const MAX_SCRIPT_CHARS: usize = 600;
const KEEP_ENDED_MINUTES: i64 = 30;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NoteKind {
    Connection,
    Lookup,
    Script,
}

#[derive(Debug, Clone)]
pub(crate) struct Note {
    pub at: DateTime<Utc>,
    pub kind: NoteKind,
    pub text: String,
    pub times: u32,
}

#[derive(Debug, Clone)]
pub(crate) struct Program {
    pub pid: u32,
    pub ppid: u32,
    /// Tells two programs apart that had the same process id.
    pub started: DateTime<Utc>,
    pub ended: Option<DateTime<Utc>>,
    pub name: String,
    pub path: String,
    pub command: Option<String>,
    pub signed: bool,
    pub signer: Option<String>,
    pub notes: VecDeque<Note>,
    /// The busiest minute seen so far.
    pub busiest: WindowMetrics60s,
}

#[derive(Default)]
pub(crate) struct Journal {
    programs: HashMap<u32, Program>,
}

impl Journal {
    pub(crate) fn record(&mut self, event: &TelemetryEvent) {
        let process = &event.process;
        let known = self.programs.get(&process.pid).is_some_and(|program| {
            event.event_type != EventType::ProcessStart && program.name == process.image_name
        });
        if !known {
            if event.event_type == EventType::ProcessStop {
                return;
            }
            self.make_room(event.timestamp_utc);
            self.programs.insert(
                process.pid,
                Program {
                    pid: process.pid,
                    ppid: process.ppid,
                    started: event.timestamp_utc,
                    ended: None,
                    name: process.image_name.clone(),
                    path: super::evidence::drive_path(&process.image_path).into_owned(),
                    command: None,
                    signed: process.is_signed,
                    signer: process.signer_name.clone(),
                    notes: VecDeque::new(),
                    busiest: WindowMetrics60s::default(),
                },
            );
        }
        let Some(program) = self.programs.get_mut(&process.pid) else {
            return;
        };
        if program.command.is_none() {
            program.command.clone_from(&process.command_line);
        }
        if event.event_type == EventType::ProcessStop {
            program.ended = Some(event.timestamp_utc);
            return;
        }
        if let Some(metrics) = &event.metrics_window_60s {
            let busiest = &mut program.busiest;
            if metrics.files_modified_count >= busiest.files_modified_count {
                busiest.files_modified_count = metrics.files_modified_count;
                busiest.avg_written_file_entropy = metrics.avg_written_file_entropy;
            }
            busiest.files_renamed_count =
                busiest.files_renamed_count.max(metrics.files_renamed_count);
            busiest.unique_external_ips =
                busiest.unique_external_ips.max(metrics.unique_external_ips);
            busiest.outbound_bytes_total = busiest
                .outbound_bytes_total
                .max(metrics.outbound_bytes_total);
            busiest.child_processes_spawned = busiest
                .child_processes_spawned
                .max(metrics.child_processes_spawned);
        }
        let note = match event.event_type {
            EventType::NetworkConnect => event.network_detail.as_ref().and_then(|network| {
                let ip = network.remote_ip.as_deref()?;
                let port = network.remote_port.unwrap_or(0);
                Some((NoteKind::Connection, format!("{ip} port {port}")))
            }),
            EventType::DnsQuery => event
                .network_detail
                .as_ref()
                .and_then(|network| network.dns_domain.clone())
                .map(|domain| (NoteKind::Lookup, domain)),
            EventType::PowershellScriptBlock => event
                .script_detail
                .as_ref()
                .and_then(|script| script.script_snippet_truncated.as_deref())
                .map(|text| {
                    let text = text.chars().take(MAX_SCRIPT_CHARS).collect();
                    (NoteKind::Script, text)
                }),
            _ => None,
        };
        if let Some((kind, text)) = note {
            program.note(event.timestamp_utc, kind, text);
        }
    }

    fn make_room(&mut self, now: DateTime<Utc>) {
        if self.programs.len() < MAX_PROGRAMS {
            return;
        }
        let old = now - Duration::minutes(KEEP_ENDED_MINUTES);
        self.programs
            .retain(|_, program| program.ended.is_none_or(|ended| ended > old));
        while self.programs.len() >= MAX_PROGRAMS {
            // Ended programs go first, then the ones that started longest ago.
            let oldest = self
                .programs
                .values()
                .min_by_key(|program| (program.ended.is_none(), program.started))
                .map(|program| program.pid);
            match oldest {
                Some(pid) => self.programs.remove(&pid),
                None => break,
            };
        }
    }

    pub(crate) fn get(&self, pid: u32) -> Option<&Program> {
        self.programs.get(&pid)
    }

    /// The same run of the program, not a later one with the same id.
    pub(crate) fn same_run(&self, pid: u32, started: DateTime<Utc>) -> Option<&Program> {
        self.get(pid).filter(|program| program.started == started)
    }

    /// The programs above this one, nearest first.
    pub(crate) fn ancestors(&self, program: &Program) -> Vec<&Program> {
        let mut found: Vec<&Program> = Vec::new();
        let mut child = program;
        while let Some(parent) = self.get(child.ppid) {
            // A later program can reuse the id of a parent that has ended.
            if parent.pid == child.pid || parent.started > child.started || found.len() >= 6 {
                break;
            }
            found.push(parent);
            child = parent;
        }
        found
    }

    pub(crate) fn children(&self, program: &Program) -> Vec<&Program> {
        let mut found: Vec<&Program> = self
            .programs
            .values()
            .filter(|child| {
                child.ppid == program.pid
                    && child.pid != program.pid
                    && child.started >= program.started
                    && program.ended.is_none_or(|ended| child.started <= ended)
            })
            .collect();
        found.sort_by_key(|child| child.started);
        found
    }
}

impl Program {
    fn note(&mut self, at: DateTime<Utc>, kind: NoteKind, text: String) {
        if let Some(known) = self
            .notes
            .iter_mut()
            .find(|note| note.kind == kind && note.text == text)
        {
            known.times = known.times.saturating_add(1);
            return;
        }
        // Keep the first half, so that later noise can't push out the start.
        if self.notes.len() >= MAX_NOTES {
            self.notes.remove(MAX_NOTES / 2);
        }
        self.notes.push_back(Note {
            at,
            kind,
            text,
            times: 1,
        });
    }
}
