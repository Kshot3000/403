//! Turns what the service knows into short facts that an investigator can cite.
//!
//! Reading a program file can take a while, so it is done without holding the
//! service's lock. Everything here only reads.

use super::cases::Case;
use super::journal::{Journal, NoteKind, Program};
use super::store::GuardStore;
use crate::baseline::BaselineStore;
use anyhow::Result;
use chrono::{DateTime, Utc};
use common::guard::{CaseState, EvidenceFact, EvidenceKind, MAX_FACT_CHARS};
use common::{meaning, process_file_name, shannon_entropy};
use inference::file_model::{inspect, telling_text, FileModel};
use std::borrow::Cow;

const MAX_FACTS_PER_KIND: usize = 30;
const MAX_CHILDREN: usize = 8;

/// Programs that malware likes to be mistaken for.
const WINDOWS_PROGRAMS: &[&str] = &[
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "smss.exe",
    "services.exe",
    "winlogon.exe",
    "wininit.exe",
    "explorer.exe",
    "dllhost.exe",
    "conhost.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "taskhostw.exe",
    "spoolsv.exe",
    "runtimebroker.exe",
    "powershell.exe",
    "cmd.exe",
    "dwm.exe",
    "sihost.exe",
];

/// Drops control and invisible characters, which can hide text from a person.
pub(crate) fn clean(text: &str, max_chars: usize) -> String {
    let mut cleaned = String::new();
    for ch in text.chars().take(max_chars) {
        let hidden = matches!(ch, '\u{00ad}' | '\u{061c}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
            | '\u{e0000}'..='\u{e007f}');
        match ch {
            '\n' | '\r' | '\t' => cleaned.push(' '),
            _ if ch.is_control() || hidden => {}
            _ => cleaned.push(ch),
        }
    }
    cleaned.trim().to_string()
}

type Line = (&'static str, String);

fn line(label: &'static str, value: impl Into<String>) -> Line {
    (label, value.into())
}

/// What 403 itself knows. These texts never hold anything that a program wrote.
fn known(texts: impl IntoIterator<Item = &'static str>) -> impl Iterator<Item = Line> {
    texts.into_iter().map(|text| line(meaning::LABEL, text))
}

/// Facts with ids. The same case always numbers them the same way.
pub(crate) fn number(kind: EvidenceKind, lines: Vec<Line>) -> Vec<EvidenceFact> {
    lines
        .into_iter()
        .take(MAX_FACTS_PER_KIND)
        .enumerate()
        .map(|(index, (label, value))| EvidenceFact {
            id: format!("{}.{}", kind.as_str(), index + 1),
            kind,
            label: label.to_string(),
            value: clean(&value, MAX_FACT_CHARS),
        })
        .collect()
}

pub(crate) fn in_windows_folder(path: &str) -> bool {
    let path = path.replace('/', "\\").to_ascii_lowercase();
    let path = path.strip_prefix(r"\\?\").unwrap_or(&path);
    // Kernel events name a drive by its device.
    let below_drive = match path.strip_prefix(r"\device\harddiskvolume") {
        Some(rest) => rest.trim_start_matches(|ch: char| ch.is_ascii_digit()),
        None => path.get(2..).unwrap_or(""),
    };
    // Any program can write to these two.
    below_drive.starts_with(r"\windows\")
        && !below_drive.starts_with(r"\windows\temp\")
        && !below_drive.starts_with(r"\windows\tasks\")
}

/// `signed` is only true when Windows confirmed a signature, so its absence
/// is not proof that there is none.
fn signature(path: &str, signed: bool, signer: Option<&str>) -> String {
    match (signed, signer) {
        (true, Some(signer)) => format!("signed by {signer}"),
        (true, None) => "signed".to_string(),
        (false, _) if in_windows_folder(path) => {
            "not confirmed. That is common for Windows' own programs, whose signatures are kept \
             outside the file"
                .to_string()
        }
        (false, _) => "no valid signature found".to_string(),
    }
}

/// The path as people know it. Kernel events name a drive by its device.
pub(crate) fn drive_path(path: &str) -> Cow<'_, str> {
    if !path.starts_with(r"\Device\") {
        return Cow::Borrowed(path);
    }
    match crate::etw_collector::kernel_file::resolve_sample_path(path) {
        Some(found) => Cow::Owned(found.to_string_lossy().into_owned()),
        None => Cow::Borrowed(path),
    }
}

/// The file part of the evidence, which needs no lock.
#[derive(Debug, Clone)]
pub(crate) struct FileQuestion {
    pub path: String,
    pub name: String,
    pub signed: bool,
    pub signer: Option<String>,
    pub sha256: Option<String>,
    pub first_seen: Option<String>,
}

impl FileQuestion {
    pub(crate) fn about(case: &Case, baseline: &BaselineStore) -> Result<Self> {
        let first_seen = match case.sha256.as_deref() {
            Some(sha) => baseline.binary_first_seen(sha)?,
            None => None,
        };
        Ok(Self {
            path: case.record.program_path.clone(),
            name: case.record.program.clone(),
            signed: case.signed,
            signer: case.signer.clone(),
            sha256: case.sha256.clone(),
            first_seen,
        })
    }

    pub(crate) fn text(&self) -> Vec<Line> {
        let Some(data) = crate::image_hash::read_image(&self.path) else {
            return vec![line("File", "it could not be read, or is over 64 MB")];
        };
        let found = telling_text(&data);
        if found.is_empty() {
            return vec![line(
                "Text in the file",
                "no web addresses, system commands or other telling text was found",
            )];
        }
        found
            .into_iter()
            .map(|text| line("Text in the file", text))
            .collect()
    }

    pub(crate) fn file(&self) -> Vec<Line> {
        let mut lines = vec![
            line("Path", self.path.as_str()),
            line(
                "Signature",
                signature(&self.path, self.signed, self.signer.as_deref()),
            ),
        ];
        lines.extend(known(meaning::of_folder(&self.path)));
        let is_windows_name = WINDOWS_PROGRAMS
            .iter()
            .any(|name| name.eq_ignore_ascii_case(process_file_name(&self.name)));
        if is_windows_name && !in_windows_folder(&self.path) {
            lines.push(line(
                "Name",
                "the same as a Windows program, but it is not in the Windows folder",
            ));
        }
        let pretends = [
            "pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt", "zip", "mp4",
        ];
        let stem = self.name.to_ascii_lowercase();
        let stem = stem.rsplit_once('.').map_or("", |(stem, _)| stem);
        if pretends
            .iter()
            .any(|end| stem.ends_with(&format!(".{end}")))
        {
            lines.push(line("Name", "looks like a document, but it is a program"));
        }
        if let Some(sha) = &self.sha256 {
            lines.push(line("SHA-256", sha.as_str()));
        }
        lines.push(line(
            "First seen on this PC",
            self.first_seen.as_deref().unwrap_or("not recorded"),
        ));
        if let Some(origin) = downloaded_from(&self.path) {
            lines.push(line("Downloaded", origin));
        }
        let Some(data) = crate::image_hash::read_image(&self.path) else {
            lines.push(line("File", "it is gone, or it could not be read"));
            return lines;
        };
        lines.push(line("Size", format!("{} KB", data.len().div_ceil(1024))));
        if !self.signed {
            if let Some(score) = FileModel::shared().score(&data) {
                let verdict = if score >= FileModel::shared().alert_threshold() {
                    "above the level that raises an alert"
                } else {
                    "below the level that raises an alert"
                };
                lines.push(line(
                    "403's file model",
                    format!("risk {score:.3} of 1, {verdict}"),
                ));
            }
        }
        let Some(report) = inspect(&data) else {
            lines.push(line("Type", "not a Windows program file"));
            return lines;
        };
        lines.push(line("Type", format!("{}-bit Windows program", report.bits)));
        let sections: Vec<String> = report
            .sections
            .iter()
            .map(|part| {
                format!(
                    "{} {} KB, randomness {:.1} of 8{}",
                    if part.name.is_empty() {
                        "(no name)"
                    } else {
                        &part.name
                    },
                    part.bytes.div_ceil(1024),
                    part.randomness,
                    if part.can_change_itself {
                        ", code that can change itself"
                    } else {
                        ""
                    }
                )
            })
            .collect();
        lines.push(line("Parts of the file", sections.join("; ")));
        if report
            .sections
            .iter()
            .any(|part| part.runs_code && part.randomness > 7.2)
        {
            lines.push(line(
                "Packing",
                "the code is compressed or encrypted, so its real content is hidden",
            ));
        }
        lines.push(line(
            "Windows functions",
            format!(
                "names {} from {} libraries",
                report.functions, report.libraries
            ),
        ));
        for (ability, functions) in &report.abilities {
            lines.push(line(
                "Has functions to",
                format!("{ability} ({})", functions.join(", ")),
            ));
        }
        if report.extra_bytes > 0 {
            let start = data.len()
                - usize::try_from(report.extra_bytes)
                    .unwrap_or(0)
                    .min(data.len());
            lines.push(line(
                "Data after the program",
                format!(
                    "{} KB, randomness {:.1} of 8. Installers have this too",
                    report.extra_bytes.div_ceil(1024),
                    shannon_entropy(&data[start..])
                ),
            ));
        }
        lines
    }
}

/// Windows notes where a downloaded file came from beside the file itself.
fn downloaded_from(path: &str) -> Option<String> {
    use std::io::Read;
    let path = crate::etw_collector::kernel_file::resolve_sample_path(path)?;
    let mut mark = path.into_os_string();
    mark.push(":Zone.Identifier");
    let mut text = String::new();
    std::fs::File::open(mark)
        .ok()?
        .take(4096)
        .read_to_string(&mut text)
        .ok()?;
    origin(&text)
}

fn origin(mark: &str) -> Option<String> {
    let value = |name: &str| {
        mark.lines()
            .filter_map(|line| line.trim().split_once('='))
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.trim().to_string())
            .filter(|value| !value.is_empty())
    };
    let zone = value("ZoneId")?;
    let from = value("HostUrl").or_else(|| value("ReferrerUrl"));
    match (zone.as_str(), from) {
        (_, Some(from)) => Some(format!("from {from}")),
        ("3" | "4", None) => Some("from the internet".to_string()),
        _ => None,
    }
}

pub(crate) fn alert(case: &Case, now: DateTime<Utc>) -> Vec<Line> {
    let record = &case.record;
    let mut lines = vec![
        line("Rule", record.trigger.as_str()),
        line("What it found", record.trigger_summary.as_str()),
        line("Program", record.program.as_str()),
    ];
    if let Some(command) = &record.command {
        lines.push(line("Command", command.as_str()));
        let script = decoded(command);
        let whole = format!("{command} {}", script.as_deref().unwrap_or(""));
        lines.extend(script.map(|script| line("Decoded command", script)));
        lines.extend(known(meaning::of_command(&whole)));
    }
    let state = match (record.frozen, record.ended) {
        (true, _) => "frozen by 403 until the case is decided",
        (_, true) => "it has already ended",
        _ => "still running",
    };
    lines.push(line("State", state));
    lines.push(line(
        "Time since the alert",
        format!("{} seconds", (now - case.opened).num_seconds().max(0)),
    ));
    lines
}

/// The text behind PowerShell's `-EncodedCommand`.
fn decoded(command: &str) -> Option<String> {
    if !crate::guardrails::has_encoded_command_flag(command) {
        return None;
    }
    let packed = command
        .split_whitespace()
        .map(|part| part.trim_matches(['"', '\'']))
        .filter(|part| part.len() >= 16)
        .max_by_key(|part| part.len())?;
    let bytes = base64(packed)?;
    let (units, rest) = bytes.as_chunks::<2>();
    if units.is_empty() || !rest.is_empty() {
        return None;
    }
    let units: Vec<u16> = units.iter().map(|unit| u16::from_le_bytes(*unit)).collect();
    String::from_utf16(&units).ok()
}

fn base64(text: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(text.len() / 4 * 3);
    let (mut held, mut bits) = (0u32, 0);
    for letter in text.trim_end_matches('=').bytes() {
        let value = match letter {
            b'A'..=b'Z' => letter - b'A',
            b'a'..=b'z' => letter - b'a' + 26,
            b'0'..=b'9' => letter - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        held = held << 6 | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((held >> bits) as u8);
            held &= (1 << bits) - 1;
        }
    }
    Some(bytes)
}

fn describe(program: &Program) -> String {
    let command = program.command.as_deref().unwrap_or("command not recorded");
    format!(
        "{}, {}, {}",
        program.path,
        signature(&program.path, program.signed, program.signer.as_deref()),
        clean(command, 400)
    )
}

pub(crate) fn process_tree(case: &Case, journal: &Journal) -> Vec<Line> {
    let path = &case.record.program_path;
    let parent = case.record.started_by.as_deref().unwrap_or("");
    let start = meaning::of_start(path, parent, case.signed || in_windows_folder(path));
    let Some(program) = journal.same_run(case.record.pid, case.started) else {
        let mut lines = vec![line("Started by", known_parent(case))];
        lines.extend(known(start));
        return lines;
    };
    let mut lines: Vec<Line> = journal
        .ancestors(program)
        .into_iter()
        .enumerate()
        .map(|(index, parent)| {
            let label = if index == 0 {
                "Started by"
            } else {
                "Which was started by"
            };
            line(label, describe(parent))
        })
        .collect();
    if lines.is_empty() {
        lines.push(line("Started by", known_parent(case)));
    }
    lines.extend(known(start));
    let children = journal.children(program);
    if children.is_empty() {
        lines.push(line("Programs it started", "none"));
    }
    let more = children.len().saturating_sub(MAX_CHILDREN);
    for child in children.into_iter().take(MAX_CHILDREN) {
        lines.push(line("Program it started", describe(child)));
    }
    if more > 0 {
        lines.push(line("Programs it started", format!("and {more} more")));
    }
    lines
}

fn known_parent(case: &Case) -> String {
    match &case.record.started_by {
        Some(parent) => format!("{parent}. Its command was not recorded"),
        None => "not known. It started before 403 did, or its parent did".to_string(),
    }
}

pub(crate) fn activity(
    case: &Case,
    journal: &Journal,
    baseline: &BaselineStore,
) -> Result<Vec<Line>> {
    let Some(program) = journal.same_run(case.record.pid, case.started) else {
        return Ok(vec![line("Activity", "403 has no record of it any more")]);
    };
    let mut programs = vec![program];
    programs.extend(journal.children(program).into_iter().take(MAX_CHILDREN));
    let mut lines = Vec::new();
    for (index, seen) in programs.iter().enumerate() {
        let who = if index == 0 {
            String::new()
        } else {
            format!("{}: ", seen.name)
        };
        let busiest = &seen.busiest;
        if busiest.files_modified_count + busiest.files_renamed_count > 0 {
            lines.push(line(
                "Files changed in its busiest minute",
                format!(
                    "{who}{} written, {} renamed, average randomness {:.1} of 8",
                    busiest.files_modified_count,
                    busiest.files_renamed_count,
                    busiest.avg_written_file_entropy
                ),
            ));
            lines.extend(known(meaning::of_changes(
                &seen.path,
                busiest.files_modified_count,
                busiest.files_renamed_count,
                busiest.avg_written_file_entropy,
            )));
        }
        if busiest.outbound_bytes_total > 0 {
            lines.push(line(
                "Sent to the internet in its busiest minute",
                format!(
                    "{who}{} KB to {} addresses",
                    busiest.outbound_bytes_total.div_ceil(1024),
                    busiest.unique_external_ips
                ),
            ));
        }
    }
    let mut notes: Vec<_> = programs
        .iter()
        .enumerate()
        .flat_map(|(index, seen)| seen.notes.iter().map(move |note| (index, *seen, note)))
        .collect();
    notes.sort_by_key(|(_, _, note)| note.at);
    for (index, seen, note) in notes {
        let who = if index == 0 {
            String::new()
        } else {
            format!("{}: ", seen.name)
        };
        let after = (note.at - case.started).num_milliseconds() as f64 / 1000.0;
        let times = match note.times {
            1 => String::new(),
            times => format!(", {times} times"),
        };
        let (label, extra) = match note.kind {
            NoteKind::Connection => ("Connected to", String::new()),
            NoteKind::Lookup => {
                let new = baseline
                    .domain_first_seen(&note.text)?
                    .is_none_or(|first| first >= case.started);
                let extra = if new {
                    ", new on this PC"
                } else {
                    ", seen before on this PC"
                };
                ("Looked up", extra.to_string())
            }
            NoteKind::Script => ("Ran script", String::new()),
        };
        lines.push(line(
            label,
            format!(
                "{who}{}{extra}{times}, {after:.1} s after the start",
                note.text
            ),
        ));
    }
    if lines.is_empty() {
        lines.push(line(
            "Activity",
            "no file changes, connections or scripts were recorded",
        ));
    }
    Ok(lines)
}

pub(crate) fn history(
    case: &Case,
    store: &GuardStore,
    baseline: &BaselineStore,
    earlier: &[Case],
) -> Result<Vec<Line>> {
    let command = case.record.command.as_deref().unwrap_or("");
    let (mut same_command, mut same_path, mut commands, mut all) = (0, 0, 0, 0);
    for start in store.starts()? {
        all += start.count;
        if start.path != case.record.program_path {
            continue;
        }
        same_path += start.count;
        commands += 1;
        if start.command == command {
            same_command += start.count;
        }
    }
    // The start that opened the case is recorded too.
    let mut lines = vec![
        line(
            "Earlier starts of this program in 7 days",
            match u64::saturating_sub(same_path, 1) {
                0 => "none recorded".to_string(),
                times => format!("{times}. Different commands, with this one: {commands}"),
            },
        ),
        line(
            "Earlier starts with this exact command",
            match u64::saturating_sub(same_command, 1) {
                0 => "none recorded".to_string(),
                times => times.to_string(),
            },
        ),
        line(
            "Program starts that 403 recorded in all",
            format!("{all}. It only records them while the AI guard is on"),
        ),
    ];
    let alerts = baseline.alerts_about(&case.record.program, 200)?;
    let mut counts: Vec<(String, u32)> = Vec::new();
    for rule in alerts {
        match counts.iter_mut().find(|(known, _)| *known == rule) {
            Some((_, count)) => *count += 1,
            None => counts.push((rule, 1)),
        }
    }
    if !counts.is_empty() {
        let counts: Vec<String> = counts
            .iter()
            .map(|(rule, count)| format!("{rule} {count}"))
            .collect();
        lines.push(line(
            "Alerts about programs with this name",
            counts.join(", "),
        ));
    }
    for other in earlier.iter().rev().take(200) {
        if other.record.id == case.record.id || other.fingerprint != case.fingerprint {
            continue;
        }
        let ended = match other.record.state {
            CaseState::Harmful => "was judged harmful",
            CaseState::Harmless => "was judged harmless",
            CaseState::Allowed => "was allowed by the person",
            CaseState::Removed => "was removed by the person",
            _ => continue,
        };
        lines.push(line(
            "Earlier case about the same thing",
            format!("{ended} on {}", other.record.opened_utc),
        ));
        if lines.len() >= 10 {
            break;
        }
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hidden_characters_are_removed() {
        assert_eq!(clean("a\u{202e}b\u{200b}c\n\u{7}d \u{e0041}", 50), "abc d");
        assert_eq!(clean("abcdef", 3), "abc");
    }

    #[test]
    fn the_windows_folder_is_not_any_folder_with_that_name() {
        for inside in [
            r"C:\Windows\System32\cmd.exe",
            r"\Device\HarddiskVolume12\Windows\explorer.exe",
            r"\\?\C:\WINDOWS\regedit.exe",
        ] {
            assert!(in_windows_folder(inside), "{inside}");
        }
        for outside in [
            r"C:\Users\Sam\Windows\svchost.exe",
            r"C:\Windows\Temp\svchost.exe",
            r"\Device\HarddiskVolume3\Users\Public\cmd.exe",
            "",
        ] {
            assert!(!in_windows_folder(outside), "{outside}");
        }
    }

    #[test]
    fn encoded_commands_are_decoded() {
        // "Write-Output 403" in UTF-16.
        let command = "powershell -enc VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAA0ADAAMwA=";
        assert_eq!(decoded(command).as_deref(), Some("Write-Output 403"));
        assert_eq!(decoded("powershell -enc !!!!!!!!!!!!!!!!!!!!!!"), None);
        assert_eq!(decoded("notepad VwByAGkAdABlAC0ATwB1AHQA"), None);
    }

    #[test]
    fn download_marks_are_read() {
        let mark = "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://a.example/\r\nHostUrl=https://b.example/x.exe\r\n";
        assert_eq!(origin(mark).unwrap(), "from https://b.example/x.exe");
        assert_eq!(origin("ZoneId=3").unwrap(), "from the internet");
        assert_eq!(origin("ZoneId=0"), None);
        assert_eq!(origin("nonsense"), None);
    }
}
