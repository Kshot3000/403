//! Live-style Kernel-File writes have no payload. The ransomware fast-path
//! must sample the tracked file, count each existing file it scrambled once, and
//! leave programs alone that only fill new files with compressed data.

use chrono::{DateTime, Duration, Utc};
use common::ProcessInfo;
use service::etw_collector::dispatch::{Context, Dispatcher};
use service::etw_collector::kernel_file;
use service::etw_collector::{GUID_KERNEL_FILE, GUID_KERNEL_PROCESS};
use service::guardrails::{evaluate, GuardrailObservation, GuardrailRule};
use service::{ingest_event, BaselineStore, ProcessTreeGraph};
use std::fs;
use std::path::PathBuf;
use uuid::Uuid;

const TIME: u64 = 133_485_408_000_000_001;

fn guid(value: &str) -> Uuid {
    Uuid::parse_str(value).unwrap()
}

fn process(pid: u32, ppid: u32, name: &str, path: &str) -> ProcessInfo {
    ProcessInfo {
        pid,
        ppid,
        image_name: name.into(),
        image_path: path.into(),
        command_line: Some(name.into()),
        sha256: None,
        is_signed: false,
        signer_name: None,
        integrity_level: None,
        lineage: Vec::new(),
    }
}

fn wide(data: &mut Vec<u8>, text: &str) {
    data.extend(text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
}

fn kernel_start(pid: u32, parent: u32, path: &str) -> Vec<u8> {
    let mut data = pid.to_le_bytes().to_vec();
    data.extend(TIME.to_le_bytes());
    data.extend(parent.to_le_bytes());
    data.extend(1u32.to_le_bytes());
    wide(&mut data, path);
    data
}

fn file_create(path: &str) -> Vec<u8> {
    let mut data = 0x11u64.to_le_bytes().to_vec();
    data.extend(0x33u64.to_le_bytes());
    data.extend(7u32.to_le_bytes());
    data.extend([0; 12]);
    wide(&mut data, path);
    data
}

fn file_write() -> Vec<u8> {
    let mut data = 0u64.to_le_bytes().to_vec();
    data.extend(0x11u64.to_le_bytes());
    data.extend(0x33u64.to_le_bytes());
    data.extend(0x44u64.to_le_bytes());
    data.extend(7u32.to_le_bytes());
    data.extend(4096u32.to_le_bytes());
    data.extend(0u32.to_le_bytes());
    data.extend(0u32.to_le_bytes());
    data
}

fn scratch_dir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!("403-rw-{}", Uuid::new_v4().simple()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn start_locker(dispatcher: &mut Dispatcher, graph: &mut ProcessTreeGraph, t0: DateTime<Utc>) {
    let start = dispatcher
        .decode(
            guid(GUID_KERNEL_PROCESS),
            1,
            0,
            &kernel_start(200, 100, r"C:\Users\Public\locker.exe"),
        )
        .unwrap();
    dispatcher
        .normalize(
            graph,
            start,
            Context {
                timestamp: t0,
                process: process(200, 100, "locker.exe", r"C:\Users\Public\locker.exe"),
                sample: None,
            },
        )
        .unwrap();
}

const LOCKER: &str = r"C:\Users\Public\locker.exe";

/// What a program does to one file, in kernel event order.
#[derive(Clone, Copy)]
enum Step<'a> {
    Open(&'a str),
    MakeNew(&'a str),
    /// Opens an existing file and empties it, which the kernel also reports as new.
    Empty(&'a str),
    Write,
    RenameTo(&'a str),
    Delete(&'a str),
}
use Step::{Delete, Empty, MakeNew, Open, RenameTo, Write};

struct Lab {
    dispatcher: Dispatcher,
    graph: ProcessTreeGraph,
    store: BaselineStore,
    dir: PathBuf,
    now: DateTime<Utc>,
}

impl Lab {
    fn new() -> Self {
        let now = DateTime::<Utc>::from_timestamp(1_704_067_200, 100).unwrap();
        let (mut dispatcher, mut graph) = (Dispatcher::new(), ProcessTreeGraph::new());
        start_locker(&mut dispatcher, &mut graph, now);
        Self {
            dispatcher,
            graph,
            store: BaselineStore::open_in_memory().unwrap(),
            dir: scratch_dir(),
            now,
        }
    }

    fn file(&self, name: &str, contents: &[u8]) -> String {
        let path = self.dir.join(name);
        fs::write(&path, contents).unwrap();
        path.to_str().unwrap().to_string()
    }

    /// Five milliseconds pass with each event.
    fn run(&mut self, steps: &[Step]) {
        // The kernel names a file when it is opened, reports how that ended, and
        // names it again when the program asked for a new file.
        let events = steps.iter().flat_map(|step| match step {
            Open(path) => vec![(12, 1, file_create(path)), (24, 0, file_end(1))],
            MakeNew(path) => vec![
                (12, 1, file_create(path)),
                (24, 0, file_end(2)),
                (30, 1, file_create(path)),
            ],
            Empty(path) => vec![
                (12, 1, file_create(path)),
                (24, 0, file_end(3)),
                (30, 1, file_create(path)),
            ],
            Write => vec![(16, 1, file_write())],
            RenameTo(path) => vec![(27, 1, path_event(path))],
            Delete(path) => vec![(26, 1, path_event(path))],
        });
        for (id, version, data) in events {
            if !kernel_file::is_wanted(id, &data) {
                continue;
            }
            self.now += Duration::milliseconds(5);
            let decoded = self
                .dispatcher
                .decode(guid(GUID_KERNEL_FILE), id, version, &data)
                .unwrap();
            self.dispatcher
                .normalize(
                    &mut self.graph,
                    decoded,
                    Context {
                        timestamp: self.now,
                        process: process(200, 100, "locker.exe", LOCKER),
                        sample: None,
                    },
                )
                .unwrap();
        }
    }

    fn damaged(&mut self) -> u32 {
        self.graph.guardrail_context(200, 100, self.now).1
    }

    /// Whether 403 would freeze the program now.
    fn freezes(&mut self) -> bool {
        let (parent_image_name, mutation_count_3s, avg_entropy_3s) =
            self.graph.guardrail_context(200, 100, self.now);
        let decision = evaluate(
            &GuardrailObservation {
                process: process(200, 100, "locker.exe", LOCKER),
                parent_image_name,
                mutation_count_3s,
                avg_entropy_3s,
                opened_lsass_handle: false,
            },
            true,
        );
        decision.fast_path_override
            && decision
                .hits
                .iter()
                .any(|hit| hit.rule == GuardrailRule::RansomwareFastPath)
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn file_end(result: u64) -> Vec<u8> {
    let mut data = 0x11u64.to_le_bytes().to_vec();
    data.extend(result.to_le_bytes());
    data.extend([0; 4]);
    data
}

fn path_event(path: &str) -> Vec<u8> {
    let mut data = 0x11u64.to_le_bytes().to_vec();
    data.extend(0x33u64.to_le_bytes());
    data.extend([0; 24]); // FileKey, ExtraInformation, thread, InfoClass
    wide(&mut data, path);
    data
}

fn scrambled() -> Vec<u8> {
    (0..=255).cycle().take(4096).collect()
}

#[test]
fn overwriting_existing_files_with_random_data_is_stopped() {
    let mut lab = Lab::new();
    for n in 0..20 {
        let path = lab.file(&format!("{n}.docx"), &scrambled());
        lab.run(&[Open(&path), Write, Write]);
    }
    assert_eq!(lab.damaged(), 20);
    assert!(!lab.freezes());
    let path = lab.file("last.docx", &scrambled());
    lab.run(&[Open(&path), Write]);
    assert!(lab.freezes());

    // The same through the whole scoring path.
    let (parent, count, entropy) = lab.graph.guardrail_context(200, 100, lab.now);
    let event = common::TelemetryEvent {
        event_id: Uuid::new_v4(),
        timestamp_utc: lab.now,
        event_type: common::EventType::FileWriteBurst,
        process: process(200, 100, "locker.exe", LOCKER),
        metrics_window_60s: None,
        network_detail: None,
        script_detail: None,
    };
    let now = lab.now;
    let decision = ingest_event(&lab.store, &event, parent, count, entropy, false, now).unwrap();
    assert!(decision.fast_path_override);
}

#[test]
fn emptying_and_refilling_existing_files_is_stopped() {
    let mut lab = Lab::new();
    // A new file before each, so a leftover "made new" cannot excuse the next one.
    for n in 0..21 {
        let note = lab.file(&format!("note{n}"), b"plain");
        let path = lab.file(&format!("{n}.docx"), &scrambled());
        lab.run(&[MakeNew(&note), Write, Empty(&path), Write]);
    }
    assert!(lab.freezes());
}

#[test]
fn a_busy_program_cannot_hide_an_overwrite_and_one_file_is_not_read_forever() {
    let mut lab = Lab::new();
    let log = lab.file("app.log", b"plain text");
    lab.run(&[Open(&log)]);
    lab.run(&[Write; 400]);
    // Two seconds of writes, four looks in each, one modified file.
    let seen = lab
        .graph
        .file_writes_in(200, lab.now, Duration::seconds(60));
    assert_eq!(seen.0, 1);
    for n in 0..21 {
        let path = lab.file(&format!("{n}.docx"), &scrambled());
        lab.run(&[Open(&path), Write]);
    }
    assert!(lab.freezes());
}

#[test]
fn renaming_first_or_last_does_not_hide_an_overwrite() {
    let mut lab = Lab::new();
    for n in 0..21 {
        let after = lab.file(&format!("{n}.docx.locked"), &scrambled());
        let before = after.trim_end_matches(".locked").to_string();
        lab.run(&[Open(&before), RenameTo(&after), Write]);
    }
    assert!(lab.freezes());

    let mut lab = Lab::new();
    for n in 0..21 {
        let before = lab.file(&format!("{n}.docx"), &scrambled());
        let after = format!("{before}.locked");
        lab.run(&[Open(&before), Write, RenameTo(&after)]);
    }
    assert!(lab.freezes());
}

#[test]
fn swapping_originals_for_scrambled_copies_is_stopped_in_either_order() {
    for delete_first in [false, true] {
        for ending in ["docx.locked", "locked", "docx"] {
            let mut lab = Lab::new();
            for n in 0..21 {
                let original = lab.dir.join(format!("{n}.docx"));
                let original = original.to_str().unwrap();
                let copy = lab.file(&format!("{n}.{ending}"), &scrambled());
                if delete_first {
                    lab.run(&[Open(original), Delete(original), MakeNew(&copy), Write]);
                } else if copy != original {
                    lab.run(&[MakeNew(&copy), Write, Open(original), Delete(original)]);
                }
            }
            if delete_first || ending != "docx" {
                assert!(lab.freezes(), "{ending}, delete first: {delete_first}");
            }
        }
    }
}

#[test]
fn downloading_unpacking_and_saving_new_files_is_left_alone() {
    let mut lab = Lab::new();
    // A download: one new file, many writes.
    let download = lab.file("setup.bin", &scrambled());
    lab.run(&[MakeNew(&download)]);
    lab.run(&[Write; 300]);
    assert_eq!(lab.damaged(), 0);
    // Unpacking, then opening the same files again.
    for n in 0..100 {
        let path = lab.file(&format!("cache/{n}.bin").replace('/', "-"), &scrambled());
        lab.run(&[MakeNew(&path), Write, Open(&path), Write]);
    }
    assert_eq!(lab.damaged(), 0);
    // Saving to a temporary file, renaming it, then writing it once more.
    for n in 0..100 {
        let path = lab.file(&format!("saved{n}.bin"), &scrambled());
        let temporary = lab.file(&format!("tmp{n}"), &scrambled());
        lab.run(&[
            MakeNew(&temporary),
            Write,
            RenameTo(&path),
            Open(&path),
            Write,
        ]);
    }
    assert_eq!(lab.damaged(), 0);
    // Writing one old file, like a game's data file, over and over.
    let data = lab.file("game.pak", &scrambled());
    lab.run(&[Open(&data)]);
    lab.run(&[Write; 300]);
    assert_eq!(lab.damaged(), 1);
    // None of it looks like modified files to the risk score either.
    let (modified, _) = lab
        .graph
        .file_writes_in(200, lab.now, Duration::seconds(60));
    assert_eq!(modified, 1);
}

#[test]
fn saving_over_photos_is_left_alone_but_scrambling_them_is_not() {
    let mut photo = vec![0xFF, 0xD8, 0xFF, 0xE0];
    photo.extend(scrambled());
    let mut lab = Lab::new();
    for n in 0..60 {
        let path = lab.file(&format!("{n}.jpg"), &photo);
        lab.run(&[Open(&path), Write]);
    }
    assert_eq!(lab.damaged(), 0);
    for n in 0..21 {
        let path = lab.file(&format!("{n}.jpg"), &scrambled());
        lab.run(&[Open(&path), Write]);
    }
    assert!(lab.freezes());
}

#[test]
fn plain_or_unreadable_files_do_not_count() {
    let mut lab = Lab::new();
    for n in 0..60 {
        let path = lab.file(&format!("{n}.txt"), &[0x41; 512]);
        lab.run(&[Open(&path), Write]);
    }
    assert_eq!(lab.damaged(), 0);
    for n in 0..60 {
        let gone = lab.dir.join(format!("gone{n}.txt"));
        lab.run(&[Open(gone.to_str().unwrap()), Write]);
    }
    assert_eq!(lab.damaged(), 0);
}

#[test]
fn opening_files_is_not_a_change() {
    let mut lab = Lab::new();
    for n in 0..60 {
        let path = lab.file(&format!("{n}.bin"), &scrambled());
        lab.run(&[Open(&path)]);
    }
    assert_eq!(lab.damaged(), 0);
}
