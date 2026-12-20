//! Live-style Kernel-File writes have no payload. The ransomware fast-path
//! must sample the tracked file, ignore create bookkeeping, and stay
//! fail-closed when the path cannot be read.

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

fn remember_create(
    dispatcher: &mut Dispatcher,
    graph: &mut ProcessTreeGraph,
    path: &str,
    t0: DateTime<Utc>,
) {
    let created = dispatcher
        .decode(guid(GUID_KERNEL_FILE), 12, 1, &file_create(path))
        .unwrap();
    dispatcher
        .normalize(
            graph,
            created,
            Context {
                timestamp: t0,
                process: process(200, 100, "locker.exe", r"C:\Users\Public\locker.exe"),
                sample: None,
            },
        )
        .unwrap();
}

#[test]
fn sampled_high_entropy_writes_trip_ransomware_fast_path_without_injected_payload() {
    let dir = scratch_dir();
    let target = dir.join("doc.locked");
    let high: Vec<u8> = (0..=255).cycle().take(4096).collect();
    fs::write(&target, &high).unwrap();
    assert!(kernel_file::written_entropy(&high) > 7.2);

    let t0 = DateTime::<Utc>::from_timestamp(1_704_067_200, 100).unwrap();
    let mut dispatcher = Dispatcher::new();
    let mut graph = ProcessTreeGraph::new();
    let store = BaselineStore::open_in_memory().unwrap();
    start_locker(&mut dispatcher, &mut graph, t0);
    remember_create(&mut dispatcher, &mut graph, target.to_str().unwrap(), t0);

    let mut last = None;
    for i in 0..51 {
        let decoded = dispatcher
            .decode(guid(GUID_KERNEL_FILE), 16, 1, &file_write())
            .unwrap();
        last = Some(
            dispatcher
                .normalize(
                    &mut graph,
                    decoded,
                    Context {
                        timestamp: t0 + Duration::milliseconds(i * 20),
                        process: process(200, 100, "locker.exe", r"C:\Users\Public\locker.exe"),
                        sample: None,
                    },
                )
                .unwrap(),
        );
    }

    let event = last.unwrap();
    let (parent, mutations, entropy) = graph.guardrail_context(200, 100, event.timestamp_utc);
    assert!(mutations > 50, "mutations={mutations}");
    assert!(entropy > 7.2, "entropy={entropy}");
    let decision = ingest_event(
        &store,
        &event,
        parent,
        mutations,
        entropy,
        false,
        event.timestamp_utc,
    )
    .unwrap();
    assert!(decision
        .hits
        .iter()
        .any(|hit| hit.rule == GuardrailRule::RansomwareFastPath));
    assert!(decision.fast_path_override);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn creates_do_not_dilute_write_entropy_or_inflate_mutation_count() {
    let dir = scratch_dir();
    let target = dir.join("note.txt");
    fs::write(&target, [0x41u8; 256]).unwrap();

    let t0 = DateTime::<Utc>::from_timestamp(1_704_067_200, 100).unwrap();
    let mut dispatcher = Dispatcher::new();
    let mut graph = ProcessTreeGraph::new();
    start_locker(&mut dispatcher, &mut graph, t0);

    for i in 0..51 {
        remember_create(
            &mut dispatcher,
            &mut graph,
            target.to_str().unwrap(),
            t0 + Duration::milliseconds(i),
        );
    }
    let (_parent, mutations, entropy) =
        graph.guardrail_context(200, 100, t0 + Duration::milliseconds(50));
    assert_eq!(mutations, 0, "creates must not count as writes");
    assert_eq!(entropy, 0.0);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn missing_or_low_entropy_samples_do_not_trip_fast_path() {
    let dir = scratch_dir();
    let target = dir.join("plain.txt");
    fs::write(&target, [0x41u8; 512]).unwrap();

    let t0 = DateTime::<Utc>::from_timestamp(1_704_067_200, 100).unwrap();
    let mut dispatcher = Dispatcher::new();
    let mut graph = ProcessTreeGraph::new();
    start_locker(&mut dispatcher, &mut graph, t0);
    remember_create(&mut dispatcher, &mut graph, target.to_str().unwrap(), t0);

    for i in 0..51 {
        let decoded = dispatcher
            .decode(guid(GUID_KERNEL_FILE), 16, 1, &file_write())
            .unwrap();
        dispatcher
            .normalize(
                &mut graph,
                decoded,
                Context {
                    timestamp: t0 + Duration::milliseconds(i * 10),
                    process: process(200, 100, "locker.exe", r"C:\Users\Public\locker.exe"),
                    sample: None,
                },
            )
            .unwrap();
    }
    let (_parent, mutations, entropy) =
        graph.guardrail_context(200, 100, t0 + Duration::milliseconds(500));
    assert!(mutations > 50);
    assert!(entropy < 7.2, "entropy={entropy}");
    let decision = evaluate(
        &GuardrailObservation {
            process: process(200, 100, "locker.exe", r"C:\Users\Public\locker.exe"),
            parent_image_name: None,
            mutation_count_3s: mutations,
            avg_entropy_3s: entropy,
            opened_lsass_handle: false,
        },
        false,
    );
    assert!(!decision
        .hits
        .iter()
        .any(|hit| hit.rule == GuardrailRule::RansomwareFastPath));

    let mut missing = Dispatcher::new();
    let mut missing_graph = ProcessTreeGraph::new();
    start_locker(&mut missing, &mut missing_graph, t0);
    remember_create(
        &mut missing,
        &mut missing_graph,
        dir.join("gone.bin").to_str().unwrap(),
        t0,
    );
    for i in 0..51 {
        let decoded = missing
            .decode(guid(GUID_KERNEL_FILE), 16, 1, &file_write())
            .unwrap();
        missing
            .normalize(
                &mut missing_graph,
                decoded,
                Context {
                    timestamp: t0 + Duration::milliseconds(i * 10),
                    process: process(200, 100, "locker.exe", r"C:\Users\Public\locker.exe"),
                    sample: None,
                },
            )
            .unwrap();
    }
    let (_parent, missing_mutations, missing_entropy) =
        missing_graph.guardrail_context(200, 100, t0 + Duration::milliseconds(500));
    assert!(missing_mutations > 50);
    assert_eq!(missing_entropy, 0.0);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn injected_sample_overrides_on_disk_bytes() {
    let dir = scratch_dir();
    let target = dir.join("override.bin");
    fs::write(&target, [0x41u8; 512]).unwrap();
    let high: Vec<u8> = (0..=255).cycle().take(4096).collect();

    let t0 = DateTime::<Utc>::from_timestamp(1_704_067_200, 100).unwrap();
    let mut dispatcher = Dispatcher::new();
    let mut graph = ProcessTreeGraph::new();
    start_locker(&mut dispatcher, &mut graph, t0);
    remember_create(&mut dispatcher, &mut graph, target.to_str().unwrap(), t0);

    for i in 0..51 {
        let decoded = dispatcher
            .decode(guid(GUID_KERNEL_FILE), 16, 1, &file_write())
            .unwrap();
        dispatcher
            .normalize(
                &mut graph,
                decoded,
                Context {
                    timestamp: t0 + Duration::milliseconds(i * 10),
                    process: process(200, 100, "locker.exe", r"C:\Users\Public\locker.exe"),
                    sample: Some(&high),
                },
            )
            .unwrap();
    }
    let (_parent, mutations, entropy) =
        graph.guardrail_context(200, 100, t0 + Duration::milliseconds(500));
    assert!(mutations > 50);
    assert!(entropy > 7.2, "entropy={entropy}");

    let _ = fs::remove_dir_all(&dir);
}
