//! Linux coverage for the bounded ETW intake bridge: five-provider decode,
//! fail-closed unknown GUIDs, backpressure, drain, and `process_event`.

use chrono::{DateTime, Utc};
use common::EventType;
use service::etw_collector::bridge::{self, RawRecord, Submit};
use service::etw_collector::{
    GUID_DNS_CLIENT, GUID_KERNEL_FILE, GUID_KERNEL_PROCESS, GUID_POWERSHELL, GUID_TCPIP,
};
use service::pipeline::{process_event, PipelineObservation};
use service::{ServiceRuntime, SharedProcessTreeGraph};
use tokio::sync::mpsc;
use uuid::Uuid;

const TIME: u64 = 133_485_408_000_000_001;

fn guid(value: &str) -> Uuid {
    Uuid::parse_str(value).unwrap()
}

fn at() -> DateTime<Utc> {
    DateTime::<Utc>::from_timestamp(1_704_067_200, 100).unwrap()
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

fn ipv4(ip: [u8; 4], port: u16) -> Vec<u8> {
    let mut addr = vec![0u8; 16];
    addr[0..2].copy_from_slice(&2u16.to_le_bytes());
    addr[2..4].copy_from_slice(&port.to_be_bytes());
    addr[4..8].copy_from_slice(&ip);
    addr
}

fn tcp_connect(tcb: u64, remote: &[u8]) -> Vec<u8> {
    let local = ipv4([10, 0, 0, 2], 50000);
    let mut data = tcb.to_le_bytes().to_vec();
    data.extend((local.len() as u32).to_le_bytes());
    data.extend(local);
    data.extend((remote.len() as u32).to_le_bytes());
    data.extend(remote);
    data.extend([0; 8]);
    data
}

fn dns_query(name: &str) -> Vec<u8> {
    let mut data = Vec::new();
    wide(&mut data, name);
    data.extend(1u32.to_le_bytes());
    data.extend(0u64.to_le_bytes());
    wide(&mut data, "");
    data.extend([0; 16]);
    data
}

fn powershell_4104(text: &str) -> Vec<u8> {
    let mut data = 1i32.to_le_bytes().to_vec();
    data.extend(1i32.to_le_bytes());
    wide(&mut data, text);
    wide(&mut data, "11111111-1111-1111-1111-111111111111");
    wide(&mut data, "");
    data
}

fn raw(provider: &str, event_id: u16, version: u8, pid: u32, user_data: Vec<u8>) -> RawRecord {
    RawRecord {
        provider: guid(provider),
        event_id,
        version,
        process_id: pid,
        timestamp: at(),
        user_data,
    }
}

#[tokio::test]
async fn bridge_events_feed_process_event_for_all_five_providers() {
    let (producer, worker, _) = bridge::channel(16);
    let tree = SharedProcessTreeGraph::new();
    let (tx, mut rx) = mpsc::channel(16);

    for record in [
        raw(
            GUID_KERNEL_PROCESS,
            1,
            0,
            4,
            kernel_start(300, 100, r"C:\Synthetic\powershell.exe"),
        ),
        raw(GUID_KERNEL_FILE, 16, 1, 300, file_write()),
        raw(
            GUID_TCPIP,
            1002,
            0,
            300,
            tcp_connect(0x55, &ipv4([198, 51, 100, 20], 443)),
        ),
        raw(GUID_DNS_CLIENT, 3006, 0, 300, dns_query("bridge.test")),
        raw(
            GUID_POWERSHELL,
            4104,
            1,
            300,
            powershell_4104("Write-Output bridge"),
        ),
    ] {
        assert_eq!(producer.try_submit(record), Submit::Queued);
    }
    drop(producer);

    let report = worker.run(&tree, &tx).await.unwrap();
    drop(tx);
    assert_eq!(report.dispatch.decoded, 5);
    assert_eq!(report.intake.forwarded, 5);

    let vault = std::env::temp_dir().join(format!("403-bridge-{}", Uuid::new_v4().simple()));
    let mut runtime = ServiceRuntime::open_in_memory(&vault).unwrap();
    runtime
        .store
        .ensure_learning_mode_started(Utc::now())
        .unwrap();

    let mut seen = Vec::new();
    while let Some(event) = rx.recv().await {
        let (parent_image_name, mutation_count_3s, avg_entropy_3s) = tree.with_graph_mut(|graph| {
            graph.guardrail_context(event.process.pid, event.process.ppid, event.timestamp_utc)
        });
        process_event(
            &mut runtime,
            &event,
            PipelineObservation {
                parent_image_name,
                mutation_count_3s,
                avg_entropy_3s,
                opened_lsass_handle: false,
                now: event.timestamp_utc,
            },
        )
        .unwrap();
        seen.push(event.event_type);
    }
    assert_eq!(
        seen,
        [
            EventType::ProcessStart,
            EventType::FileWriteBurst,
            EventType::NetworkConnect,
            EventType::DnsQuery,
            EventType::PowershellScriptBlock,
        ]
    );
    let _ = std::fs::remove_dir_all(vault);
}

#[tokio::test]
async fn saturated_intake_counts_drops_and_keeps_accepted_order() {
    let (producer, worker, stats) = bridge::channel(2);
    let tree = SharedProcessTreeGraph::new();
    let (tx, mut rx) = mpsc::channel(8);
    assert_eq!(
        producer.try_submit(raw(
            GUID_KERNEL_PROCESS,
            1,
            0,
            4,
            kernel_start(41, 1, r"C:\Synthetic\a.exe"),
        )),
        Submit::Queued
    );
    assert_eq!(
        producer.try_submit(raw(
            GUID_KERNEL_PROCESS,
            1,
            0,
            4,
            kernel_start(42, 1, r"C:\Synthetic\b.exe"),
        )),
        Submit::Queued
    );
    assert_eq!(
        producer.try_submit(raw(
            GUID_KERNEL_PROCESS,
            1,
            0,
            4,
            kernel_start(43, 1, r"C:\Synthetic\c.exe"),
        )),
        Submit::Full
    );
    drop(producer);
    let report = worker.run(&tree, &tx).await.unwrap();
    drop(tx);
    assert_eq!(rx.recv().await.unwrap().process.pid, 41);
    assert_eq!(rx.recv().await.unwrap().process.pid, 42);
    assert!(rx.recv().await.is_none());
    assert_eq!(report.intake.dropped_full, 1);
    assert_eq!(stats.snapshot().queued, 2);
    assert!(tree.with_graph(|graph| graph.get(43).is_none()));
}

fn start_at(pid: u32, created: u64, path: &str) -> RawRecord {
    let mut bytes = kernel_start(pid, 100, path);
    bytes[4..12].copy_from_slice(&created.to_le_bytes());
    raw(GUID_KERNEL_PROCESS, 1, 0, 4, bytes)
}

fn stop_at(pid: u32, created: u64, exit: u64) -> RawRecord {
    let mut bytes = pid.to_le_bytes().to_vec();
    bytes.extend(created.to_le_bytes());
    bytes.extend(exit.to_le_bytes());
    bytes.extend([0; 29]);
    raw(GUID_KERNEL_PROCESS, 2, 0, 4, bytes)
}

#[tokio::test]
async fn an_orphan_stop_blocks_delayed_starts_but_allows_new_lifetimes() {
    let (producer, worker, _) = bridge::channel(16);
    let tree = SharedProcessTreeGraph::new();
    let (tx, mut rx) = mpsc::channel(16);
    let stale = start_at(200, TIME, r"C:\Synthetic\stale.exe");
    let new = start_at(200, TIME + 20, r"C:\Synthetic\new.exe");
    let mut write = raw(GUID_KERNEL_FILE, 16, 1, 200, file_write());
    write.timestamp += chrono::Duration::seconds(1);
    for record in [
        stop_at(200, TIME, TIME + 10),
        stale.clone(),
        write.clone(),
        new.clone(),
        stale,
        new,
        stop_at(200, TIME, TIME + 10),
        write,
    ] {
        assert_eq!(producer.try_submit(record), Submit::Queued);
    }
    drop(producer);
    let report = worker.run(&tree, &tx).await.unwrap();
    assert_eq!(report.intake.normalize_failed, 6);
    assert_eq!(report.intake.forwarded, 2);
    for kind in [EventType::ProcessStart, EventType::FileWriteBurst] {
        let event = rx.try_recv().unwrap();
        assert_eq!(event.event_type, kind);
        assert_eq!(event.process.image_name, "new.exe");
    }
}

#[tokio::test]
async fn newer_stop_without_start_invalidates_old_owner_and_lineage() {
    let (producer, worker, _) = bridge::channel(8);
    let tree = SharedProcessTreeGraph::new();
    let (tx, mut rx) = mpsc::channel(8);
    let mut write = raw(GUID_KERNEL_FILE, 16, 1, 200, file_write());
    write.timestamp += chrono::Duration::seconds(1);
    for record in [
        start_at(200, TIME, r"C:\Synthetic\old.exe"),
        raw(
            GUID_KERNEL_PROCESS,
            1,
            0,
            4,
            kernel_start(201, 200, r"C:\Synthetic\child.exe"),
        ),
        stop_at(200, TIME + 10, TIME + 20),
        write,
        start_at(200, TIME + 10, r"C:\Synthetic\missing.exe"),
    ] {
        assert_eq!(producer.try_submit(record), Submit::Queued);
    }
    drop(producer);
    let report = worker.run(&tree, &tx).await.unwrap();
    assert_eq!(report.intake.forwarded, 2);
    assert_eq!(report.intake.normalize_failed, 3);
    for pid in [200, 201] {
        let event = rx.try_recv().unwrap();
        assert_eq!(event.event_type, EventType::ProcessStart);
        assert_eq!(event.process.pid, pid);
    }
    tree.with_graph(|graph| {
        assert!(graph.get(200).is_none());
        assert!(graph.get(201).is_some());
        assert!(graph.children_of(100).is_empty());
        assert!(graph.children_of(200).is_empty());
        assert_eq!(graph.lineage(201), ["child.exe"]);
    });
}

#[tokio::test]
async fn overflow_stop_retires_the_owner_without_forwarding_an_event() {
    let (producer, worker, stats) = bridge::channel(1);
    let tree = SharedProcessTreeGraph::new();
    let (tx, mut rx) = mpsc::channel::<common::TelemetryEvent>(4);
    assert_eq!(
        producer.try_submit(start_at(200, TIME, r"C:\Synthetic\demo.exe")),
        Submit::Queued
    );
    assert_eq!(
        producer.clone().try_submit(stop_at(200, TIME, TIME + 10)),
        Submit::Full
    );
    let sender = async move {
        assert_eq!(rx.recv().await.unwrap().event_type, EventType::ProcessStart);
        let mut write = raw(GUID_KERNEL_FILE, 16, 1, 200, file_write());
        write.timestamp += chrono::Duration::seconds(1);
        assert_eq!(producer.try_submit(write), Submit::Queued);
        drop(producer);
        assert!(rx.recv().await.is_none());
    };
    let shared = &tree;
    let (report, ()) = tokio::join!(async move { worker.run(shared, &tx).await }, sender);
    let counts = report.unwrap().intake;
    assert_eq!(counts, stats.snapshot());
    assert_eq!(counts.queued, 2);
    assert_eq!(counts.forwarded, 1);
    assert_eq!(counts.lifecycle_dropped_full, 1);
    assert_eq!(counts.stop_hints_processed, 1);
    assert_eq!(counts.normalize_failed, 1);
    assert!(tree.with_graph(|g| g.get(200).unwrap().stopped_at.is_some()));
}

#[tokio::test]
async fn stale_or_malformed_overflow_stops_cannot_retire_a_replacement() {
    let (producer, worker, _) = bridge::channel(1);
    let tree = SharedProcessTreeGraph::new();
    let (tx, _rx) = mpsc::channel(2);
    assert_eq!(
        producer.try_submit(start_at(200, TIME + 20, r"C:\Synthetic\new.exe")),
        Submit::Queued
    );
    let mut corrupt = stop_at(200, TIME + 20, TIME + 30);
    corrupt.user_data.pop();
    assert_eq!(producer.try_submit(corrupt), Submit::Full);
    for _ in 0..40 {
        assert_eq!(
            producer.try_submit(stop_at(200, TIME, TIME + 10)),
            Submit::Full
        );
    }
    drop(producer);
    let counts = worker.run(&tree, &tx).await.unwrap().intake;
    assert_eq!(counts.lifecycle_dropped_full, 41);
    assert_eq!(counts.stop_hints_processed, 16);
    assert_eq!(counts.forwarded, 1);
    assert!(tree.with_graph(|g| g.get(200).unwrap().stopped_at.is_none()));
}

#[tokio::test]
async fn closed_output_does_not_double_count_overflow_stop_as_unfinished() {
    let (producer, worker, _) = bridge::channel(1);
    let tree = SharedProcessTreeGraph::new();
    let (tx, rx) = mpsc::channel(1);
    drop(rx);
    assert_eq!(
        producer.try_submit(start_at(200, TIME, r"C:\Synthetic\demo.exe")),
        Submit::Queued
    );
    assert_eq!(
        producer.try_submit(stop_at(200, TIME, TIME + 10)),
        Submit::Full
    );
    drop(producer);
    let counts = worker.run(&tree, &tx).await.unwrap().intake;
    assert_eq!(counts.unfinished, 1);
    assert_eq!(counts.stop_hints_processed, 0);
    assert_eq!(counts.dropped_full, 1);
}

#[tokio::test]
async fn dropped_replacement_start_blocks_old_owner_until_full_delivery() {
    let (producer, worker, _) = bridge::channel(3);
    let tree = SharedProcessTreeGraph::new();
    let (tx, mut rx) = mpsc::channel::<common::TelemetryEvent>(4);
    let old = start_at(200, TIME, r"C:\Synthetic\old.exe");
    let new = start_at(200, TIME + 20, r"C:\Synthetic\new.exe");
    for pid in [201, 202] {
        assert_eq!(
            producer.try_submit(start_at(pid, TIME, "other.exe")),
            Submit::Queued
        );
    }
    assert_eq!(producer.try_submit(old.clone()), Submit::Queued);
    assert_eq!(producer.try_submit(new.clone()), Submit::Full);
    let sender = async move {
        for pid in [201, 202] {
            assert_eq!(rx.recv().await.unwrap().process.pid, pid);
        }
        assert_eq!(rx.recv().await.unwrap().process.image_name, "old.exe");
        let mut write = raw(GUID_KERNEL_FILE, 16, 1, 200, file_write());
        write.timestamp += chrono::Duration::seconds(1);
        for record in [write, old, new] {
            assert_eq!(producer.try_submit(record), Submit::Queued);
        }
        drop(producer);
        let event = rx.recv().await.unwrap();
        assert_eq!(event.event_type, EventType::ProcessStart);
        assert_eq!(event.process.image_name, "new.exe");
        assert!(rx.recv().await.is_none());
    };
    let (report, ()) = tokio::join!(async move { worker.run(&tree, &tx).await }, sender);
    let counts = report.unwrap().intake;
    assert_eq!(counts.forwarded, 4);
    assert_eq!(counts.normalize_failed, 2);
    assert_eq!(counts.start_hints_processed, 1);
    assert_eq!(counts.lifecycle_dropped_full, 1);
}

#[tokio::test]
async fn start_hints_reject_bad_images_and_preserve_stop_capacity() {
    let (producer, worker, _) = bridge::channel(1);
    let tree = SharedProcessTreeGraph::new();
    let (tx, _rx) = mpsc::channel(2);
    let start = start_at(200, TIME, r"C:\Synthetic\demo.exe");
    assert_eq!(producer.try_submit(start.clone()), Submit::Queued);
    let mut invalid = start_at(200, TIME + 20, "x");
    invalid.user_data[20..22].copy_from_slice(&0xd800u16.to_le_bytes());
    assert_eq!(producer.try_submit(invalid), Submit::Full);
    for _ in 0..20 {
        assert_eq!(producer.try_submit(start.clone()), Submit::Full);
    }
    assert_eq!(
        producer.try_submit(stop_at(200, TIME, TIME + 10)),
        Submit::Full
    );
    drop(producer);
    let counts = worker.run(&tree, &tx).await.unwrap().intake;
    assert_eq!(counts.start_hints_processed, 8);
    assert_eq!(counts.stop_hints_processed, 1);
    assert_eq!(counts.forwarded, 1);
    assert!(tree.with_graph(|g| g.get(200).unwrap().stopped_at.is_some()));
}
