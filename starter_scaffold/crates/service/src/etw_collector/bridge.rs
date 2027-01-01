//! Bounded, non-blocking intake from native ETW callbacks to one serialized
//! decoder worker. Callbacks never wait on the process-tree lock or the
//! downstream telemetry channel.

use super::dispatch::Error as DispatchError;
use super::dispatch::{Context, Counts as DispatchCounts, Decoded, ProcessRecord, Router};
use super::packed::MAX_RECORD_BYTES;
use crate::process_tree::Lane;
use crate::{ProcessTreeGraph, SharedProcessTreeGraph};
use anyhow::Result;
use chrono::{DateTime, Utc};
use common::{EventType, ProcessInfo, TelemetryEvent};
use std::sync::{
    atomic::{AtomicU64, Ordering::Relaxed},
    Arc,
};
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

#[cfg(any(windows, test))]
#[path = "live_trust.rs"]
mod live_trust;

/// Default bounded intake depth. Native callbacks drop rather than block
/// once this many raw records are waiting for the worker.
pub const QUEUE_CAPACITY: usize = 1024;
/// Further places that only starts and stops of programs can take. File events
/// fill the others within a fraction of a second on a busy PC, and a lost start
/// means a program that nothing judged. These records are under 1 KB each.
pub const LIFECYCLE_CAPACITY: usize = 4096;

// Additional FIFO space for compact lifecycle evidence only, never raw payloads.
const STOP_RESERVE: usize = 16;
const START_RESERVE: usize = 8;

/// Raw ETW metadata copied out of a native callback. `version` is required
/// by the packed decoders even though it is not part of the schema event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawRecord {
    pub provider: Uuid,
    pub event_id: u16,
    pub version: u8,
    pub process_id: u32,
    pub timestamp: DateTime<Utc>,
    pub user_data: Vec<u8>,
}

/// Result of a non-blocking producer submit. Full and closed never wait.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum Submit {
    Queued,
    Full,
    Closed,
    Oversize,
}

/// Intake counters. Read after producers are dropped and the worker exits
/// for a final accounting. Concurrent snapshots are approximate.
#[derive(Default, Debug, Clone, Copy, Eq, PartialEq)]
pub struct IntakeCounts {
    pub submitted: u64,
    pub queued: u64,
    /// Includes ordinary traffic refused at its admission limit.
    pub dropped_full: u64,
    /// Subset of dropped_full with supported process start/stop metadata.
    pub lifecycle_dropped_full: u64,
    /// Subset of lifecycle_dropped_full processed as state-only stops.
    /// Includes stale and orphan evidence, never forwarded events.
    pub stop_hints_processed: u64,
    /// Processed start hints, including stale and duplicate observations.
    pub start_hints_processed: u64,
    pub dropped_closed: u64,
    pub dropped_oversize: u64,
    pub forwarded: u64,
    /// File events counted in the graph but not scored on their own, because
    /// they add nothing to what was scored or the telemetry queue was full.
    pub coalesced: u64,
    pub normalize_failed: u64,
    pub unfinished: u64,
}

/// Combined intake and decoder accounting for one bridge lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    pub intake: IntakeCounts,
    pub dispatch: DispatchCounts,
}

#[derive(Default)]
struct Totals {
    submitted: AtomicU64,
    queued: AtomicU64,
    dropped_full: AtomicU64,
    lifecycle_dropped_full: AtomicU64,
    stop_hints_processed: AtomicU64,
    start_hints_processed: AtomicU64,
    dropped_closed: AtomicU64,
    dropped_oversize: AtomicU64,
    forwarded: AtomicU64,
    coalesced: AtomicU64,
    normalize_failed: AtomicU64,
    unfinished: AtomicU64,
}

impl Totals {
    fn snapshot(&self) -> IntakeCounts {
        IntakeCounts {
            submitted: self.submitted.load(Relaxed),
            queued: self.queued.load(Relaxed),
            start_hints_processed: self.start_hints_processed.load(Relaxed),
            stop_hints_processed: self.stop_hints_processed.load(Relaxed),
            dropped_full: self.dropped_full.load(Relaxed),
            lifecycle_dropped_full: self.lifecycle_dropped_full.load(Relaxed),
            dropped_closed: self.dropped_closed.load(Relaxed),
            dropped_oversize: self.dropped_oversize.load(Relaxed),
            forwarded: self.forwarded.load(Relaxed),
            coalesced: self.coalesced.load(Relaxed),
            normalize_failed: self.normalize_failed.load(Relaxed),
            unfinished: self.unfinished.load(Relaxed),
        }
    }
}

/// Shared counters that stay readable after the worker exits.
#[derive(Clone, Default)]
pub struct Stats {
    totals: Arc<Totals>,
}

impl Stats {
    pub fn snapshot(&self) -> IntakeCounts {
        self.totals.snapshot()
    }
}

// A single FIFO preserves ordering across providers. Ordinary records
// hold a permit only while waiting in the queue, including across clones.
enum Queued {
    Raw {
        record: RawRecord,
        ordinary: Option<OwnedSemaphorePermit>,
        slot: OwnedSemaphorePermit,
    },
    StartHint {
        _permit: OwnedSemaphorePermit,
        pid: u32,
        created: DateTime<Utc>,
    },
    StopHint {
        _permit: OwnedSemaphorePermit,
        pid: u32,
        created: DateTime<Utc>,
        exit: DateTime<Utc>,
    },
}

/// Non-blocking producer handle for native ETW callbacks.
#[derive(Clone)]
pub struct Producer {
    tx: mpsc::Sender<Queued>,
    raw_slots: Arc<Semaphore>,
    hints: Arc<Semaphore>,
    start_hints: Arc<Semaphore>,
    ordinary: Arc<Semaphore>,
    stats: Stats,
}

/// Serialized consumer that owns the dispatcher state.
pub struct Worker {
    rx: mpsc::Receiver<Queued>,
    stats: Stats,
}

/// Reserve one sixteenth of the existing slots for process lifecycle
/// records (64 at default depth). Smaller queues below 16 keep all slots
/// shared. Lifecycle records can use the entire queue.
/// Drop every [`Producer`] clone to drain the worker.
pub fn channel(capacity: usize) -> (Producer, Worker, Stats) {
    channel_with(capacity, 0)
}

/// Like [`channel`], with `lifecycle` more places for starts and stops.
pub fn channel_with(capacity: usize, lifecycle: usize) -> (Producer, Worker, Stats) {
    let capacity = capacity.max(1);
    let (tx, rx) = mpsc::channel(capacity + lifecycle + STOP_RESERVE + START_RESERVE);
    let stats = Stats::default();
    (
        Producer {
            tx,
            start_hints: Arc::new(Semaphore::new(START_RESERVE)),
            hints: Arc::new(Semaphore::new(STOP_RESERVE)),
            raw_slots: Arc::new(Semaphore::new(capacity + lifecycle)),
            ordinary: Arc::new(Semaphore::new(capacity - capacity / 16)),
            stats: stats.clone(),
        },
        Worker {
            rx,
            stats: stats.clone(),
        },
        stats,
    )
}

impl Producer {
    // Keep start pressure independent of the stop reserve. A missing
    // path is never replaced with a guessed owner or an empty image.
    fn try_start_hint(&self, record: &RawRecord) {
        if record.user_data.len() > 512 {
            return;
        }
        let Ok(permit) = self.start_hints.clone().try_acquire_owned() else {
            return;
        };
        if let Ok(instance) = super::kernel_process::start_identity(
            record.provider,
            record.version,
            &record.user_data,
        ) {
            let _ = self.tx.try_send(Queued::StartHint {
                _permit: permit,
                pid: instance.pid,
                created: instance.created,
            });
        }
    }

    // On overflow only, validate short stops without allocating,
    // looking up the graph, or retaining the raw image name.
    fn try_stop_hint(&self, record: &RawRecord) {
        if record.event_id != 2 || record.user_data.len() > 512 {
            return;
        }
        let Ok(permit) = self.hints.clone().try_acquire_owned() else {
            return;
        };
        if let Ok(super::kernel_process::Record::Stop { instance, exit }) =
            super::kernel_process::decode(
                record.provider,
                record.event_id,
                record.version,
                &record.user_data,
            )
        {
            let _ = self.tx.try_send(Queued::StopHint {
                _permit: permit,
                pid: instance.pid,
                created: instance.created,
                exit,
            });
        }
    }

    /// Copy one raw record into the bounded queue. Never waits, never locks
    /// [`SharedProcessTreeGraph`], and never touches the telemetry output.
    pub fn try_submit(&self, record: RawRecord) -> Submit {
        self.stats.totals.submitted.fetch_add(1, Relaxed);
        if record.user_data.len() > MAX_RECORD_BYTES {
            self.stats.totals.dropped_oversize.fetch_add(1, Relaxed);
            return Submit::Oversize;
        }
        let lifecycle = super::kernel_process::supported_lifecycle(
            record.provider,
            record.event_id,
            record.version,
        );
        let ordinary = if lifecycle {
            None
        } else if let Ok(permit) = self.ordinary.clone().try_acquire_owned() {
            Some(permit)
        } else if self.tx.is_closed() {
            self.stats.totals.dropped_closed.fetch_add(1, Relaxed);
            return Submit::Closed;
        } else {
            self.stats.totals.dropped_full.fetch_add(1, Relaxed);
            return Submit::Full;
        };
        let Ok(slot) = self.raw_slots.clone().try_acquire_owned() else {
            if self.tx.is_closed() {
                self.stats.totals.dropped_closed.fetch_add(1, Relaxed);
                return Submit::Closed;
            }
            if lifecycle {
                self.stats
                    .totals
                    .lifecycle_dropped_full
                    .fetch_add(1, Relaxed);
                if record.event_id == 1 {
                    self.try_start_hint(&record);
                } else {
                    self.try_stop_hint(&record);
                }
            }
            self.stats.totals.dropped_full.fetch_add(1, Relaxed);
            return Submit::Full;
        };
        match self.tx.try_send(Queued::Raw {
            record,
            ordinary,
            slot,
        }) {
            Ok(()) => {
                self.stats.totals.queued.fetch_add(1, Relaxed);
                Submit::Queued
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                if lifecycle {
                    self.stats
                        .totals
                        .lifecycle_dropped_full
                        .fetch_add(1, Relaxed);
                }
                self.stats.totals.dropped_full.fetch_add(1, Relaxed);
                Submit::Full
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.stats.totals.dropped_closed.fetch_add(1, Relaxed);
                Submit::Closed
            }
        }
    }
}

impl Worker {
    /// Decode queued records until every producer is dropped. Graph updates
    /// happen only on this worker. A closed telemetry receiver stops
    /// forwarding, counts the current record and any still-queued records as
    /// unfinished, and returns the report.
    pub async fn run(
        mut self,
        tree: &SharedProcessTreeGraph,
        tx: &mpsc::Sender<TelemetryEvent>,
    ) -> Result<Report> {
        let mut dispatcher = Router::new();
        #[cfg(any(windows, test))]
        let mut trust_cache = crate::etw_collector::authenticode::EmbeddedCache::default();
        while let Some(item) = self.rx.recv().await {
            let record = match item {
                Queued::Raw {
                    record,
                    ordinary,
                    slot,
                } => {
                    drop((ordinary, slot));
                    record
                }
                Queued::StartHint { pid, created, .. } => {
                    tree.with_graph_mut(|graph| dispatcher.apply_start_hint(graph, pid, created));
                    self.stats
                        .totals
                        .start_hints_processed
                        .fetch_add(1, Relaxed);
                    continue;
                }
                Queued::StopHint {
                    pid, created, exit, ..
                } => {
                    // Preserve FIFO order and all normal lifetime checks. No
                    // event, score, or containment decision is synthesized.
                    tree.with_graph_mut(|graph| {
                        let _ = dispatcher.apply_stop(graph, pid, created, exit);
                    });
                    self.stats.totals.stop_hints_processed.fetch_add(1, Relaxed);
                    continue;
                }
            };
            if let Ok(decoded) = dispatcher.decode(
                record.provider,
                record.event_id,
                record.version,
                &record.user_data,
            ) {
                // Pin and verify before taking the graph lock. ETW callbacks
                // never open process or image handles.
                #[cfg(any(windows, test))]
                let start_trust = live_trust::inspect_start(&record, &mut trust_cache);
                let start_lifetime = match &decoded {
                    Decoded::Process(ProcessRecord::Start { pid, created, .. }) => {
                        Some((*pid, *created))
                    }
                    _ => None,
                };
                // Resolve and apply against the same process lifetime. Release
                // the lock before awaiting the downstream telemetry queue.
                let normalized: Result<(TelemetryEvent, Lane), DispatchError> = tree
                    .with_graph_mut(|graph| {
                        let (process, timestamp) = resolve_context(graph, &record, &decoded)?;
                        #[cfg(any(windows, test))]
                        let process = {
                            let mut process = process;
                            if let Some(signature) = start_trust {
                                live_trust::apply_start_signature(
                                    &mut process.is_signed,
                                    signature,
                                );
                            }
                            process
                        };
                        let pinned = process.is_signed;
                        let event = dispatcher.normalize(
                            graph,
                            decoded,
                            Context {
                                timestamp,
                                process,
                                sample: None,
                            },
                        )?;
                        if pinned {
                            if let Some((pid, created)) = start_lifetime {
                                graph.mark_pinned_start(pid, created);
                            }
                        }
                        let lane = if event.event_type == EventType::FileWriteBurst {
                            match graph.file_event_lane(event.process.pid, event.timestamp_utc) {
                                Lane::Ordinary if dispatcher.added_nothing() => Lane::Repeat,
                                lane => lane,
                            }
                        } else {
                            Lane::Ordinary
                        };
                        Ok((event, lane))
                    });
                match normalized {
                    Ok((event, lane)) => {
                        if !deliver(tree, tx, event, lane, &self.stats).await {
                            self.stats.totals.unfinished.fetch_add(1, Relaxed);
                            self.rx.close();
                            while let Some(item) = self.rx.recv().await {
                                if matches!(item, Queued::Raw { .. }) {
                                    self.stats.totals.unfinished.fetch_add(1, Relaxed);
                                }
                            }
                            break;
                        }
                    }
                    Err(_) => {
                        self.stats.totals.normalize_failed.fetch_add(1, Relaxed);
                    }
                }
            }
        }
        Ok(Report {
            intake: self.stats.snapshot(),
            dispatch: dispatcher.counts(),
        })
    }
}

/// Hand one event to the scoring loop. Returns false once the loop is gone.
///
/// A file event is dropped instead of waiting for a full queue. Its write is
/// already in the graph, so the process's next event carries the same evidence,
/// while waiting here would delay noticing a burst.
async fn deliver(
    tree: &SharedProcessTreeGraph,
    tx: &mpsc::Sender<TelemetryEvent>,
    event: TelemetryEvent,
    lane: Lane,
    stats: &Stats,
) -> bool {
    if tx.is_closed() {
        return false;
    }
    let is_file = event.event_type == EventType::FileWriteBurst;
    let event = match lane {
        Lane::Repeat => {
            stats.totals.coalesced.fetch_add(1, Relaxed);
            return true;
        }
        Lane::Urgent => match tree.send_urgent(event) {
            Ok(()) => {
                stats.totals.forwarded.fetch_add(1, Relaxed);
                return true;
            }
            Err(event) => *event,
        },
        Lane::Ordinary => event,
    };
    if is_file {
        match tx.try_send(event) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(_)) => {
                stats.totals.coalesced.fetch_add(1, Relaxed);
                return true;
            }
            Err(mpsc::error::TrySendError::Closed(_)) => return false,
        }
    } else if tx.send(event).await.is_err() {
        return false;
    }
    stats.totals.forwarded.fetch_add(1, Relaxed);
    true
}

fn stub_process(pid: u32) -> ProcessInfo {
    ProcessInfo {
        pid,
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

fn image_name(path: &str) -> String {
    path.rsplit(['\\', '/'])
        .next()
        .filter(|name| !name.is_empty())
        .unwrap_or(path)
        .to_owned()
}

fn process_from_graph(graph: &ProcessTreeGraph, pid: u32) -> ProcessInfo {
    graph
        .get(pid)
        .map_or_else(|| stub_process(pid), process_from_node)
}

fn process_from_node(node: &crate::process_tree::ProcessNode) -> ProcessInfo {
    ProcessInfo {
        ppid: node.parent_pid,
        image_name: node.image_name.clone(),
        image_path: node.image_path.clone(),
        command_line: node.command_line.clone(),
        is_signed: node.pinned_signature,
        ..stub_process(node.pid)
    }
}

fn resolve_context(
    graph: &ProcessTreeGraph,
    record: &RawRecord,
    decoded: &Decoded,
) -> Result<(ProcessInfo, DateTime<Utc>), DispatchError> {
    Ok(match decoded {
        Decoded::Process(ProcessRecord::Start {
            pid,
            parent_pid,
            image_path,
            created,
        }) => (
            ProcessInfo {
                pid: *pid,
                ppid: *parent_pid,
                image_name: image_name(image_path),
                image_path: image_path.clone(),
                command_line: None,
                sha256: None,
                is_signed: false,
                signer_name: None,
                integrity_level: None,
                lineage: Vec::new(),
            },
            *created,
        ),
        Decoded::Process(ProcessRecord::Stop { pid, exit, .. }) => {
            (process_from_graph(graph, *pid), *exit)
        }
        // Completion payloads identify the owner even if the callback
        // header names a different process. Dispatcher validates the flow.
        Decoded::Tcp(
            super::tcpip::Record::Connect { pid: Some(pid), .. }
            | super::tcpip::Record::Disconnect { pid, .. },
        ) => (process_from_graph(graph, *pid), record.timestamp),
        // Keep TCP requests on the dispatcher path so even an unresolved
        // new request invalidates any previous mapping for its TCB.
        Decoded::Tcp(_) => (
            process_from_graph(graph, record.process_id),
            record.timestamp,
        ),
        Decoded::File(_) | Decoded::Dns(_) | Decoded::Powershell(_) => {
            let node = graph
                .get(record.process_id)
                .ok_or(DispatchError::Unresolved)?;
            if !node.active_at(record.timestamp) {
                return Err(DispatchError::Mismatch);
            }
            (process_from_node(node), record.timestamp)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::etw_collector::{
        GUID_DNS_CLIENT, GUID_KERNEL_FILE, GUID_KERNEL_PROCESS, GUID_POWERSHELL, GUID_TCPIP,
    };
    use common::EventType;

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
    async fn header_events_require_a_known_lifetime_at_event_time() {
        let (producer, worker, _) = channel(16);
        let tree = SharedProcessTreeGraph::new();
        let (tx, mut rx) = mpsc::channel(16);
        let mut stop = 200u32.to_le_bytes().to_vec();
        stop.extend(TIME.to_le_bytes());
        stop.extend((TIME + 10).to_le_bytes());
        stop.extend([0; 29]);
        let mut stale = raw(GUID_KERNEL_FILE, 16, 1, 200, file_write());
        stale.timestamp -= chrono::Duration::seconds(1);
        let mut late = raw(
            GUID_POWERSHELL,
            4104,
            1,
            200,
            powershell_4104("Write-Output 'test'"),
        );
        late.timestamp += chrono::Duration::seconds(1);
        for record in [
            raw(GUID_DNS_CLIENT, 3006, 0, 200, dns_query("unknown.test")),
            raw(
                GUID_KERNEL_PROCESS,
                1,
                0,
                4,
                kernel_start(200, 100, r"C:\Synthetic\demo.exe"),
            ),
            stale,
            raw(GUID_KERNEL_FILE, 16, 1, 200, file_write()),
            raw(GUID_KERNEL_PROCESS, 2, 0, 4, stop),
            late,
            // Delayed delivery is valid if the event occurred during the lifetime.
            raw(GUID_DNS_CLIENT, 3006, 0, 200, dns_query("valid.test")),
        ] {
            assert_eq!(producer.try_submit(record), Submit::Queued);
        }
        drop(producer);
        let report = worker.run(&tree, &tx).await.unwrap();
        assert_eq!(report.intake.normalize_failed, 3);
        assert_eq!(report.intake.forwarded, 4);
        for kind in [
            EventType::ProcessStart,
            EventType::FileWriteBurst,
            EventType::ProcessStop,
            EventType::DnsQuery,
        ] {
            let event = rx.try_recv().unwrap();
            assert_eq!(event.event_type, kind);
            assert_eq!(event.process.image_name, "demo.exe");
        }
        assert_eq!(
            tree.with_graph_mut(|g| g.metrics(200, at()).files_modified_count),
            1
        );
    }

    #[tokio::test]
    async fn delayed_write_does_not_follow_a_reused_pid() {
        let (producer, worker, _) = channel(8);
        let tree = SharedProcessTreeGraph::new();
        let (tx, mut rx) = mpsc::channel(8);
        let mut replacement = kernel_start(200, 100, r"C:\Synthetic\new.exe");
        replacement[4..12].copy_from_slice(&(TIME + 10_000_000).to_le_bytes());
        let delayed = raw(GUID_KERNEL_FILE, 16, 1, 200, file_write());
        let mut current = delayed.clone();
        current.timestamp += chrono::Duration::seconds(2);
        for record in [
            raw(
                GUID_KERNEL_PROCESS,
                1,
                0,
                4,
                kernel_start(200, 100, r"C:\Synthetic\old.exe"),
            ),
            raw(GUID_KERNEL_PROCESS, 1, 0, 4, replacement),
            delayed,
            current,
        ] {
            assert_eq!(producer.try_submit(record), Submit::Queued);
        }
        drop(producer);
        let report = worker.run(&tree, &tx).await.unwrap();
        assert_eq!(report.intake.normalize_failed, 1);
        assert_eq!(report.intake.forwarded, 3);
        for name in ["old.exe", "new.exe"] {
            let start = rx.try_recv().unwrap();
            assert_eq!(start.event_type, EventType::ProcessStart);
            assert_eq!(start.process.image_name, name);
        }
        let write = rx.try_recv().unwrap();
        assert_eq!(write.event_type, EventType::FileWriteBurst);
        assert_eq!(write.process.image_name, "new.exe");
        assert_eq!(write.metrics_window_60s.unwrap().files_modified_count, 1);
    }

    #[tokio::test]
    async fn completion_owner_comes_from_payload_and_disconnect_retires_sends() {
        let (producer, worker, _) = channel(16);
        let tree = SharedProcessTreeGraph::new();
        let (tx, mut rx) = mpsc::channel(16);
        let mut completion = Vec::new();
        for addr in [ipv4([10, 0, 0, 2], 50000), ipv4([203, 0, 113, 10], 443)] {
            completion.extend((addr.len() as u32).to_le_bytes());
            completion.extend(addr);
        }
        completion.extend(0u32.to_le_bytes());
        completion.extend(200u32.to_le_bytes());
        completion.extend(0u32.to_le_bytes());
        completion.extend(9u64.to_le_bytes());
        let mut send = 9u64.to_le_bytes().to_vec();
        send.extend([0; 12]);
        send.extend(42u32.to_le_bytes());
        send.extend([0; 32]);
        for record in [
            raw(
                GUID_KERNEL_PROCESS,
                1,
                0,
                4,
                kernel_start(200, 100, r"C:\Synthetic\demo.exe"),
            ),
            raw(GUID_TCPIP, 1033, 0, 4, completion.clone()),
            raw(GUID_TCPIP, 1073, 0, 200, send.clone()),
            raw(GUID_TCPIP, 1043, 0, 4, completion),
            raw(GUID_TCPIP, 1073, 0, 200, send),
        ] {
            assert_eq!(producer.try_submit(record), Submit::Queued);
        }
        drop(producer);
        let report = worker.run(&tree, &tx).await.unwrap();
        assert_eq!(report.intake.forwarded, 4);
        assert_eq!(report.intake.normalize_failed, 1);
        for kind in [
            EventType::ProcessStart,
            EventType::NetworkConnect,
            EventType::NetworkConnect,
            EventType::NetworkDisconnect,
        ] {
            let event = rx.try_recv().unwrap();
            assert_eq!(event.event_type, kind);
            assert_eq!(event.process.pid, 200);
        }
        assert_eq!(
            tree.with_graph_mut(|g| g.metrics(200, at()).outbound_bytes_total),
            42
        );
    }

    #[tokio::test]
    async fn five_providers_decode_through_the_worker() {
        let (producer, worker, stats) = channel(16);
        let tree = SharedProcessTreeGraph::new();
        let (tx, mut rx) = mpsc::channel(16);
        assert_eq!(
            producer.try_submit(raw(
                GUID_KERNEL_PROCESS,
                1,
                0,
                4,
                kernel_start(200, 100, r"C:\Synthetic\locker.exe"),
            )),
            Submit::Queued
        );
        assert_eq!(
            producer.try_submit(raw(GUID_KERNEL_FILE, 16, 1, 200, file_write())),
            Submit::Queued
        );
        assert_eq!(
            producer.try_submit(raw(
                GUID_TCPIP,
                1002,
                0,
                200,
                tcp_connect(0xABC, &ipv4([203, 0, 113, 10], 443)),
            )),
            Submit::Queued
        );
        assert_eq!(
            producer.try_submit(raw(
                GUID_DNS_CLIENT,
                3006,
                0,
                200,
                dns_query(" Example.TEST. "),
            )),
            Submit::Queued
        );
        assert_eq!(
            producer.try_submit(raw(
                GUID_POWERSHELL,
                4104,
                1,
                200,
                powershell_4104("Get-Process"),
            )),
            Submit::Queued
        );
        drop(producer);
        let report = worker.run(&tree, &tx).await.unwrap();
        drop(tx);

        let start = rx.recv().await.unwrap();
        assert_eq!(start.event_type, EventType::ProcessStart);
        assert_eq!(start.process.pid, 200);
        assert_eq!(start.process.image_name, "locker.exe");
        assert_eq!(
            rx.recv().await.unwrap().event_type,
            EventType::FileWriteBurst
        );
        let connect = rx.recv().await.unwrap();
        assert_eq!(connect.event_type, EventType::NetworkConnect);
        assert_eq!(
            connect
                .network_detail
                .as_ref()
                .and_then(|detail| detail.remote_ip.as_deref()),
            Some("203.0.113.10")
        );
        let dns = rx.recv().await.unwrap();
        assert_eq!(dns.event_type, EventType::DnsQuery);
        assert_eq!(
            dns.network_detail
                .as_ref()
                .and_then(|detail| detail.dns_domain.as_deref()),
            Some("example.test")
        );
        assert_eq!(
            rx.recv().await.unwrap().event_type,
            EventType::PowershellScriptBlock
        );
        assert!(rx.recv().await.is_none());
        assert_eq!(report.dispatch.decoded, 5);
        assert_eq!(report.dispatch.unknown_provider, 0);
        assert_eq!(report.intake.forwarded, 5);
        assert_eq!(stats.snapshot().dropped_full, 0);
        assert!(tree.with_graph(|graph| graph.get(200).is_some()));
    }

    #[tokio::test]
    async fn unknown_guid_fails_closed_without_emitting() {
        let (producer, worker, _) = channel(4);
        let tree = SharedProcessTreeGraph::new();
        let (tx, mut rx) = mpsc::channel(4);
        assert_eq!(
            producer.try_submit(RawRecord {
                provider: Uuid::nil(),
                event_id: 1,
                version: 0,
                process_id: 7,
                timestamp: at(),
                user_data: kernel_start(7, 1, r"C:\Synthetic\demo.exe"),
            }),
            Submit::Queued
        );
        drop(producer);
        let report = worker.run(&tree, &tx).await.unwrap();
        drop(tx);
        assert!(rx.recv().await.is_none());
        assert_eq!(report.dispatch.unknown_provider, 1);
        assert_eq!(report.dispatch.decoded, 0);
        assert_eq!(report.intake.forwarded, 0);
        assert!(tree.with_graph(|graph| graph.is_empty()));
    }

    #[tokio::test]
    async fn malformed_payloads_are_counted_and_skipped() {
        let (producer, worker, _) = channel(8);
        let tree = SharedProcessTreeGraph::new();
        let (tx, mut rx) = mpsc::channel(8);
        for (provider, id, version) in [
            (GUID_KERNEL_FILE, 16, 1),
            (GUID_TCPIP, 1002, 0),
            (GUID_DNS_CLIENT, 3006, 0),
            (GUID_POWERSHELL, 4104, 1),
            (GUID_KERNEL_PROCESS, 1, 0),
        ] {
            assert_eq!(
                producer.try_submit(raw(provider, id, version, 9, vec![1, 2, 3])),
                Submit::Queued
            );
        }
        drop(producer);
        let report = worker.run(&tree, &tx).await.unwrap();
        drop(tx);
        assert!(rx.recv().await.is_none());
        assert_eq!(report.dispatch.malformed, 5);
        assert_eq!(report.dispatch.decoded, 0);
        assert_eq!(report.intake.forwarded, 0);
    }

    #[tokio::test]
    async fn mixed_pressure_preserves_fifo_and_capacity_for_start_and_stop() {
        let (producer, worker, stats) = channel(32);
        let other = producer.clone();
        let tree = SharedProcessTreeGraph::new();
        let (tx, mut rx) = mpsc::channel(32);
        let write = raw(GUID_KERNEL_FILE, 16, 1, 200, file_write());
        for _ in 0..30 {
            assert_eq!(producer.try_submit(write.clone()), Submit::Queued);
        }
        assert_eq!(other.try_submit(write.clone()), Submit::Full);
        // Neither a different provider nor an unsupported version may
        // spend the reserve simply by using the start event ID.
        for (provider, version) in [(GUID_KERNEL_FILE, 0), (GUID_KERNEL_PROCESS, 5)] {
            assert_eq!(
                other.try_submit(raw(provider, 1, version, 4, vec![])),
                Submit::Full
            );
        }
        let start = raw(
            GUID_KERNEL_PROCESS,
            1,
            0,
            4,
            kernel_start(200, 100, r"C:\Synthetic\demo.exe"),
        );
        assert_eq!(other.try_submit(start.clone()), Submit::Queued);
        let mut stop = 200u32.to_le_bytes().to_vec();
        stop.extend(TIME.to_le_bytes());
        stop.extend((TIME + 10).to_le_bytes());
        stop.extend([0; 29]);
        assert_eq!(
            producer.try_submit(raw(GUID_KERNEL_PROCESS, 2, 0, 4, stop)),
            Submit::Queued
        );
        assert_eq!(other.try_submit(start), Submit::Full);
        drop(other);
        drop(producer);
        let report = worker.run(&tree, &tx).await.unwrap();
        assert_eq!(report.intake, stats.snapshot());
        assert_eq!(report.intake.queued, 32);
        assert_eq!(report.intake.dropped_full, 4);
        assert_eq!(report.intake.lifecycle_dropped_full, 1);
        // Earlier writes cannot be attributed to a later queued start.
        assert_eq!(report.intake.normalize_failed, 30);
        assert_eq!(report.intake.forwarded, 2);
        assert_eq!(rx.try_recv().unwrap().event_type, EventType::ProcessStart);
        assert_eq!(rx.try_recv().unwrap().event_type, EventType::ProcessStop);
        assert!(tree.with_graph(|g| g.get(200).unwrap().stopped_at.is_some()));
    }

    #[tokio::test]
    async fn admission_recovers_on_dequeue_with_slow_output() {
        let (producer, worker, _) = channel(16);
        let tree = SharedProcessTreeGraph::new();
        let (tx, mut rx) = mpsc::channel::<TelemetryEvent>(1);
        let start = raw(
            GUID_KERNEL_PROCESS,
            1,
            0,
            4,
            kernel_start(200, 100, r"C:\Synthetic\demo.exe"),
        );
        let write = raw(GUID_KERNEL_FILE, 16, 1, 200, file_write());
        assert_eq!(producer.try_submit(start), Submit::Queued);
        for _ in 0..15 {
            assert_eq!(producer.try_submit(write.clone()), Submit::Queued);
        }
        assert_eq!(producer.try_submit(write.clone()), Submit::Full);
        let sender = async move {
            assert_eq!(rx.recv().await.unwrap().event_type, EventType::ProcessStart);
            assert_eq!(producer.try_submit(write), Submit::Queued);
            drop(producer);
            let mut writes = 0;
            while let Some(event) = rx.recv().await {
                assert_eq!(event.event_type, EventType::FileWriteBurst);
                writes += 1;
            }
            writes
        };
        let (report, writes) = tokio::join!(async move { worker.run(&tree, &tx).await }, sender);
        let counts = report.unwrap().intake;
        // File events never wait for a full output queue. All are accounted for.
        assert_eq!(counts.forwarded, 1 + writes);
        assert_eq!(counts.forwarded + counts.coalesced, 17);
        assert_eq!(counts.lifecycle_dropped_full, 0);
    }

    #[tokio::test]
    async fn a_ransomware_burst_skips_a_full_telemetry_queue() {
        let folder = std::env::temp_dir().join(format!("403-lane-{}", Uuid::new_v4()));
        std::fs::create_dir(&folder).unwrap();
        let create = |n: usize| {
            let path = folder.join(format!("{n}.txt"));
            std::fs::write(&path, (0..=255u8).cycle().take(4096).collect::<Vec<_>>()).unwrap();
            let mut create = vec![0; 8];
            create.extend(0x33u64.to_le_bytes());
            create.extend([0; 16]);
            wide(&mut create, path.to_str().unwrap());
            create
        };
        let mut write = vec![0; 16];
        write.extend(0x33u64.to_le_bytes());
        write.extend([0; 24]);

        let (producer, worker, _) = channel(QUEUE_CAPACITY);
        let tree = SharedProcessTreeGraph::new();
        // Room for the start only. Nothing reads this queue.
        let (tx, mut rx) = mpsc::channel::<TelemetryEvent>(1);
        producer.try_submit(raw(
            GUID_KERNEL_PROCESS,
            1,
            0,
            4,
            kernel_start(200, 100, r"C:\Synthetic\locker.exe"),
        ));
        for n in 0..150 {
            assert_eq!(
                producer.try_submit(raw(GUID_KERNEL_FILE, 12, 1, 200, create(n))),
                Submit::Queued
            );
            assert_eq!(
                producer.try_submit(raw(GUID_KERNEL_FILE, 16, 1, 200, write.clone())),
                Submit::Queued
            );
        }
        drop(producer);
        let report = worker.run(&tree, &tx).await.unwrap();
        std::fs::remove_dir_all(&folder).unwrap();

        let urgent = tree.next_urgent().await;
        assert_eq!(urgent.process.pid, 200);
        // The same burst is not reported again while its events share a time.
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), tree.next_urgent())
                .await
                .is_err()
        );
        assert_eq!(rx.try_recv().unwrap().event_type, EventType::ProcessStart);
        assert!(rx.try_recv().is_err());
        assert_eq!(report.intake.forwarded, 2);
        assert_eq!(report.intake.coalesced, 299);
    }

    #[tokio::test]
    async fn file_events_that_add_nothing_are_not_scored() {
        let create = |n: usize| {
            let mut data = vec![0; 8];
            data.extend(0x33u64.to_le_bytes());
            data.extend([0; 16]);
            wide(&mut data, &format!(r"C:\Synthetic\{n}.bin"));
            data
        };
        let mut made = vec![0; 8];
        made.extend(2u64.to_le_bytes());
        made.extend([0; 4]);

        let (producer, worker, _) = channel(QUEUE_CAPACITY);
        let tree = SharedProcessTreeGraph::new();
        let (tx, _rx) = mpsc::channel::<TelemetryEvent>(QUEUE_CAPACITY);
        let start = kernel_start(200, 100, r"C:\Synthetic\unzip.exe");
        producer.try_submit(raw(GUID_KERNEL_PROCESS, 1, 0, 4, start));
        for n in 0..50 {
            producer.try_submit(raw(GUID_KERNEL_FILE, 12, 1, 200, create(n)));
            producer.try_submit(raw(GUID_KERNEL_FILE, 24, 0, 200, made.clone()));
            producer.try_submit(raw(GUID_KERNEL_FILE, 30, 1, 200, create(n)));
            producer.try_submit(raw(GUID_KERNEL_FILE, 16, 1, 200, file_write()));
        }
        drop(producer);
        let report = worker.run(&tree, &tx).await.unwrap();
        // The start and the program's first opened file.
        assert_eq!(report.intake.forwarded, 2);
        assert_eq!(report.intake.coalesced, 199);
    }

    #[test]
    fn lifecycle_can_fill_queue_and_rejected_ordinary_records_return_permits() {
        let (producer, _worker, _) = channel(QUEUE_CAPACITY);
        let start = raw(
            GUID_KERNEL_PROCESS,
            1,
            0,
            4,
            kernel_start(200, 100, r"C:\Synthetic\demo.exe"),
        );
        for _ in 0..QUEUE_CAPACITY {
            assert_eq!(producer.try_submit(start.clone()), Submit::Queued);
        }
        assert_eq!(
            producer.try_submit(raw(GUID_KERNEL_FILE, 16, 1, 200, file_write())),
            Submit::Full
        );
        assert_eq!(producer.ordinary.available_permits(), 960);
    }

    #[test]
    fn a_flood_of_file_events_does_not_cost_program_starts() {
        let (producer, _worker, stats) = channel_with(QUEUE_CAPACITY, LIFECYCLE_CAPACITY);
        let write = raw(GUID_KERNEL_FILE, 16, 1, 200, file_write());
        while producer.try_submit(write.clone()) == Submit::Queued {}
        for pid in 1..=LIFECYCLE_CAPACITY as u32 {
            let start = kernel_start(pid, 100, r"C:\Synthetic\demo.exe");
            let start = raw(GUID_KERNEL_PROCESS, 1, 0, 4, start);
            assert_eq!(producer.try_submit(start), Submit::Queued);
            assert_eq!(producer.try_submit(write.clone()), Submit::Full);
        }
        assert_eq!(stats.snapshot().lifecycle_dropped_full, 0);
    }

    #[test]
    fn full_queue_drops_without_touching_the_graph() {
        let (producer, worker, stats) = channel(1);
        let tree = SharedProcessTreeGraph::new();
        let record = raw(
            GUID_KERNEL_PROCESS,
            1,
            0,
            4,
            kernel_start(11, 1, r"C:\Synthetic\demo.exe"),
        );
        assert_eq!(producer.try_submit(record.clone()), Submit::Queued);
        assert_eq!(producer.try_submit(record), Submit::Full);
        assert_eq!(stats.snapshot().dropped_full, 1);
        assert_eq!(stats.snapshot().queued, 1);
        assert!(tree.with_graph(|graph| graph.is_empty()));
        drop(producer);
        drop(worker);
    }

    #[tokio::test]
    async fn dropping_producers_drains_then_closes() {
        let (producer, worker, stats) = channel(4);
        let clone = producer.clone();
        let tree = SharedProcessTreeGraph::new();
        let (tx, mut rx) = mpsc::channel(4);
        assert_eq!(
            producer.try_submit(raw(
                GUID_KERNEL_PROCESS,
                1,
                0,
                4,
                kernel_start(21, 1, r"C:\Synthetic\one.exe"),
            )),
            Submit::Queued
        );
        drop(producer);
        assert_eq!(
            clone.try_submit(raw(
                GUID_KERNEL_PROCESS,
                1,
                0,
                4,
                kernel_start(22, 1, r"C:\Synthetic\two.exe"),
            )),
            Submit::Queued
        );
        drop(clone);
        let report = worker.run(&tree, &tx).await.unwrap();
        drop(tx);
        assert_eq!(rx.recv().await.unwrap().process.pid, 21);
        assert_eq!(rx.recv().await.unwrap().process.pid, 22);
        assert!(rx.recv().await.is_none());
        assert_eq!(report.intake.queued, 2);
        assert_eq!(report.intake.forwarded, 2);
        assert_eq!(stats.snapshot().dropped_closed, 0);
    }

    #[test]
    fn submit_after_worker_drop_counts_closed() {
        let (producer, worker, stats) = channel(2);
        drop(worker);
        assert_eq!(
            producer.try_submit(raw(GUID_DNS_CLIENT, 3006, 0, 1, dns_query("closed.test"))),
            Submit::Closed
        );
        assert_eq!(stats.snapshot().dropped_closed, 1);
    }

    #[tokio::test]
    async fn closed_telemetry_receiver_counts_unfinished_records() {
        let (producer, worker, stats) = channel(4);
        let tree = SharedProcessTreeGraph::new();
        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        assert_eq!(
            producer.try_submit(raw(
                GUID_KERNEL_PROCESS,
                1,
                0,
                4,
                kernel_start(31, 1, r"C:\Synthetic\one.exe"),
            )),
            Submit::Queued
        );
        assert_eq!(
            producer.try_submit(raw(
                GUID_KERNEL_PROCESS,
                1,
                0,
                4,
                kernel_start(32, 1, r"C:\Synthetic\two.exe"),
            )),
            Submit::Queued
        );
        drop(producer);
        let report = worker.run(&tree, &tx).await.unwrap();
        assert_eq!(report.intake.forwarded, 0);
        assert_eq!(report.intake.unfinished, 2);
        assert_eq!(stats.snapshot().unfinished, 2);
    }

    #[test]
    fn oversize_user_data_is_rejected_before_queueing() {
        let (producer, _worker, stats) = channel(2);
        assert_eq!(
            producer.try_submit(RawRecord {
                provider: guid(GUID_KERNEL_FILE),
                event_id: 16,
                version: 1,
                process_id: 1,
                timestamp: at(),
                user_data: vec![0; MAX_RECORD_BYTES + 1],
            }),
            Submit::Oversize
        );
        assert_eq!(stats.snapshot().dropped_oversize, 1);
        assert_eq!(stats.snapshot().queued, 0);
    }

    #[cfg(any(windows, test))]
    fn kernel_stop(pid: u32) -> Vec<u8> {
        let mut data = pid.to_le_bytes().to_vec();
        data.extend(TIME.to_le_bytes());
        data.extend((TIME + 1).to_le_bytes());
        data.extend([0; 29]);
        data
    }

    #[cfg(any(windows, test))]
    #[tokio::test]
    async fn verified_start_pins_followup_events_until_pid_reuse() {
        struct ResetTrust;
        impl Drop for ResetTrust {
            fn drop(&mut self) {
                live_trust::set_test_start_signature(None);
            }
        }
        let _reset = ResetTrust;
        live_trust::set_test_start_signature(Some(
            crate::etw_collector::kernel_process::Signature::Verified,
        ));
        let (producer, worker, _) = channel(8);
        let tree = SharedProcessTreeGraph::new();
        let (tx, mut rx) = mpsc::channel(8);
        let path = r"C:\Users\Public\dropper.exe";

        assert_eq!(
            producer.try_submit(raw(GUID_KERNEL_PROCESS, 1, 0, 4, kernel_start(77, 1, path),)),
            Submit::Queued
        );
        assert_eq!(
            producer.try_submit(raw(GUID_DNS_CLIENT, 3006, 0, 77, dns_query("signed.test"),)),
            Submit::Queued
        );
        drop(producer);
        worker.run(&tree, &tx).await.unwrap();
        drop(tx);

        let start = rx.recv().await.unwrap();
        let dns = rx.recv().await.unwrap();
        assert!(start.process.is_signed);
        assert!(dns.process.is_signed);
        assert!(tree.with_graph(|graph| graph.get(77).unwrap().pinned_signature));

        live_trust::set_test_start_signature(Some(
            crate::etw_collector::kernel_process::Signature::Unknown,
        ));
        let (producer, worker, _) = channel(8);
        let (tx, mut rx) = mpsc::channel(8);
        assert_eq!(
            producer.try_submit(raw(GUID_KERNEL_PROCESS, 2, 0, 77, kernel_stop(77))),
            Submit::Queued
        );
        let mut reused = kernel_start(77, 1, path);
        reused[4..12].copy_from_slice(&(TIME + 10).to_le_bytes());
        assert_eq!(
            producer.try_submit(raw(GUID_KERNEL_PROCESS, 1, 0, 4, reused)),
            Submit::Queued
        );
        drop(producer);
        worker.run(&tree, &tx).await.unwrap();
        drop(tx);

        let stop = rx.recv().await.unwrap();
        let replacement = rx.recv().await.unwrap();
        assert!(stop.process.is_signed);
        assert!(!replacement.process.is_signed);
        assert!(!tree.with_graph(|graph| graph.get(77).unwrap().pinned_signature));
    }

    #[cfg(all(test, not(windows)))]
    async fn start_event_with_signature(
        signature: crate::etw_collector::kernel_process::Signature,
        pid: u32,
        path: &str,
    ) -> common::TelemetryEvent {
        live_trust::set_test_start_signature(Some(signature));
        let (producer, worker, _) = channel(4);
        let tree = SharedProcessTreeGraph::new();
        let (tx, mut rx) = mpsc::channel(4);
        assert_eq!(
            producer.try_submit(raw(
                GUID_KERNEL_PROCESS,
                1,
                0,
                4,
                kernel_start(pid, 1, path)
            )),
            Submit::Queued
        );
        drop(producer);
        worker.run(&tree, &tx).await.unwrap();
        drop(tx);
        rx.recv().await.unwrap()
    }

    #[cfg(all(test, not(windows)))]
    #[tokio::test]
    async fn pinned_start_verdict_flows_into_tier1_and_unsigned_guardrail() {
        use crate::guardrails::GuardrailRule;
        use crate::pipeline::{process_event, PipelineObservation};
        use crate::runtime::ServiceRuntime;
        use uuid::Uuid;

        struct ResetTrust;
        impl Drop for ResetTrust {
            fn drop(&mut self) {
                live_trust::set_test_start_signature(None);
            }
        }
        let _reset = ResetTrust;
        let path = r"C:\Users\Public\dropper.exe";
        let vault = std::env::temp_dir().join(format!("403-pin-pipe-{}", Uuid::new_v4().simple()));
        let mut runtime = ServiceRuntime::open_in_memory(&vault).unwrap();

        let verified = start_event_with_signature(
            crate::etw_collector::kernel_process::Signature::Verified,
            88,
            path,
        )
        .await;
        assert!(verified.process.is_signed);
        assert!(verified.process.signer_name.is_none());
        let signed = process_event(
            &mut runtime,
            &verified,
            PipelineObservation {
                parent_image_name: Some("explorer.exe".into()),
                mutation_count_3s: 0,
                avg_entropy_3s: 0.0,
                opened_lsass_handle: false,
                now: verified.timestamp_utc,
            },
        )
        .unwrap();
        assert_eq!(signed.features[0], 1.0, "pinned Verified start is signed");
        assert_eq!(
            signed.features[1], 0.0,
            "unified verifier does not infer a publisher"
        );
        assert!(!signed
            .decision
            .hits
            .iter()
            .any(|hit| hit.rule == GuardrailRule::UnsignedUserWritablePath));

        let unknown = start_event_with_signature(
            crate::etw_collector::kernel_process::Signature::Unknown,
            89,
            path,
        )
        .await;
        assert!(!unknown.process.is_signed);
        let unsigned = process_event(
            &mut runtime,
            &unknown,
            PipelineObservation {
                parent_image_name: Some("explorer.exe".into()),
                mutation_count_3s: 0,
                avg_entropy_3s: 0.0,
                opened_lsass_handle: false,
                now: unknown.timestamp_utc,
            },
        )
        .unwrap();
        assert_eq!(unsigned.features[0], 0.0, "Unknown stays unsigned");
        assert!(unsigned
            .decision
            .hits
            .iter()
            .any(|hit| hit.rule == GuardrailRule::UnsignedUserWritablePath));
        let _ = std::fs::remove_dir_all(vault);
    }
}
