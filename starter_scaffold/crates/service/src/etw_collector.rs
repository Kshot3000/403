//! Process lifecycle normalization, five-provider dispatch, and the bounded
//! intake bridge. Windows builds also compile the live `ferrisetw` session.

#[cfg(any(windows, test))]
pub mod authenticode;
pub mod bridge;
pub mod dispatch;
pub mod dns_client;
pub mod ingress;
pub mod kernel_file;
pub mod kernel_process;
#[cfg(windows)]
pub mod live_windows;
pub mod packed;
pub mod powershell;
pub mod session;
pub mod tcpip;

use crate::{ingest_event, BaselineStore, SharedProcessTreeGraph};
#[cfg(not(windows))]
use anyhow::bail;
use anyhow::{ensure, Result};
use chrono::{DateTime, Duration, Utc};
use common::{EventType, ProcessInfo, TelemetryEvent};
use std::sync::Arc;
use tokio::sync::mpsc;
use uuid::Uuid;

/// Core Windows ETW Provider GUIDs (subscription is Windows-only).
pub const GUID_KERNEL_PROCESS: &str = "22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716";
pub const GUID_KERNEL_FILE: &str = "EDD08927-9CC4-4E65-B970-C2560FB5C289";
pub const GUID_TCPIP: &str = "2F07E2EE-15DB-40F1-90EF-9D7BA282188A";
pub const GUID_DNS_CLIENT: &str = "1C95126E-7EEA-49A9-A3FE-A378B03DDB4D";
pub const GUID_POWERSHELL: &str = "A0C1853B-5C40-4B15-8766-3CF1C58F985A";

/// One provider the master spec (§3) requires the telemetry daemon to
/// consume. Windows live collection subscribes to exactly this set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Provider {
    pub name: &'static str,
    pub guid: &'static str,
}

impl Provider {
    pub fn uuid(&self) -> Uuid {
        Uuid::parse_str(self.guid).expect("provider GUID constants must parse")
    }
}

/// All five providers named in master spec §3, in spec order. The Windows
/// adapter enables exactly this set — no more, no fewer.
pub const PROVIDERS: [Provider; 5] = [
    Provider {
        name: "Microsoft-Windows-Kernel-Process",
        guid: GUID_KERNEL_PROCESS,
    },
    Provider {
        name: "Microsoft-Windows-Kernel-File",
        guid: GUID_KERNEL_FILE,
    },
    Provider {
        name: "Microsoft-Windows-TCPIP",
        guid: GUID_TCPIP,
    },
    Provider {
        name: "Microsoft-Windows-DNS-Client",
        guid: GUID_DNS_CLIENT,
    },
    Provider {
        name: "Microsoft-Windows-PowerShell",
        guid: GUID_POWERSHELL,
    },
];

/// Look a provider up by its parsed GUID; unknown GUIDs return `None` so a
/// future adapter can count them as unexpected instead of guessing.
pub fn provider_by_guid(guid: Uuid) -> Option<&'static Provider> {
    PROVIDERS.iter().find(|p| p.uuid() == guid)
}

/// Look a provider up by its exact registered name.
pub fn provider_by_name(name: &str) -> Option<&'static Provider> {
    PROVIDERS.iter().find(|p| p.name == name)
}

/// Check before opening the persistent baseline or starting IPC. A fixture
/// must never look like a successful native subscription. Linux builds stay
/// fail-closed; Windows builds may open the live five-provider session.
pub fn require_live_collector() -> Result<()> {
    #[cfg(windows)]
    {
        Ok(())
    }
    #[cfg(not(windows))]
    {
        bail!("Live ETW collection is unavailable in this build. Use --self-test for isolated synthetic replay.")
    }
}

pub async fn start_etw_pipeline(
    tree: Arc<SharedProcessTreeGraph>,
    tx: mpsc::Sender<TelemetryEvent>,
) -> Result<()> {
    #[cfg(windows)]
    {
        live_windows::run(tree, tx).await
    }
    #[cfg(not(windows))]
    {
        let _ = (tree, tx);
        require_live_collector()
    }
}

/// The decoder must supply the original creation time on exit. Resolving it
/// from the current PID alone could stop an unrelated replacement process.
pub enum Lifecycle {
    Start,
    Stop { started_at: DateTime<Utc> },
}

/// Called by a serialized worker, never directly from a native ETW callback.
/// Wait for capacity before taking the graph lock. Cancellation while blocked
/// cannot leave a graph change without the corresponding queued event.
/// Returns false for stale, duplicate or unmatched observations.
pub async fn forward_lifecycle(
    tree: &SharedProcessTreeGraph,
    tx: &mpsc::Sender<TelemetryEvent>,
    kind: Lifecycle,
    at: DateTime<Utc>,
    process: ProcessInfo,
) -> Result<bool> {
    forward_lifecycle_inner(tree, tx, kind, at, process, None).await
}

async fn forward_lifecycle_inner(
    tree: &SharedProcessTreeGraph,
    tx: &mpsc::Sender<TelemetryEvent>,
    kind: Lifecycle,
    at: DateTime<Utc>,
    mut process: ProcessInfo,
    pin: Option<kernel_process::PinnedStart>,
) -> Result<bool> {
    let slot = tx
        .reserve()
        .await
        .map_err(|_| anyhow::anyhow!("Telemetry receiver closed"))?;
    let pid = process.pid;
    let event_id = Uuid::new_v4();
    Ok(tree.with_graph_mut(|graph| {
        let event_type = match kind {
            Lifecycle::Start => {
                if graph
                    .get(pid)
                    .is_some_and(|n| at <= n.started_at || n.stopped_at.is_some_and(|end| at < end))
                {
                    return false;
                }
                graph.record_process_start(
                    pid,
                    process.ppid,
                    process.image_name.clone(),
                    process.image_path.clone(),
                    None,
                    at,
                );
                if process.is_signed && pin.is_some_and(|proof| proof.matches(pid, at)) {
                    graph.mark_pinned_start(pid, at);
                }
                EventType::ProcessStart
            }
            Lifecycle::Stop { started_at } => {
                let Some(node) = graph.get(pid) else {
                    return false;
                };
                if node.started_at != started_at
                    || at < started_at
                    || node.stopped_at.is_some()
                    || node.parent_pid != process.ppid
                    || node.image_name != process.image_name
                    || node.image_path != process.image_path
                {
                    return false;
                }
                graph.record_process_stop(pid, at);
                EventType::ProcessStop
            }
        };
        // Ignore any caller-provided lineage. Do not duplicate command lines
        // in long-lived process nodes.
        process.lineage = graph.lineage(pid);
        let metrics = graph.metrics(pid, at);
        slot.send(TelemetryEvent {
            event_id,
            timestamp_utc: at,
            event_type,
            process,
            metrics_window_60s: Some(metrics),
            network_detail: None,
            script_detail: None,
        });
        true
    }))
}

#[cfg(test)]
fn fixture(pid: u32, ppid: u32, image: &str) -> ProcessInfo {
    ProcessInfo {
        pid,
        ppid,
        image_name: image.into(),
        image_path: format!(r"C:\Synthetic\{image}"),
        command_line: None,
        sha256: None,
        is_signed: false,
        signer_name: None,
        integrity_level: None,
        lineage: Vec::new(),
    }
}

/// Packed synthetic Kernel-Process v3 start and v2 stop payloads. Use a
/// 100 ns offset so accidental timestamp rounding is visible in the replay.
const FIXTURE_TIME: u64 = 133_485_408_000_000_001;
const SECOND: u64 = 10_000_000;

struct Demo {
    pid: u32,
    parent: u32,
    sequence: u64,
    created: u64,
    path: &'static str,
}

impl Demo {
    fn payload(&self, exit: Option<u64>) -> Vec<u8> {
        let mut data = self.pid.to_le_bytes().to_vec();
        data.extend(self.sequence.to_le_bytes());
        data.extend(self.created.to_le_bytes());
        if let Some(end) = exit {
            data.extend(end.to_le_bytes());
            data.extend([0; 56]);
            data.extend(b"ignored.exe\0");
        } else {
            data.extend(self.parent.to_le_bytes());
            data.extend(self.sequence.saturating_sub(1).to_le_bytes());
            data.extend([0; 16]); // session, flags, elevation
            data.extend([1, 1, 0, 0, 0, 0, 0, 16, 0, 32, 0, 0]); // synthetic SID
            data.extend(
                self.path
                    .encode_utf16()
                    .chain([0])
                    .flat_map(u16::to_le_bytes),
            );
            data.extend([0; 12]); // checksum, timestamp, two empty package strings
        }
        data
    }
}

/// Exercise decoding, pairing, loss accounting and the in-memory guardrail
/// pipeline. Synthetic signature evidence and loss samples stay in this replay.
pub async fn self_test() -> Result<()> {
    for order in [StartOrder::ParentFirst, StartOrder::ChildFirst] {
        replay(Some(session::Loss::default()), order, |_| Ok(())).await?;
    }
    Ok(())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StartOrder {
    ParentFirst,
    ChildFirst,
}

async fn replay(
    final_loss: Option<session::Loss>,
    order: StartOrder,
    mut inspect: impl FnMut(&TelemetryEvent) -> Result<()>,
) -> Result<()> {
    use kernel_process::{Evidence, Instance, Signature};
    let tree = SharedProcessTreeGraph::new();
    let store = BaselineStore::open_in_memory()?;
    let (tx, mut rx) = mpsc::channel(1);
    let t = DateTime::<Utc>::from_timestamp(1_704_067_200, 100).unwrap();
    let (mut source, worker) = session::Session::new(1);
    let provider = Uuid::parse_str(GUID_KERNEL_PROCESS)?;
    let parent = Demo {
        pid: 100,
        parent: 0,
        sequence: 1,
        created: FIXTURE_TIME,
        path: r"C:\Synthetic\DemoEditor.exe",
    };
    let child = Demo {
        pid: 200,
        parent: 100,
        sequence: 2,
        created: FIXTURE_TIME + SECOND,
        path: r"C:\Synthetic\DemoViewer.exe",
    };
    // Delivery order can differ from creation order. Keep FILETIME and
    // identity evidence tied to the event, never its position in the queue.
    let offsets = match order {
        StartOrder::ParentFirst => [0, 1, 2, 3],
        StartOrder::ChildFirst => [1, 0, 2, 3],
    };
    for offset in offsets {
        let demo = if matches!(offset, 1 | 2) {
            &child
        } else {
            &parent
        };
        let (id, version, exit) = if offset < 2 {
            (1, 3, None)
        } else {
            (2, 2, Some(FIXTURE_TIME + offset as u64 * SECOND))
        };
        let result = source.ingest(
            provider,
            id,
            version,
            &demo.payload(exit),
            |pairs, record| {
                pairs.start(
                    record,
                    Evidence {
                        instance: Instance {
                            pid: demo.pid,
                            created: t + Duration::seconds(offset),
                            sequence: Some(demo.sequence),
                        },
                        image_path: demo.path,
                        signature: Signature::Unsigned,
                    },
                )
            },
        );
        ensure!(
            result == Ok(ingress::Submit::Queued),
            "Fixture admission failed"
        );
    }
    let pending = source.finish(1, final_loss);
    let graph = &tree;
    let forward = async move { worker.run(graph, &tx).await };
    let consume = async {
        for offset in offsets {
            let at = t + Duration::seconds(offset);
            let event = rx
                .recv()
                .await
                .ok_or_else(|| anyhow::anyhow!("Missing fixture"))?;
            ensure!(event.timestamp_utc == at, "Fixture events out of order");
            let (name, count, entropy) = tree
                .with_graph_mut(|g| g.guardrail_context(event.process.pid, event.process.ppid, at));
            let decision = ingest_event(&store, &event, name, count, entropy, false, at)?;
            ensure!(!decision.triggered(), "Unexpected alert on benign fixture");
            let (demo, lineage): (_, &[&str]) = if offset == 1 && order == StartOrder::ChildFirst {
                (&child, &["DemoViewer.exe"])
            } else if offset == 1 || offset == 2 {
                (&child, &["DemoEditor.exe", "DemoViewer.exe"])
            } else {
                (&parent, &["DemoEditor.exe"])
            };
            let kind = if offset < 2 {
                EventType::ProcessStart
            } else {
                EventType::ProcessStop
            };
            ensure!(
                event.event_type == kind
                    && event.process.pid == demo.pid
                    && event.process.ppid == demo.parent
                    && event.process.image_path == demo.path
                    && event.process.lineage == lineage,
                "Unexpected fixture identity or lineage"
            );
            // The parent start predates the spawn even if delivered second.
            // Its stop must include the child, which has already exited.
            ensure!(
                event
                    .metrics_window_60s
                    .as_ref()
                    .map(|m| m.child_processes_spawned)
                    == Some(u32::from(offset == 3)),
                "Unexpected fixture spawn count"
            );
            inspect(&event)?;
        }
        ensure!(rx.recv().await.is_none(), "Unexpected extra fixture");
        Ok::<(), anyhow::Error>(())
    };
    tokio::try_join!(forward, consume)?;
    let report = pending.report();
    ensure!(
        report.all_observed_forwarded()
            && report.starts.observed == 2
            && report.stops.observed == 2,
        "Incomplete lifecycle accounting"
    );
    tree.with_graph_mut(|g| g.prune(t + Duration::seconds(64)));
    ensure!(
        tree.with_graph(|g| g.is_empty()),
        "Expired processes retained"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_registry_covers_all_five_spec_providers() {
        let mut guids = std::collections::HashSet::new();
        for provider in PROVIDERS {
            assert!(guids.insert(provider.uuid()), "duplicate GUID");
            assert_eq!(provider_by_guid(provider.uuid()), Some(&provider));
            assert_eq!(provider_by_name(provider.name), Some(&provider));
        }
        assert_eq!(PROVIDERS.len(), 5);
        assert_eq!(
            provider_by_name("Microsoft-Windows-TCPIP").map(|p| p.guid),
            Some(GUID_TCPIP)
        );
        assert_eq!(GUID_TCPIP, "2F07E2EE-15DB-40F1-90EF-9D7BA282188A");
        assert_eq!(provider_by_guid(Uuid::nil()), None);
        assert_eq!(provider_by_name("Microsoft-Windows-Kernel-Process "), None);
    }

    #[cfg(not(windows))]
    #[tokio::test]
    async fn unavailable_source_never_injects_an_event() {
        let tree = Arc::new(SharedProcessTreeGraph::new());
        let (tx, mut rx) = mpsc::channel(1);
        assert!(require_live_collector().is_err());
        assert!(start_etw_pipeline(tree.clone(), tx).await.is_err());
        assert!(rx.recv().await.is_none());
        assert!(tree.with_graph(|g| g.is_empty()));
    }

    #[tokio::test]
    async fn benign_replay_runs_end_to_end() -> Result<()> {
        self_test().await
    }

    #[tokio::test]
    async fn replay_checks_serialized_contract_and_private_fields() -> Result<()> {
        let schema = serde_json::from_str(include_str!(
            "../../../../schemas/telemetry_event.schema.json"
        ))?;
        let validator = jsonschema::options()
            .should_validate_formats(true)
            .build(&schema)
            .unwrap();
        let mut ids = std::collections::HashSet::new();
        replay(
            Some(session::Loss::default()),
            StartOrder::ChildFirst,
            |event| {
                let mut value = serde_json::to_value(event)?;
                assert!(validator.is_valid(&value));
                assert!(ids.insert(event.event_id));
                assert_eq!(value["process"]["is_signed"], false);
                for field in ["command_line", "signer_name", "sha256", "sequence", "sid"] {
                    assert!(value["process"].get(field).is_none());
                }
                assert_eq!(
                    serde_json::from_value::<TelemetryEvent>(value.clone())?,
                    *event
                );
                value["process"]
                    .as_object_mut()
                    .unwrap()
                    .remove("is_signed");
                assert!(!validator.is_valid(&value));
                Ok(())
            },
        )
        .await?;
        assert_eq!(ids.len(), 4);
        Ok(())
    }

    #[tokio::test]
    async fn replay_rejects_missing_or_lossy_final_sample() {
        for sample in [
            None,
            Some(session::Loss {
                events: 1,
                ..Default::default()
            }),
        ] {
            let err = replay(sample, StartOrder::ParentFirst, |_| Ok(()))
                .await
                .unwrap_err();
            assert_eq!(err.to_string(), "Incomplete lifecycle accounting");
        }
    }

    #[tokio::test]
    async fn process_snapshots_derive_lineage_and_metrics_at_capture() -> Result<()> {
        let tree = SharedProcessTreeGraph::new();
        let (tx, mut rx) = mpsc::channel(3);
        let t = DateTime::<Utc>::UNIX_EPOCH;
        let parent = fixture(1, 0, "parent.exe");
        let mut child = fixture(2, 1, "child.exe");
        child.lineage.push("unverified".into());
        child.command_line = Some("child.exe --demo".into());
        assert!(forward_lifecycle(&tree, &tx, Lifecycle::Start, t, parent.clone()).await?);
        assert!(forward_lifecycle(&tree, &tx, Lifecycle::Start, t, child).await?);
        assert!(
            forward_lifecycle(
                &tree,
                &tx,
                Lifecycle::Stop { started_at: t },
                t + Duration::seconds(1),
                parent
            )
            .await?
        );
        let first = rx.try_recv()?;
        let second = rx.try_recv()?;
        let last = rx.try_recv()?;
        assert_eq!(first.event_type, EventType::ProcessStart);
        assert_eq!(last.event_type, EventType::ProcessStop);
        assert_ne!(first.event_id, last.event_id);
        assert_eq!(first.metrics_window_60s.unwrap().child_processes_spawned, 0);
        assert_eq!(last.metrics_window_60s.unwrap().child_processes_spawned, 1);
        assert_eq!(second.process.lineage, ["parent.exe", "child.exe"]);
        assert_eq!(
            second.process.command_line.as_deref(),
            Some("child.exe --demo")
        );
        assert!(tree.with_graph(|g| g.get(2).unwrap().command_line.is_none()));
        assert_eq!(
            serde_json::from_slice::<TelemetryEvent>(&serde_json::to_vec(&second)?)?,
            second
        );
        Ok(())
    }

    #[tokio::test]
    async fn pid_reuse_rejects_old_exit_even_for_identical_image() -> Result<()> {
        let tree = SharedProcessTreeGraph::new();
        let (tx, mut rx) = mpsc::channel(6);
        let t = DateTime::<Utc>::UNIX_EPOCH;
        let later = t + Duration::seconds(2);
        let p = fixture(7, 0, "viewer.exe");
        for at in [t, later] {
            assert!(forward_lifecycle(&tree, &tx, Lifecycle::Start, at, p.clone()).await?);
            assert!(!forward_lifecycle(&tree, &tx, Lifecycle::Start, at, p.clone()).await?);
        }
        assert!(
            !forward_lifecycle(
                &tree,
                &tx,
                Lifecycle::Stop { started_at: t },
                later,
                p.clone()
            )
            .await?
        );
        assert!(tree.with_graph(|g| g.get(7).unwrap().stopped_at.is_none()));
        assert!(
            forward_lifecycle(
                &tree,
                &tx,
                Lifecycle::Stop { started_at: later },
                later,
                p.clone()
            )
            .await?
        );
        assert!(
            !forward_lifecycle(&tree, &tx, Lifecycle::Stop { started_at: later }, later, p).await?
        );
        assert_eq!(rx.len(), 3);
        assert_eq!(rx.try_recv()?.timestamp_utc, t);
        assert_eq!(rx.try_recv()?.timestamp_utc, later);
        assert_eq!(rx.try_recv()?.event_type, EventType::ProcessStop);
        Ok(())
    }

    #[tokio::test]
    async fn blocked_or_closed_channel_leaves_graph_unchanged() -> Result<()> {
        let tree = SharedProcessTreeGraph::new();
        let (tx, rx) = mpsc::channel(1);
        let held = tx.reserve().await.unwrap();
        let send = forward_lifecycle(
            &tree,
            &tx,
            Lifecycle::Start,
            DateTime::<Utc>::UNIX_EPOCH,
            fixture(1, 0, "demo.exe"),
        );
        tokio::pin!(send);
        tokio::select! {
            biased;
            _ = &mut send => panic!("full channel should apply backpressure"),
            _ = std::future::ready(()) => {}
        }
        assert!(tree.with_graph(|g| g.is_empty()));
        drop(rx);
        drop(held);
        assert!(send.await.is_err());
        assert!(tree.with_graph(|g| g.is_empty()));
        Ok(())
    }

    #[tokio::test]
    async fn small_queue_preserves_order_through_repeated_pid_reuse() {
        let tree = SharedProcessTreeGraph::new();
        let (tx, mut rx) = mpsc::channel(4);
        let producer = async move {
            for i in 0..1024 {
                let p = fixture(10 + i % 32, 0, "demo.exe");
                let t = DateTime::<Utc>::UNIX_EPOCH + Duration::milliseconds(i64::from(i) * 2);
                assert!(
                    forward_lifecycle(&tree, &tx, Lifecycle::Start, t, p.clone())
                        .await
                        .unwrap()
                );
                let stop = Lifecycle::Stop { started_at: t };
                assert!(
                    forward_lifecycle(&tree, &tx, stop, t + Duration::milliseconds(1), p)
                        .await
                        .unwrap()
                );
            }
        };
        let consumer = async move {
            let mut ids = std::collections::HashSet::new();
            for i in 0..2048 {
                let event = rx.recv().await.unwrap();
                assert_eq!(event.process.pid, 10 + (i / 2) % 32);
                assert_eq!(
                    event.timestamp_utc,
                    DateTime::<Utc>::UNIX_EPOCH + Duration::milliseconds(i64::from(i))
                );
                let expected = if i % 2 == 0 {
                    EventType::ProcessStart
                } else {
                    EventType::ProcessStop
                };
                assert_eq!(event.event_type, expected);
                assert!(ids.insert(event.event_id));
            }
            assert!(rx.recv().await.is_none());
        };
        tokio::join!(producer, consumer);
    }
}
