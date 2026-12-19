//! Process lifecycle normalization shared by the offline replay and a future
//! Windows provider. No platform produces live events in this build.

#[cfg(any(windows, test))]
pub mod authenticode;
pub mod ingress;
pub mod kernel_process;
pub mod session;

use crate::{ingest_event, BaselineStore, SharedProcessTreeGraph};
use anyhow::{bail, ensure, Result};
use chrono::{DateTime, Duration, Utc};
use common::{EventType, ProcessInfo, TelemetryEvent};
use std::sync::Arc;
use tokio::sync::mpsc;
use uuid::Uuid;

/// Core Windows ETW Provider GUIDs (subscription is Windows-only).
pub const GUID_KERNEL_PROCESS: &str = "22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716";
pub const GUID_KERNEL_FILE: &str = "EDD08927-9CC4-4E65-B970-C2560FB5C289";
pub const GUID_POWERSHELL: &str = "A0C1853B-5C40-4B15-8766-3CF1C58F985A";
pub const GUID_DNS_CLIENT: &str = "1C95126E-7EEA-49A9-A3FE-A378B03DDB4D";

/// Check before opening the persistent baseline or starting IPC. A fixture
/// must never look like a successful native subscription.
pub fn require_live_collector() -> Result<()> {
    bail!("Live ETW collection is unavailable in this build. Use --self-test for isolated synthetic replay.")
}

pub async fn start_etw_pipeline(
    _tree: Arc<SharedProcessTreeGraph>,
    _tx: mpsc::Sender<TelemetryEvent>,
) -> Result<()> {
    require_live_collector()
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
    mut process: ProcessInfo,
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

/// Exercise the real bounded channel and guardrail evaluator without opening
/// a file, starting IPC, subscribing to providers or applying any decision.
pub async fn self_test() -> Result<()> {
    let tree = SharedProcessTreeGraph::new();
    let store = BaselineStore::open_in_memory()?;
    let (tx, mut rx) = mpsc::channel(1);
    let t = DateTime::<Utc>::UNIX_EPOCH + Duration::days(20_000);
    let (input, worker, stats) = ingress::channel();
    let child_start = t + Duration::seconds(1);
    let parent = fixture(100, 0, "DemoEditor.exe");
    let child = fixture(200, 100, "DemoViewer.exe");
    for (offset, kind, process) in [
        (0, Lifecycle::Start, parent.clone()),
        (1, Lifecycle::Start, child.clone()),
        (
            2,
            Lifecycle::Stop {
                started_at: child_start,
            },
            child,
        ),
        (3, Lifecycle::Stop { started_at: t }, parent),
    ] {
        let at = t + Duration::seconds(offset);
        ensure!(
            input.submit(kind, at, process) == ingress::Submit::Queued,
            "Fixture queue rejected input"
        );
    }
    drop(input);
    let graph = &tree;
    let forward = async move { worker.run(graph, &tx).await };
    let consume = async {
        for offset in 0..4 {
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
            let expected = if offset == 1 || offset == 2 { 2 } else { 1 };
            ensure!(
                event.process.lineage.len() == expected,
                "Unexpected process lineage"
            );
        }
        Ok::<(), anyhow::Error>(())
    };
    tokio::try_join!(forward, consume)?;
    let expected = ingress::Counts {
        submitted: 2,
        forwarded: 2,
        ..Default::default()
    };
    ensure!(
        stats.starts() == expected && stats.stops() == expected,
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
