//! Nonblocking handoff from decoded lifecycle callbacks to one ordered worker.
//! Counters describe this handoff only. Provider/buffer losses before submit
//! and processing after the output channel require separate measurements.

use super::{forward_lifecycle_inner, kernel_process::PinnedStart, Lifecycle};
use crate::SharedProcessTreeGraph;
use anyhow::Result;
use chrono::{DateTime, Utc};
use common::{ProcessInfo, TelemetryEvent};
use std::sync::{
    atomic::{AtomicU64, Ordering::Relaxed},
    Arc,
};
use tokio::sync::mpsc;

/// At most 4 MiB of string capacity in this queue plus fixed record overhead.
/// This is not a bound on process history, native buffers or downstream queues.
pub const QUEUE_CAPACITY: usize = 256;
const MAX_STRING_BYTES: usize = 16 * 1024;

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum Submit {
    Queued,
    Full,
    Closed,
    Oversize,
}

/// Counts contain no event data. Read after closing producers and awaiting
/// the worker for a final accounting. Concurrent snapshots are approximate.
#[derive(Default, Debug, Clone, Copy, Eq, PartialEq)]
pub struct Counts {
    pub submitted: u64,
    pub full: u64,
    pub closed: u64,
    pub oversize: u64,
    pub forwarded: u64,
    pub rejected: u64,
    pub abandoned: u64,
}

#[derive(Default)]
struct Totals {
    submitted: AtomicU64,
    full: AtomicU64,
    closed: AtomicU64,
    oversize: AtomicU64,
    forwarded: AtomicU64,
    rejected: AtomicU64,
    abandoned: AtomicU64,
}

impl Totals {
    fn snapshot(&self) -> Counts {
        Counts {
            submitted: self.submitted.load(Relaxed),
            full: self.full.load(Relaxed),
            closed: self.closed.load(Relaxed),
            oversize: self.oversize.load(Relaxed),
            forwarded: self.forwarded.load(Relaxed),
            rejected: self.rejected.load(Relaxed),
            abandoned: self.abandoned.load(Relaxed),
        }
    }
}

#[derive(Clone, Default)]
pub struct Statistics {
    starts: Arc<Totals>,
    stops: Arc<Totals>,
}

impl Statistics {
    pub fn starts(&self) -> Counts {
        self.starts.snapshot()
    }

    pub fn stops(&self) -> Counts {
        self.stops.snapshot()
    }
}

// A queued record may be dropped during shutdown, including while waiting
// for output capacity. Keep its receipt alive across that await.
struct Receipt(Option<Arc<Totals>>);

impl Receipt {
    fn finish(mut self, forwarded: bool) {
        let totals = self.0.take().expect("single-use receipt");
        let counter = if forwarded {
            &totals.forwarded
        } else {
            &totals.rejected
        };
        counter.fetch_add(1, Relaxed);
    }
}

impl Drop for Receipt {
    fn drop(&mut self) {
        if let Some(totals) = &self.0 {
            totals.abandoned.fetch_add(1, Relaxed);
        }
    }
}

struct Observation {
    kind: Lifecycle,
    at: DateTime<Utc>,
    process: ProcessInfo,
    receipt: Receipt,
    pin: Option<PinnedStart>,
}

#[derive(Clone)]
pub struct Ingress {
    tx: mpsc::Sender<Observation>,
    stats: Statistics,
}

pub struct Worker(mpsc::Receiver<Observation>);

/// Drop all ingress handles to drain the worker. Statistics do not keep it open.
pub fn channel() -> (Ingress, Worker, Statistics) {
    let (tx, rx) = mpsc::channel(QUEUE_CAPACITY);
    let stats = Statistics::default();
    (
        Ingress {
            tx,
            stats: stats.clone(),
        },
        Worker(rx),
        stats,
    )
}

impl Ingress {
    /// Never wait for graph access, disk, or downstream channel space.
    /// The decoder should bound fields before allocating them as well.
    pub fn submit(&self, kind: Lifecycle, at: DateTime<Utc>, process: ProcessInfo) -> Submit {
        self.submit_inner(kind, at, process, None)
    }

    pub(super) fn submit_inner(
        &self,
        kind: Lifecycle,
        at: DateTime<Utc>,
        mut process: ProcessInfo,
        pin: Option<PinnedStart>,
    ) -> Submit {
        let totals = match kind {
            Lifecycle::Start => &self.stats.starts,
            Lifecycle::Stop { .. } => &self.stats.stops,
        };
        totals.submitted.fetch_add(1, Relaxed);
        // The worker derives trusted lineage. Discard caller-owned allocation.
        process.lineage = Vec::new();
        let bytes = process.image_name.capacity()
            + process.image_path.capacity()
            + process.command_line.as_ref().map_or(0, String::capacity)
            + process.sha256.as_ref().map_or(0, String::capacity)
            + process.signer_name.as_ref().map_or(0, String::capacity);
        if bytes > MAX_STRING_BYTES {
            totals.oversize.fetch_add(1, Relaxed);
            return Submit::Oversize;
        }
        match self.tx.try_reserve() {
            Ok(slot) => {
                slot.send(Observation {
                    kind,
                    at,
                    process,
                    pin,
                    receipt: Receipt(Some(Arc::clone(totals))),
                });
                Submit::Queued
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                totals.full.fetch_add(1, Relaxed);
                Submit::Full
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                totals.closed.fetch_add(1, Relaxed);
                Submit::Closed
            }
        }
    }
}

impl Worker {
    /// A successful forward means handed to the output channel, not persisted.
    pub async fn run(
        mut self,
        tree: &SharedProcessTreeGraph,
        tx: &mpsc::Sender<TelemetryEvent>,
    ) -> Result<()> {
        while let Some(Observation {
            kind,
            at,
            process,
            receipt,
            pin,
        }) = self.0.recv().await
        {
            let accepted = forward_lifecycle_inner(tree, tx, kind, at, process, pin).await?;
            receipt.finish(accepted);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::etw_collector::fixture;
    use common::EventType;

    const AT: DateTime<Utc> = DateTime::<Utc>::UNIX_EPOCH;

    fn stop() -> Lifecycle {
        Lifecycle::Stop { started_at: AT }
    }

    #[tokio::test]
    async fn saturation_counts_starts_and_stops_without_changing_the_graph() {
        let (input, worker, stats) = channel();
        let tree = SharedProcessTreeGraph::new();
        let (tx, mut rx) = mpsc::channel(QUEUE_CAPACITY);
        for i in 0..QUEUE_CAPACITY {
            assert_eq!(
                input.submit(Lifecycle::Start, AT, fixture(i as u32 + 1, 0, "demo")),
                Submit::Queued
            );
        }
        assert_eq!(
            input.submit(Lifecycle::Start, AT, fixture(999, 0, "extra")),
            Submit::Full
        );
        assert_eq!(
            input.submit(stop(), AT, fixture(1, 0, "demo")),
            Submit::Full
        );
        assert!(tree.with_graph(|g| g.is_empty()));
        drop(input);
        worker.run(&tree, &tx).await.unwrap();
        assert_eq!(
            stats.starts(),
            Counts {
                submitted: QUEUE_CAPACITY as u64 + 1,
                forwarded: QUEUE_CAPACITY as u64,
                full: 1,
                ..Default::default()
            }
        );
        assert_eq!(
            stats.stops(),
            Counts {
                submitted: 1,
                full: 1,
                ..Default::default()
            }
        );
        for i in 0..QUEUE_CAPACITY {
            let event = rx.try_recv().unwrap();
            assert_eq!(event.process.pid, i as u32 + 1);
            assert_eq!(event.event_type, EventType::ProcessStart);
        }
        assert!(tree.with_graph(|g| g.get(999).is_none() && g.get(1).unwrap().stopped_at.is_none()));
    }

    #[tokio::test]
    async fn rejected_records_are_separate_from_queue_loss() {
        let (input, worker, stats) = channel();
        let tree = SharedProcessTreeGraph::new();
        let (tx, mut rx) = mpsc::channel(2);
        let process = fixture(1, 0, "demo");
        for kind in [stop(), Lifecycle::Start, Lifecycle::Start, stop()] {
            assert_eq!(input.submit(kind, AT, process.clone()), Submit::Queued);
        }
        drop(input);
        worker.run(&tree, &tx).await.unwrap();
        let expected = Counts {
            submitted: 2,
            forwarded: 1,
            rejected: 1,
            ..Default::default()
        };
        assert_eq!(stats.starts(), expected);
        assert_eq!(stats.stops(), expected);
        assert_eq!(rx.try_recv().unwrap().event_type, EventType::ProcessStart);
        assert_eq!(rx.try_recv().unwrap().event_type, EventType::ProcessStop);
    }

    #[tokio::test]
    async fn cancelling_a_blocked_worker_accounts_for_current_and_pending_records() {
        let (input, worker, stats) = channel();
        let tree = SharedProcessTreeGraph::new();
        let (tx, _rx) = mpsc::channel(1);
        let _held = tx.reserve().await.unwrap();
        let p = fixture(1, 0, "demo");
        assert_eq!(
            input.submit(Lifecycle::Start, AT, p.clone()),
            Submit::Queued
        );
        assert_eq!(input.submit(stop(), AT, p.clone()), Submit::Queued);
        tokio::select! {
            biased;
            _ = worker.run(&tree, &tx) => panic!("output capacity is reserved"),
            _ = std::future::ready(()) => {}
        }
        assert_eq!(input.submit(Lifecycle::Start, AT, p), Submit::Closed);
        assert_eq!(
            stats.starts(),
            Counts {
                submitted: 2,
                abandoned: 1,
                closed: 1,
                ..Default::default()
            }
        );
        assert_eq!(
            stats.stops(),
            Counts {
                submitted: 1,
                abandoned: 1,
                ..Default::default()
            }
        );
        assert!(tree.with_graph(|g| g.is_empty()));
    }

    #[tokio::test]
    async fn disconnected_output_does_not_silently_lose_pending_records() {
        let (input, worker, stats) = channel();
        let tree = SharedProcessTreeGraph::new();
        let (tx, rx) = mpsc::channel(1);
        drop(rx);
        for pid in 1..=3 {
            assert_eq!(
                input.submit(Lifecycle::Start, AT, fixture(pid, 0, "demo")),
                Submit::Queued
            );
        }
        assert!(worker.run(&tree, &tx).await.is_err());
        assert_eq!(
            stats.starts(),
            Counts {
                submitted: 3,
                abandoned: 3,
                ..Default::default()
            }
        );
        assert!(tree.with_graph(|g| g.is_empty()));
    }

    #[test]
    fn field_capacity_is_bounded_even_when_length_is_small() {
        let (input, _worker, stats) = channel();
        let mut p = fixture(1, 0, "demo");
        p.command_line = Some(String::with_capacity(MAX_STRING_BYTES + 1));
        assert_eq!(input.submit(Lifecycle::Start, AT, p), Submit::Oversize);
        assert_eq!(
            stats.starts(),
            Counts {
                submitted: 1,
                oversize: 1,
                ..Default::default()
            }
        );
    }

    #[test]
    fn concurrent_callbacks_reconcile_after_shutdown() {
        let (input, worker, stats) = channel();
        std::thread::scope(|scope| {
            for thread in 0..4 {
                let producer = input.clone();
                scope.spawn(move || {
                    for i in 0..1024 {
                        let kind = if thread % 2 == 0 {
                            Lifecycle::Start
                        } else {
                            stop()
                        };
                        let result = producer.submit(kind, AT, fixture(i + 1, 0, "demo"));
                        assert!(matches!(result, Submit::Queued | Submit::Full));
                    }
                });
            }
        });
        drop(input);
        drop(worker);
        let starts = stats.starts();
        let stops = stats.stops();
        for c in [starts, stops] {
            assert_eq!(c.submitted, 2048);
            assert_eq!(c.full + c.abandoned, c.submitted);
        }
        assert_eq!(starts.abandoned + stops.abandoned, QUEUE_CAPACITY as u64);
    }
}
