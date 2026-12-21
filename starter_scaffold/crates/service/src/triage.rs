//! Optional advisory handoff. The service never delegates containment to a model.
use crate::pipeline::PipelineOutcome;
use common::ipc::{ReviewHealth, ReviewState};
use common::{ProcessInfo, TelemetryEvent};
use std::sync::{atomic::Ordering, Arc};
use tokio::sync::{mpsc, watch};

mod constrained;
pub mod worker;

const CAPACITY: usize = 4;

/// Untrusted local data. The worker must sanitize fields before prompt assembly.
/// Deliberately neither Debug nor Serialize.
pub struct TriageCandidate {
    alert_ids: Vec<i64>,
    queued_at: tokio::time::Instant,
    pub event: TelemetryEvent,
    pub risk_score: f32,
    pub triggered_rules: Vec<&'static str>,
    pub seen_in_7day_baseline: bool,
}

#[derive(Default)]
pub struct TriageQueue {
    sender: Option<mpsc::Sender<TriageCandidate>>,
    // The worker owns the only receiver until its evaluation resources drop.
    // Input channel closure alone cannot confirm that teardown is complete.
    lifetime: Option<watch::Sender<()>>,
    dropped: u64,
    progress: Option<Arc<worker::Progress>>,
    reviews: Option<mpsc::Receiver<worker::Advisory>>,
    recent: std::collections::VecDeque<worker::Advisory>,
}

impl TriageQueue {
    /// One consumer at a time. No channel or telemetry copies until subscribed.
    pub fn subscribe(&mut self) -> Option<mpsc::Receiver<TriageCandidate>> {
        if self.lifetime.as_ref().is_some_and(|tx| !tx.is_closed())
            || self.sender.as_ref().is_some_and(|tx| !tx.is_closed())
        {
            return None;
        }
        self.lifetime = None;
        let (tx, rx) = mpsc::channel(CAPACITY);
        self.progress = None;
        self.reviews = None;
        self.recent.clear();
        self.sender = Some(tx);
        Some(rx)
    }

    /// Spawn the returned task outside the runtime lock. No worker runs by default.
    /// When the UI stops polling, the bounded output queue throttles inference.
    pub fn review_worker<M: worker::LocalModel + 'static>(
        &mut self,
        create: impl FnMut() -> M + Send + 'static,
    ) -> Option<impl std::future::Future<Output = worker::WorkerStats> + Send + 'static> {
        let input = self.subscribe()?;
        let progress = Arc::new(worker::Progress::default());
        let (task, reviews) = worker::observed_worker(progress.clone(), input, create);
        self.progress = Some(progress);
        self.reviews = Some(reviews);
        let (lifetime, guard) = watch::channel(());
        self.lifetime = Some(lifetime);
        // Tuple fields drop in order, including cancellation before first poll.
        let session = (task, guard);
        Some(async move {
            let (task, guard) = session;
            let stats = task.await;
            drop(guard);
            stats
        })
    }

    /// Withdraw a review_worker subscription without waiting under the runtime lock.
    /// Stop admission immediately, discard cached and pending advisories, and
    /// wake the worker via output.closed(). Await its task outside the lock for
    /// completion. A separate raw subscribe() consumer owns its own lifecycle.
    pub fn stop_reviews(&mut self) {
        if self.reviews.is_none() {
            return;
        }
        // Wake the biased cancellation branch before closing input, so a
        // concurrent worker does not drain queued candidates on sender EOF.
        self.reviews = None;
        self.sender = None;
        self.progress = None;
        self.recent.clear();
    }

    /// Request cancellation synchronously. The returned waiter owns no runtime
    /// lock and tracks only the subscription being stopped, even after restart.
    pub(crate) fn stop_and_wait(
        &mut self,
    ) -> impl std::future::Future<Output = ()> + Send + 'static {
        self.stop_reviews();
        let lifetime = self.lifetime.clone();
        async move {
            if let Some(lifetime) = lifetime {
                lifetime.closed().await;
            }
        }
    }

    /// Attach only to the original SQLite rows. A PID or replayed event UUID
    /// alone cannot associate a new alert with a previous model response.
    pub(crate) fn attach_reviews(&mut self, alerts: &mut [common::AlertRecord]) {
        let Some(rx) = &mut self.reviews else { return };
        // Bound work under the service lock even if the producer keeps refilling.
        for _ in 0..CAPACITY {
            let Ok(mut review) = rx.try_recv() else { break };
            // The review UI only needs a verdict and plain-text summary.
            review.indicators.clear();
            if self.recent.len() == 32 {
                self.recent.pop_front();
            }
            self.recent.push_back(review);
        }
        self.recent
            .retain(|r| r.completed.elapsed() < std::time::Duration::from_secs(300));
        if self.recent.is_empty() {
            return;
        }
        for alert in alerts {
            let Ok(event_id) = uuid::Uuid::parse_str(&alert.event_id) else {
                continue;
            };
            if let Some(review) = self
                .recent
                .iter()
                .rev()
                .find(|r| r.event_id == event_id && r.alert_ids.contains(&alert.id))
            {
                alert.advisory = Some(common::ipc::AlertAdvisory {
                    verdict: review.verdict,
                    summary: review.summary.clone(),
                });
            }
        }
    }

    /// Sample without draining candidates or consuming pending advisories.
    pub(crate) fn health(&self) -> ReviewHealth {
        let (state, queued) = match (&self.progress, &self.sender) {
            (Some(_), Some(tx)) if tx.is_closed() => (ReviewState::Stopped, 0),
            (Some(progress), Some(tx)) => {
                let state = if progress.active.load(Ordering::Relaxed) {
                    ReviewState::Reviewing
                } else {
                    ReviewState::Waiting
                };
                (state, tx.max_capacity() - tx.capacity())
            }
            _ => (ReviewState::Off, 0),
        };
        ReviewHealth {
            state,
            queued,
            admission_drops: self.dropped,
            outcomes: self.progress.as_ref().map(|progress| progress.snapshot()),
        }
    }

    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    pub(crate) fn offer(&mut self, event: &TelemetryEvent, outcome: &PipelineOutcome) {
        let Some(sender) = &self.sender else { return };
        let Ok(permit) = sender.try_reserve() else {
            self.dropped = self.dropped.saturating_add(1);
            return;
        };
        let p = &event.process;
        let network = event.network_detail.as_ref();
        // Reject oversized input intact. Truncation can change command meaning.
        if p.lineage.len() > crate::process_tree::MAX_LINEAGE_DEPTH
            || p.lineage.iter().any(|s| s.len() > 256)
            || p.image_name.len() > 256
            || p.image_path.len() > 1024
            || p.command_line.as_ref().is_some_and(|s| s.len() > 4096)
            || p.signer_name.as_ref().is_some_and(|s| s.len() > 256)
            || network.is_some_and(|n| {
                n.remote_ip.as_ref().is_some_and(|s| s.len() > 64)
                    || n.dns_domain.as_ref().is_some_and(|s| s.len() > 256)
            })
        {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        permit.send(TriageCandidate {
            alert_ids: outcome.alert_ids.clone(),
            queued_at: tokio::time::Instant::now(),
            event: TelemetryEvent {
                event_id: event.event_id,
                timestamp_utc: event.timestamp_utc,
                event_type: event.event_type,
                process: ProcessInfo {
                    pid: p.pid,
                    ppid: p.ppid,
                    image_name: p.image_name.clone(),
                    image_path: p.image_path.clone(),
                    command_line: p.command_line.clone(),
                    sha256: None,
                    is_signed: p.is_signed,
                    signer_name: p.signer_name.clone(),
                    integrity_level: p.integrity_level,
                    lineage: p.lineage.clone(),
                },
                metrics_window_60s: event.metrics_window_60s.clone(),
                network_detail: event.network_detail.clone(),
                script_detail: None,
            },
            risk_score: outcome.risk_score,
            triggered_rules: outcome
                .decision
                .hits
                .iter()
                .map(|hit| hit.rule.id())
                .collect(),
            seen_in_7day_baseline: outcome.seen_in_7day_baseline,
        });
    }
}
