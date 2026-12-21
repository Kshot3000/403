//! Opt-in, single-flight local triage. No runtime lock, IPC, disk or action handle.
use super::{TriageCandidate, CAPACITY};
use common::{MitreTactic, Tier2TriageVerdict, VerdictLevel};
use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc,
};
use std::{future::Future, time::Duration};
use tokio::{sync::mpsc, time::Instant};
use uuid::Uuid;

const BUDGET: Duration = Duration::from_secs(5);
const IDLE: Duration = Duration::from_secs(180);

/// Implementations must sanitize untrusted telemetry, enforce constrained output,
/// yield during inference and release local resources on cancellation and Drop.
/// Return None on failure without forwarding backend diagnostics.
pub trait LocalModel: Send {
    fn evaluate(
        &mut self,
        candidate: TriageCandidate,
    ) -> impl Future<Output = Option<Tier2TriageVerdict>> + Send;
}

/// Display as untrusted plain text. No model-selected action or target is forwarded.
pub struct Advisory {
    pub(super) alert_ids: Vec<i64>,
    pub(super) completed: Instant,
    pub event_id: Uuid,
    pub verdict: VerdictLevel,
    pub confidence: f32,
    pub tactic: MitreTactic,
    pub summary: String,
    pub indicators: Vec<String>,
}

pub use common::ipc::ReviewOutcomes as WorkerStats;

/// One writer per subscription. Status readers sample independent totals
/// without locking the worker or draining its bounded output queue.
#[derive(Default)]
pub(super) struct Progress {
    pub(super) active: AtomicBool,
    published: AtomicU64,
    expired: AtomicU64,
    unavailable: AtomicU64,
    rejected: AtomicU64,
    backpressure: AtomicU64,
}

impl Progress {
    pub(super) fn snapshot(&self) -> WorkerStats {
        WorkerStats {
            published: self.published.load(Ordering::Relaxed),
            expired: self.expired.load(Ordering::Relaxed),
            unavailable: self.unavailable.load(Ordering::Relaxed),
            rejected: self.rejected.load(Ordering::Relaxed),
            backpressure: self.backpressure.load(Ordering::Relaxed),
        }
    }
}

fn count(counter: &AtomicU64) {
    let current = counter.load(Ordering::Relaxed);
    counter.store(current.saturating_add(1), Ordering::Relaxed);
}

/// Pass the sole queue subscription, then spawn the returned future outside
/// the service lock. Dropping the advisory receiver cancels pending evaluation.
/// The factory must be cheap. Actual loading belongs in async evaluation.
pub fn worker<M: LocalModel, F: FnMut() -> M + Send>(
    input: mpsc::Receiver<TriageCandidate>,
    create: F,
) -> (
    impl Future<Output = WorkerStats> + Send,
    mpsc::Receiver<Advisory>,
) {
    observed_worker(Arc::default(), input, create)
}

pub(super) fn observed_worker<M: LocalModel, F: FnMut() -> M + Send>(
    progress: Arc<Progress>,
    mut input: mpsc::Receiver<TriageCandidate>,
    mut create: F,
) -> (
    impl Future<Output = WorkerStats> + Send,
    mpsc::Receiver<Advisory>,
) {
    let (output, receiver) = mpsc::channel(CAPACITY);
    let run = async move {
        let mut model = None;
        let mut idle_at = Instant::now();
        loop {
            let item = tokio::select! {
                biased;
                _ = output.closed() => break,
                _ = tokio::time::sleep_until(idle_at), if model.is_some() => {
                    model = None;
                    continue;
                }
                item = input.recv() => match item {
                    Some(item) => item,
                    None => break,
                }
            };
            let deadline = item.queued_at + BUDGET;
            if Instant::now() >= deadline {
                count(&progress.expired);
                continue;
            }
            // Never spend model time on a result we cannot deliver.
            let Ok(slot) = output.try_reserve() else {
                count(&progress.backpressure);
                continue;
            };
            let event_id = item.event.event_id;
            let alert_ids = item.alert_ids.clone();
            let backend = model.get_or_insert_with(&mut create);
            progress.active.store(true, Ordering::Relaxed);
            let result = tokio::select! {
                biased;
                _ = output.closed() => break,
                _ = tokio::time::sleep_until(deadline) => None,
                value = backend.evaluate(item) => Some(value),
            };
            progress.active.store(false, Ordering::Relaxed);
            let now = Instant::now();
            let Some(value) = result.filter(|_| now < deadline) else {
                // A cancelled request may leave the local stream out of sync.
                model = None;
                count(&progress.expired);
                continue;
            };
            let Some(value) = value else {
                model = None;
                count(&progress.unavailable);
                continue;
            };
            idle_at = now + IDLE;
            if value.validate().is_err() {
                count(&progress.rejected);
                continue;
            }
            slot.send(Advisory {
                alert_ids,
                completed: now,
                event_id,
                verdict: value.verdict,
                confidence: value.confidence,
                tactic: value.mitre_tactic,
                summary: value.plain_english_summary,
                indicators: value.key_indicators,
            });
            count(&progress.published);
        }
        progress.snapshot()
    };
    (run, receiver)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicUsize, Ordering::SeqCst},
        Arc,
    };
    use tokio::time::advance;

    fn candidate(id: u128) -> TriageCandidate {
        TriageCandidate {
            alert_ids: vec![42],
            queued_at: Instant::now(),
            event: serde_json::from_value(serde_json::json!({
                "event_id": Uuid::from_u128(id),
                "timestamp_utc": "2026-12-19T00:00:00Z",
                "event_type": "process_start",
                "process": {"pid": 123, "ppid": 42, "image_name": "demo.exe",
                    "image_path": "demo.exe", "is_signed": true, "lineage": ["demo.exe"]}
            }))
            .unwrap(),
            risk_score: 0.7,
            triggered_rules: vec![],
            seen_in_7day_baseline: false,
        }
    }

    #[derive(Default)]
    struct Counts {
        calls: AtomicUsize,
        drops: AtomicUsize,
    }
    struct Fake(Arc<Counts>);
    impl Drop for Fake {
        fn drop(&mut self) {
            self.0.drops.fetch_add(1, SeqCst);
        }
    }
    impl LocalModel for Fake {
        async fn evaluate(&mut self, item: TriageCandidate) -> Option<Tier2TriageVerdict> {
            self.0.calls.fetch_add(1, SeqCst);
            let confidence = match item.event.event_id.as_u128() {
                1 => f32::NAN,
                2 => return None,
                3 => return std::future::pending().await,
                _ => 0.8,
            };
            Some(Tier2TriageVerdict {
                verdict: VerdictLevel::Suspicious,
                confidence,
                mitre_tactic: MitreTactic::Execution,
                recommended_action: common::ContainmentAction::QuarantineFile,
                plain_english_summary: "Synthetic observation".into(),
                key_indicators: vec!["fixture".into()],
            })
        }
    }

    #[tokio::test(start_paused = true)]
    async fn invalid_and_unavailable_results_never_reach_review() {
        let (tx, rx) = mpsc::channel(CAPACITY);
        let (task, mut out) = worker(rx, || Fake(Arc::default()));
        for id in [1, 2, 4] {
            tx.send(candidate(id)).await.unwrap();
        }
        drop(tx);
        let stats = task.await;
        assert_eq!((stats.rejected, stats.unavailable), (1, 1));
        let item = out.recv().await.unwrap();
        assert_eq!(item.event_id, Uuid::from_u128(4));
        assert_eq!(item.summary, "Synthetic observation");
        assert!(out.recv().await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn deadline_includes_queue_wait_and_resets_stalled_backend() {
        let (tx, rx) = mpsc::channel(CAPACITY);
        let counts = Arc::new(Counts::default());
        let (task, mut out) = worker(rx, || Fake(counts.clone()));
        tx.send(candidate(3)).await.unwrap();
        tx.send(candidate(4)).await.unwrap();
        drop(tx);
        let stats = task.await;
        assert_eq!(stats.expired, 2);
        assert_eq!(counts.calls.load(SeqCst), 1);
        assert_eq!(counts.drops.load(SeqCst), 1);
        assert!(out.recv().await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn releases_after_idle_and_cancels_on_reader_exit() {
        let (tx, rx) = mpsc::channel(CAPACITY);
        let counts = Arc::new(Counts::default());
        let shared = counts.clone();
        let (task, mut out) = worker(rx, move || Fake(shared.clone()));
        let join = tokio::spawn(task);
        tx.send(candidate(4)).await.unwrap();
        out.recv().await.unwrap();
        advance(Duration::from_secs(179)).await;
        tokio::task::yield_now().await;
        assert_eq!(counts.drops.load(SeqCst), 0);
        advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert_eq!(counts.drops.load(SeqCst), 1);
        tx.send(candidate(3)).await.unwrap();
        tokio::task::yield_now().await;
        assert_eq!(counts.calls.load(SeqCst), 2);
        drop(out);
        assert_eq!(join.await.unwrap().expired, 0);
        assert_eq!(counts.drops.load(SeqCst), 2);
        assert!(tx.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn full_review_queue_skips_work() {
        let (tx, rx) = mpsc::channel(CAPACITY);
        let counts = Arc::new(Counts::default());
        let (task, out) = worker(rx, || Fake(counts.clone()));
        let feed = async move {
            for _ in 0..=CAPACITY {
                tx.send(candidate(4)).await.unwrap();
            }
        };
        let (stats, ()) = tokio::join!(task, feed);
        assert_eq!(stats.backpressure, 1);
        assert_eq!(stats.published, CAPACITY as u64);
        assert_eq!(out.len(), CAPACITY);
        assert_eq!(counts.calls.load(SeqCst), CAPACITY);
    }

    #[tokio::test]
    async fn constrained_prompt_uses_names_and_counts_without_private_fields() {
        let mut engine = inference::Tier2Engine::new(inference::MockTier2Backend::default());
        let mut item = candidate(41);
        item.risk_score = 0.01;
        item.triggered_rules.push("unsigned_user_writable_path");
        item.seen_in_7day_baseline = true;
        let p = &mut item.event.process;
        p.image_path = r"C:\private-fixture\demo.exe".into();
        p.command_line = Some("private-fixture-args".into());
        p.signer_name = Some("private-fixture-signer".into());
        p.lineage.insert(0, "parent.exe".into());
        item.event.network_detail = Some(common::NetworkDetail {
            remote_ip: Some("192.0.2.55".into()),
            remote_port: Some(42424),
            protocol: None,
            dns_domain: Some("private-fixture.invalid".into()),
        });
        item.event.metrics_window_60s = Some(common::WindowMetrics60s {
            files_modified_count: 17,
            unique_external_ips: 2,
            ..Default::default()
        });
        assert!(engine.evaluate(item).await.is_some());
        let prompt = engine.backend().last_prompt.as_ref().unwrap();
        for expected in [
            "parent.exe / demo.exe",
            "Files Modified: 17",
            "Unique External IPs: 2",
            "unsigned_user_writable_path",
            "7-Day User Baseline: true",
            "Tier 1 Risk Score: 0.0100",
        ] {
            assert!(prompt.contains(expected));
        }
        for secret in ["private-fixture", "192.0.2.55", "42424"] {
            assert!(!prompt.contains(secret));
        }
        let mut item = candidate(42);
        item.event
            .process
            .lineage
            .insert(0, r"C:\private-fixture\parent.exe".into());
        assert!(engine.evaluate(item).await.is_some());
        let prompt = engine.backend().last_prompt.as_ref().unwrap();
        assert!(prompt.contains("Process Lineage: demo.exe"));
        assert!(!prompt.contains("private-fixture"));
    }

    #[tokio::test]
    async fn constrained_engine_gates_before_loading_and_rejects_unsafe_summaries() {
        let mut engine = inference::Tier2Engine::new(inference::MockTier2Backend::default());
        let mut low = candidate(1);
        low.risk_score = 0.1;
        let mut fast = candidate(2);
        fast.triggered_rules.push("ransomware_fast_path");
        let mut invalid = candidate(3);
        invalid.risk_score = f32::NAN;
        let mut orphan = candidate(4);
        orphan.alert_ids.clear();
        for item in [low, fast, invalid, orphan] {
            assert!(engine.evaluate(item).await.is_none());
        }
        assert_eq!(engine.backend().load_count, 0);
        engine.backend_mut().set_response("invalid");
        assert!(engine.evaluate(candidate(5)).await.is_none());
        for summary in ["  ", "first\nsecond", "direction\u{202e}change"] {
            let mut response: serde_json::Value =
                serde_json::from_str(&inference::tier2_slm::valid_malicious_verdict_json())
                    .unwrap();
            response["plain_english_summary"] = summary.into();
            engine.backend_mut().set_response(response.to_string());
            assert!(engine.evaluate(candidate(6)).await.is_none());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn stop_cancels_inflight_discards_queued_and_blocks_overlapping_restart() {
        use common::ipc::ReviewState;
        let mut queue = crate::triage::TriageQueue::default();
        let counts = Arc::new(Counts::default());
        let observed = counts.clone();
        let task = queue.review_worker(move || Fake(observed.clone())).unwrap();
        let tx = queue.sender.as_ref().unwrap();
        for id in [4, 3, 5] {
            tx.try_send(candidate(id)).unwrap();
        }
        let running = tokio::spawn(task);
        tokio::task::yield_now().await;
        assert_eq!(queue.reviews.as_ref().unwrap().len(), 1);
        assert_eq!(queue.health().state, ReviewState::Reviewing);
        assert_eq!(queue.health().queued, 1);
        let before = Instant::now();
        let stopped = queue.stop_and_wait();
        let duplicate = queue.stop_and_wait();
        assert!(queue.reviews.is_none() && queue.sender.is_none());
        assert_eq!(queue.health().state, ReviewState::Off);
        assert!(queue.health().outcomes.is_none());
        assert!(queue.review_worker(|| Fake(Arc::default())).is_none());
        stopped.await;
        assert_eq!(counts.drops.load(SeqCst), 1);
        let stats = running.await.unwrap();
        assert_eq!(Instant::now(), before);
        assert_eq!(stats.published, 1);
        assert_eq!(stats.expired, 0);
        assert_eq!(counts.calls.load(SeqCst), 2);
        assert_eq!(counts.drops.load(SeqCst), 1);
        let next = queue.review_worker(|| Fake(Arc::default())).unwrap();
        // The old waiter must never follow a replacement subscription.
        tokio::time::timeout(BUDGET, duplicate).await.unwrap();
        assert_eq!(queue.health().queued, 0);
        assert_eq!(queue.health().outcomes, Some(WorkerStats::default()));
        queue.stop_reviews();
        assert_eq!(next.await, WorkerStats::default());
    }

    #[tokio::test(start_paused = true)]
    async fn stop_forgets_cached_assessments_and_preserves_raw_subscriptions() {
        let mut queue = crate::triage::TriageQueue::default();
        let task = queue.review_worker(|| Fake(Arc::default())).unwrap();
        queue
            .sender
            .as_ref()
            .unwrap()
            .try_send(candidate(4))
            .unwrap();
        let running = tokio::spawn(task);
        tokio::task::yield_now().await;
        queue.attach_reviews(&mut []);
        assert_eq!(queue.recent.len(), 1);
        queue.stop_reviews();
        assert!(queue.recent.is_empty());
        running.await.unwrap();
        let mut raw = queue.subscribe().unwrap();
        queue.stop_reviews();
        queue
            .sender
            .as_ref()
            .unwrap()
            .try_send(candidate(5))
            .unwrap();
        assert_eq!(raw.try_recv().unwrap().event.event_id, Uuid::from_u128(5));
    }

    #[tokio::test(start_paused = true)]
    async fn live_outcomes_are_aggregate_and_do_not_drain_advisories() {
        let mut queue = crate::triage::TriageQueue::default();
        assert!(queue.health().outcomes.is_none());
        let running = tokio::spawn(queue.review_worker(|| Fake(Arc::default())).unwrap());
        let tx = queue.sender.as_ref().unwrap();
        for id in [1, 2, 4, 5, 6, 7, 8] {
            tx.send(candidate(id)).await.unwrap();
        }
        tokio::task::yield_now().await;
        let expected = serde_json::json!({
            "state":"waiting", "queued":0, "admission_drops":0,
            "outcomes":{"published":4,"expired":0,"unavailable":1,"rejected":1,"backpressure":1}
        });
        for _ in 0..2 {
            assert_eq!(serde_json::to_value(queue.health()).unwrap(), expected);
        }
        assert_eq!(queue.reviews.as_ref().unwrap().len(), CAPACITY);
        running.abort();
        assert!(running.await.is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn status_counts_only_pending_work_and_resets_on_cancellation() {
        use common::ipc::ReviewState;
        let mut queue = crate::triage::TriageQueue::default();
        assert_eq!(queue.health().state, ReviewState::Off);
        let task = queue.review_worker(|| Fake(Arc::default())).unwrap();
        let tx = queue.sender.as_ref().unwrap();
        tx.try_send(candidate(3)).unwrap(); // synthetic stalled model
        tx.try_send(candidate(4)).unwrap();
        assert_eq!(queue.health().queued, 2);
        let running = tokio::spawn(task);
        tokio::task::yield_now().await;
        assert_eq!(queue.health().state, ReviewState::Reviewing);
        assert_eq!(queue.health().queued, 1);
        advance(BUDGET).await;
        tokio::task::yield_now().await;
        assert_eq!(queue.health().state, ReviewState::Waiting);
        assert_eq!(queue.health().queued, 0);
        tx.try_send(candidate(3)).unwrap();
        tokio::task::yield_now().await;
        assert_eq!(queue.health().state, ReviewState::Reviewing);
        running.abort();
        assert!(running.await.is_err());
        assert_eq!(queue.health().state, ReviewState::Stopped);
        assert_eq!(queue.health().outcomes.unwrap().expired, 2);
        let next = queue.review_worker(|| Fake(Arc::default())).unwrap();
        assert_eq!(queue.health().state, ReviewState::Waiting);
        assert_eq!(queue.health().outcomes, Some(WorkerStats::default()));
        drop(next);
    }
}
