//! One dedicated Kernel-Process session, from raw lifecycle records through
//! the output channel. No subscription, payload retention or persistence.
use super::{
    ingress::{self, Counts, Statistics, Submit, Worker},
    kernel_process::{decode, Error, ProcessPairs, Record},
};
use uuid::Uuid;

/// Cumulative since session creation. Buffer and event losses can overlap.
/// Never add these together or attribute them to a particular event type.
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Loss {
    pub events: u32,
    pub realtime_buffers: u32,
    pub log_buffers: u32,
}

#[cfg(windows)]
impl From<&windows_sys::Win32::System::Diagnostics::Etw::EVENT_TRACE_PROPERTIES> for Loss {
    fn from(p: &windows_sys::Win32::System::Diagnostics::Etw::EVENT_TRACE_PROPERTIES) -> Self {
        Self {
            events: p.EventsLost,
            realtime_buffers: p.RealTimeBuffersLost,
            log_buffers: p.LogBuffersLost,
        }
    }
}

/// Generation-bound reconciliation of cumulative provider loss samples.
/// Shared by the Kernel-Process [`Session`] accounting and the live
/// multi-provider adapter, so both apply identical rules: samples are
/// cumulative since session creation, a missing/failed query, a wrong
/// generation, or any counter decrease (including wrap) is a sticky
/// discontinuity, and only a present all-zero sample with no discontinuity
/// counts as clean. Buffer and event losses are never summed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LossTracker {
    generation: u64,
    provider: Option<Loss>,
    discontinuity: bool,
}

impl LossTracker {
    /// Use a fresh generation for every native session, including restarts.
    pub fn new(generation: u64) -> Self {
        Self {
            generation,
            provider: None,
            discontinuity: false,
        }
    }

    /// Pass None on failed queries. A reset, wrap, missing query or session
    /// change invalidates the measurement even if the final sample is zero.
    pub fn sample(&mut self, generation: u64, sample: Option<Loss>) {
        if generation != self.generation || sample.is_none() {
            self.discontinuity = true;
            self.provider = None;
            return;
        }
        if let (Some(old), Some(new)) = (self.provider, sample) {
            self.discontinuity |= new.events < old.events
                || new.realtime_buffers < old.realtime_buffers
                || new.log_buffers < old.log_buffers;
        }
        self.provider = sample;
    }

    pub fn provider(&self) -> Option<Loss> {
        self.provider
    }

    pub fn discontinuity(&self) -> bool {
        self.discontinuity
    }

    /// True only when a final all-zero sample was observed for this
    /// generation with no discontinuity. Says nothing about events outside
    /// the sampled session.
    pub fn is_clean(&self) -> bool {
        self.provider == Some(Loss::default()) && !self.discontinuity
    }
}

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Intake {
    pub observed: u64,
    pub unsupported: u64,
    pub malformed: u64,
    pub unverified: u64,
    pub mismatch: u64,
    pub capacity: u64,
}

impl Intake {
    fn complete(self, queue: Counts) -> bool {
        self == Self {
            observed: queue.forwarded,
            ..Self::default()
        } && queue
            == Counts {
                submitted: self.observed,
                forwarded: self.observed,
                ..Counts::default()
            }
    }
}

/// Counts only. Neither the event payload nor the session token is exported.
#[derive(Debug)]
pub struct Report {
    pub provider: Option<Loss>,
    pub discontinuity: bool,
    pub starts: Intake,
    pub stops: Intake,
    pub unexpected: u64,
    pub start_queue: Counts,
    pub stop_queue: Counts,
}

impl Report {
    /// A quiet session cannot demonstrate process-start delivery. This says
    /// nothing about persistence, events outside the session or CPU/RAM.
    pub fn all_observed_forwarded(&self) -> bool {
        self.provider == Some(Loss::default())
            && !self.discontinuity
            && self.starts.observed > 0
            && self.unexpected == 0
            && self.starts.complete(self.start_queue)
            && self.stops.complete(self.stop_queue)
    }
}

pub struct Session {
    loss: LossTracker,
    pairs: ProcessPairs,
    pending: Pending,
}

/// After finish, await the worker before reading the report. Outstanding
/// records make the reconciliation fail even if the worker has not exited.
pub struct Pending {
    stats: Statistics,
    report: Report,
}

impl Pending {
    pub fn report(mut self) -> Report {
        self.report.start_queue = self.stats.starts();
        self.report.stop_queue = self.stats.stops();
        self.report
    }
}

impl Session {
    /// Use a fresh generation for every native session, including restarts.
    /// Samples cover the whole session, including loss before the first query.
    pub fn new(generation: u64) -> (Self, Worker) {
        let (input, worker, stats) = ingress::channel();
        (
            Self {
                loss: LossTracker::new(generation),
                pairs: ProcessPairs::new(input),
                pending: Pending {
                    stats,
                    report: Report {
                        provider: None,
                        discontinuity: false,
                        starts: Intake::default(),
                        stops: Intake::default(),
                        unexpected: 0,
                        start_queue: Counts::default(),
                        stop_queue: Counts::default(),
                    },
                },
            },
            worker,
        )
    }

    /// Pass None on failed queries. A reset, wrap, missing query or session
    /// change invalidates the measurement even if the final sample is zero.
    pub fn sample(&mut self, generation: u64, sample: Option<Loss>) {
        self.loss.sample(generation, sample);
        let r = &mut self.pending.report;
        r.provider = self.loss.provider();
        r.discontinuity = self.loss.discontinuity();
    }

    /// Serialized worker only. Supply one start admission (e.g. start_pinned)
    /// per decoded start. Stops use the same bounded pairing table. Queue
    /// refusals already have receipts and are not counted as decoder errors.
    pub fn ingest(
        &mut self,
        provider: Uuid,
        id: u16,
        version: u8,
        data: &[u8],
        admit: impl FnOnce(&mut ProcessPairs, Record) -> Result<Submit, Error>,
    ) -> Result<Submit, Error> {
        let r = &mut self.pending.report;
        let counts = match id {
            1 => &mut r.starts,
            2 => &mut r.stops,
            _ => {
                r.unexpected += 1;
                return Err(Error::Unsupported);
            }
        };
        counts.observed += 1;
        let result = match decode(provider, id, version, data) {
            Ok(record @ Record::Start { .. }) => admit(&mut self.pairs, record),
            Ok(record @ Record::Stop { .. }) => self.pairs.stop(record),
            Err(e) => Err(e),
        };
        if let Err(e) = &result {
            match e {
                Error::Unsupported => counts.unsupported += 1,
                Error::Unverified => counts.unverified += 1,
                Error::Mismatch => counts.mismatch += 1,
                Error::Capacity => counts.capacity += 1,
                _ => counts.malformed += 1,
            }
        }
        result
    }

    /// Consume the producer and release its pairing table before draining.
    pub fn finish(mut self, generation: u64, final_sample: Option<Loss>) -> Pending {
        self.sample(generation, final_sample);
        self.pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        etw_collector::{
            kernel_process::{Evidence, Signature},
            GUID_KERNEL_PROCESS,
        },
        SharedProcessTreeGraph,
    };
    use tokio::sync::mpsc;

    const TIME: u64 = 133_485_408_000_000_001;
    const PATH: &str = r"C:\Synthetic\Demo.exe";

    fn provider() -> Uuid {
        Uuid::parse_str(GUID_KERNEL_PROCESS).unwrap()
    }

    fn start(pid: u32) -> Vec<u8> {
        let mut bytes = pid.to_le_bytes().to_vec();
        bytes.extend(TIME.to_le_bytes());
        bytes.extend([0; 8]);
        bytes.extend(PATH.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
        bytes
    }

    fn admit(pairs: &mut ProcessPairs, record: Record) -> Result<Submit, Error> {
        let Record::Start { instance, .. } = record else {
            panic!()
        };
        pairs.start(
            record,
            Evidence {
                instance,
                image_path: PATH,
                signature: Signature::Verified,
            },
        )
    }

    async fn replay(samples: &[(u64, Option<Loss>)], last: Option<Loss>) -> Report {
        let (mut session, worker) = Session::new(1);
        for &(generation, sample) in samples {
            session.sample(generation, sample);
        }
        assert_eq!(
            session.ingest(provider(), 1, 0, &start(42), admit),
            Ok(Submit::Queued)
        );
        let mut stop = 42u32.to_le_bytes().to_vec();
        stop.extend(TIME.to_le_bytes());
        stop.extend((TIME + 1).to_le_bytes());
        stop.extend([0; 29]);
        assert_eq!(
            session.ingest(provider(), 2, 0, &stop, |_, _| panic!()),
            Ok(Submit::Queued)
        );
        let pending = session.finish(1, last);
        let (tx, _rx) = mpsc::channel(2);
        worker
            .run(&SharedProcessTreeGraph::new(), &tx)
            .await
            .unwrap();
        pending.report()
    }

    #[tokio::test]
    async fn only_reconciled_nonempty_delivery_passes() {
        let zero = Some(Loss::default());
        let report = replay(&[(1, zero)], zero).await;
        assert!(report.all_observed_forwarded());
        assert_eq!(report.start_queue.forwarded, 1);
        assert_eq!(report.stop_queue.forwarded, 1);
        assert!(!Session::new(1)
            .0
            .finish(1, zero)
            .report()
            .all_observed_forwarded());
    }

    #[test]
    fn loss_tracker_applies_session_rules_standalone() {
        let zero = Some(Loss::default());
        let mut tracker = LossTracker::new(7);
        assert!(!tracker.is_clean(), "no sample yet cannot be clean");
        tracker.sample(7, zero);
        assert!(tracker.is_clean());
        tracker.sample(7, zero);
        assert!(tracker.is_clean(), "repeated zero samples stay clean");

        let lossy = Loss {
            events: 3,
            ..Default::default()
        };
        let mut tracker = LossTracker::new(7);
        tracker.sample(7, Some(lossy));
        assert_eq!(tracker.provider(), Some(lossy));
        assert!(!tracker.discontinuity());
        assert!(!tracker.is_clean(), "observed loss is not clean");
        tracker.sample(7, zero);
        assert!(tracker.discontinuity(), "counter decrease is sticky");
        assert_eq!(tracker.provider(), zero);
        assert!(!tracker.is_clean());

        for bad in [None, zero] {
            let mut tracker = LossTracker::new(7);
            tracker.sample(7, zero);
            if bad.is_none() {
                tracker.sample(7, None);
            } else {
                tracker.sample(8, bad);
            }
            assert!(tracker.discontinuity());
            assert_eq!(tracker.provider(), None);
            assert!(!tracker.is_clean());
        }
    }

    #[tokio::test]
    async fn provider_loss_is_cumulative_and_independent_of_ingress() {
        for loss in [
            Loss {
                events: 5,
                ..Default::default()
            },
            Loss {
                realtime_buffers: 2,
                ..Default::default()
            },
            Loss {
                log_buffers: 1,
                ..Default::default()
            },
        ] {
            let report = replay(&[(1, Some(loss))], Some(loss)).await;
            assert_eq!(report.provider, Some(loss));
            assert_eq!(report.start_queue.forwarded, 1);
            assert!(!report.all_observed_forwarded());
            let reset = replay(&[(1, Some(loss))], Some(Loss::default())).await;
            assert!(reset.discontinuity);
            assert!(!reset.all_observed_forwarded());
        }
    }

    #[tokio::test]
    async fn gaps_restarts_and_wrap_are_sticky() {
        let zero = Some(Loss::default());
        for report in [
            replay(&[], None).await,
            replay(&[(1, None)], zero).await,
            replay(&[(2, zero)], zero).await,
            replay(
                &[(
                    1,
                    Some(Loss {
                        events: u32::MAX,
                        ..Default::default()
                    }),
                )],
                zero,
            )
            .await,
        ] {
            assert!(report.discontinuity);
            assert!(!report.all_observed_forwarded());
        }
    }

    #[test]
    fn decoder_and_admission_errors_are_separate_from_queue_refusals() {
        let (mut session, worker) = Session::new(1);
        drop(worker);
        let data = start(42);
        assert_eq!(
            session.ingest(provider(), 1, 4, &data, admit),
            Err(Error::Unsupported)
        );
        assert_eq!(
            session.ingest(provider(), 2, 0, &[], admit),
            Err(Error::Truncated)
        );
        assert_eq!(
            session.ingest(provider(), 99, 0, &[], admit),
            Err(Error::Unsupported)
        );
        for err in [Error::Unverified, Error::Mismatch, Error::Capacity] {
            assert!(session
                .ingest(provider(), 1, 0, &data, |_, _| Err(err))
                .is_err());
        }
        assert_eq!(
            session.ingest(provider(), 1, 0, &data, admit),
            Ok(Submit::Closed)
        );
        let r = session.finish(1, Some(Loss::default())).report();
        assert_eq!(
            r.starts,
            Intake {
                observed: 5,
                unsupported: 1,
                unverified: 1,
                mismatch: 1,
                capacity: 1,
                malformed: 0
            }
        );
        assert_eq!(r.stops.malformed, 1);
        assert_eq!(r.unexpected, 1);
        assert_eq!(r.start_queue.closed, 1);
        assert_eq!(r.start_queue.submitted, 1);
        assert!(!r.all_observed_forwarded());
    }

    #[test]
    fn pending_and_abandoned_work_cannot_pass() {
        for abandon in [false, true] {
            let (mut session, worker) = Session::new(1);
            assert_eq!(
                session.ingest(provider(), 1, 0, &start(42), admit),
                Ok(Submit::Queued)
            );
            let pending = session.finish(1, Some(Loss::default()));
            if abandon {
                drop(worker);
            }
            let r = pending.report();
            assert_eq!(r.start_queue.abandoned, u64::from(abandon));
            assert!(!r.all_observed_forwarded());
        }
    }
}
