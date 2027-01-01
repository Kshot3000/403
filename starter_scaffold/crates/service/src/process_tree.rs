//! Cross-platform 60-second sliding-window process tree.
//!
//! Links `pid -> parent_pid -> children`, retains live processes for lineage,
//! and aggregates file-write velocity plus Shannon entropy over the window.
//! Windows ETW / Win32 collectors feed this graph; the graph itself has no
//! platform-specific APIs so Linux CI can unit-test it.

use chrono::{DateTime, Duration, Utc};
use common::{shannon_entropy, WindowMetrics60s};
use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::RwLock;

/// Default sliding window used by Tier 1 metrics.
pub const DEFAULT_WINDOW_SECS: i64 = 60;

/// Keep queues in event-time order. Ordered delivery is a single append.
/// Late arrivals can require a shift but cannot hide expired samples behind
/// newer entries. All range endpoints are inclusive, including timestamp ties.
#[derive(Debug, Clone, Default)]
struct Samples<T>(VecDeque<(DateTime<Utc>, T)>);

impl<T> Samples<T> {
    fn record(&mut self, at: DateTime<Utc>, value: T) {
        if self.0.back().is_none_or(|(last, _)| *last <= at) {
            self.0.push_back((at, value));
        } else {
            let i = self.0.partition_point(|(time, _)| *time <= at);
            self.0.insert(i, (at, value));
        }
    }

    fn between(&self, from: DateTime<Utc>, to: DateTime<Utc>) -> impl ExactSizeIterator<Item = &T> {
        let end = self.0.partition_point(|(at, _)| *at <= to);
        let begin = self.0.partition_point(|(at, _)| *at < from).min(end);
        self.0.range(begin..end).map(|(_, value)| value)
    }

    fn oldest(&self) -> Option<DateTime<Utc>> {
        self.0.front().map(|(at, _)| *at)
    }

    fn expire(&mut self, cutoff: DateTime<Utc>) {
        while self.0.front().is_some_and(|(at, _)| *at < cutoff) {
            self.0.pop_front();
        }
    }

    fn stop(&mut self, exit: DateTime<Utc>) {
        let keep = self.0.partition_point(|(at, _)| *at <= exit);
        self.0.truncate(keep);
    }
}

/// A continuing burst is reported again after this long, in case the first
/// attempt to freeze the process failed.
const BURST_REPORT_MS: i64 = 250;

/// How a file event travels from the collector to the scoring loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lane {
    /// Scored in turn.
    Ordinary,
    /// A ransomware burst. Scored before everything already queued.
    Urgent,
    /// Same burst as a report just sent. Already counted in the graph.
    Repeat,
}

/// Writes in one burst that are all measured. Above the ransomware threshold, so
/// the first decision never rests on a partial sample.
const FULLY_MEASURED_WRITES: usize = 64;
/// After that, measure one write in this many. Reading files is slow, and a
/// backlog delays the freeze while more files are lost.
const MEASURE_ONE_IN: usize = 4;

/// Files remembered as scrambled per process, far above what the rule needs.
const MAX_DAMAGED: usize = 512;

/// Measured writes needed before unmeasured ones are left out of the average.
const MIN_MEASURED_WRITES: usize = 10;

impl Samples<Option<f32>> {
    /// Write count and average entropy. A file that is locked, deleted or empty
    /// cannot be measured, and counting it as zero would let a program hide by
    /// locking its output. With too few measurements it still counts as zero,
    /// so a couple of readable files cannot stand in for a whole burst.
    fn summary(&self, from: DateTime<Utc>, to: DateTime<Utc>) -> (u32, f32) {
        let writes = self.between(from, to);
        let count = writes.len();
        if count == 0 {
            return (0, 0.0);
        }
        let (mut sum, mut measured) = (0.0f64, 0usize);
        for entropy in writes.flatten() {
            sum += f64::from(*entropy);
            measured += 1;
        }
        let divisor = if measured >= MIN_MEASURED_WRITES {
            measured
        } else {
            count
        };
        (count as u32, (sum / divisor as f64) as f32)
    }
}

/// One process currently tracked by the graph.
#[derive(Debug, Clone)]
pub struct ProcessNode {
    pub pid: u32,
    pub parent_pid: u32,
    pub image_name: String,
    pub image_path: String,
    pub command_line: Option<String>,
    pub started_at: DateTime<Utc>,
    pub stopped_at: Option<DateTime<Utc>>,
    // Reset on every PID replacement. No publisher or path-based cache.
    pub(crate) pinned_signature: bool,
    // Event time of the last burst reported through the urgent lane.
    burst_reported: Option<DateTime<Utc>>,
    file_writes: Samples<Option<f32>>,
    file_renames: Samples<()>,
    // Files of someone else that it scrambled, by when it first did so. `None`
    // is a file that could not be read afterwards.
    damaged: HashMap<u64, (DateTime<Utc>, Option<f32>)>,
    child_spawns: Samples<()>,
    connections: Samples<(String, u64)>,
}

impl ProcessNode {
    fn oldest_evidence(&self) -> Option<DateTime<Utc>> {
        [
            self.file_writes.oldest(),
            self.file_renames.oldest(),
            self.child_spawns.oldest(),
            self.connections.oldest(),
            self.stopped_at,
        ]
        .into_iter()
        .flatten()
        .min()
    }

    pub(crate) fn active_at(&self, at: DateTime<Utc>) -> bool {
        self.started_at <= at && self.stopped_at.is_none_or(|end| at <= end)
    }

    fn new(
        pid: u32,
        parent_pid: u32,
        image_name: String,
        image_path: String,
        command_line: Option<String>,
        started_at: DateTime<Utc>,
    ) -> Self {
        Self {
            pid,
            parent_pid,
            image_name,
            image_path,
            command_line,
            started_at,
            stopped_at: None,
            pinned_signature: false,
            burst_reported: None,
            file_writes: Samples::default(),
            file_renames: Samples::default(),
            damaged: HashMap::new(),
            child_spawns: Samples::default(),
            connections: Samples::default(),
        }
    }
}

pub(crate) const MAX_LINEAGE_DEPTH: usize = 20;

/// In-memory process tree with a sliding metrics window (default 60 seconds).
#[derive(Debug)]
pub struct ProcessTreeGraph {
    window: Duration,
    // One entry per PID with samples or an exit. Idle live nodes need no timer.
    expiry: BTreeSet<(DateTime<Utc>, u32)>,
    nodes: HashMap<u32, ProcessNode>,
    children: HashMap<u32, HashSet<u32>>,
}

impl Default for ProcessTreeGraph {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessTreeGraph {
    pub fn new() -> Self {
        Self::with_window(Duration::seconds(DEFAULT_WINDOW_SECS))
    }

    pub fn with_window(window: Duration) -> Self {
        Self {
            window,
            expiry: BTreeSet::new(),
            nodes: HashMap::new(),
            children: HashMap::new(),
        }
    }

    pub fn window(&self) -> Duration {
        self.window
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    pub fn get(&self, pid: u32) -> Option<&ProcessNode> {
        self.nodes.get(&pid)
    }

    pub(crate) fn mark_pinned_start(&mut self, pid: u32, created: DateTime<Utc>) {
        if let Some(node) = self.nodes.get_mut(&pid) {
            if node.started_at == created && node.stopped_at.is_none() {
                node.pinned_signature = true;
            }
        }
    }

    /// Raw reported PPID, even if the original parent has since left the graph.
    pub fn parent_pid(&self, pid: u32) -> Option<u32> {
        self.nodes.get(&pid).map(|node| node.parent_pid)
    }

    fn linked_parent(&self, child: &ProcessNode) -> Option<&ProcessNode> {
        let parent = self.nodes.get(&child.parent_pid)?;
        let linked = self.children.get(&parent.pid)?.contains(&child.pid);
        (linked && parent.active_at(child.started_at)).then_some(parent)
    }

    /// Resolve both guardrail inputs in one graph snapshot at event time.
    /// An old queued event must never borrow a replacement process's evidence.
    pub fn guardrail_context(
        &mut self,
        pid: u32,
        ppid: u32,
        at: DateTime<Utc>,
    ) -> (Option<String>, u32, f32) {
        let Some(child) = self
            .nodes
            .get(&pid)
            .filter(|node| node.active_at(at) && node.parent_pid == ppid)
        else {
            return (None, 0, 0.0);
        };
        let parent = self
            .linked_parent(child)
            .map(|node| node.image_name.clone());
        let (count, entropy) = self.damaged_files_in(pid, at, Duration::seconds(3));
        (parent, count, entropy)
    }

    pub fn children_of(&self, pid: u32) -> Vec<u32> {
        let mut kids: Vec<u32> = self
            .children
            .get(&pid)
            .map(|set| {
                set.iter()
                    .copied()
                    .filter(|child| {
                        self.nodes.get(child).is_some_and(|node| {
                            self.nodes
                                .get(&pid)
                                .is_none_or(|parent| parent.active_at(node.started_at))
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        kids.sort_unstable();
        kids
    }

    /// Ordered ancestor chain from root parent down to `pid` (image names).
    pub fn lineage(&self, pid: u32) -> Vec<String> {
        let mut chain = Vec::new();
        let mut seen = HashSet::new();
        let mut current = pid;
        for _ in 0..MAX_LINEAGE_DEPTH {
            if !seen.insert(current) {
                break;
            }
            let Some(node) = self.nodes.get(&current) else {
                break;
            };
            chain.push(node.image_name.clone());
            let Some(parent) = self.linked_parent(node) else {
                break;
            };
            current = parent.pid;
        }
        chain.reverse();
        chain
    }

    pub fn record_process_start(
        &mut self,
        pid: u32,
        parent_pid: u32,
        image_name: impl Into<String>,
        image_path: impl Into<String>,
        command_line: Option<String>,
        now: DateTime<Utc>,
    ) {
        self.prune(now);

        if let Some(existing) = self.nodes.get(&pid) {
            // Equal timestamps are treated as duplicate delivery. A PID alone
            // cannot distinguish two instances started at the exact same time.
            if now <= existing.started_at || existing.stopped_at.is_some_and(|stop| now < stop) {
                return;
            }
            self.forget_process(pid);
        }

        let mut node = ProcessNode::new(
            pid,
            parent_pid,
            image_name.into(),
            image_path.into(),
            command_line,
            now,
        );
        if let Some(waiting) = self.children.get_mut(&pid) {
            // A delayed parent must recover both lineage and Tier 1 spawn counts.
            // Replay only retained edges compatible with this parent's lifetime.
            waiting.retain(|child| {
                let Some(child) = self.nodes.get(child).filter(|n| n.started_at >= now) else {
                    return false;
                };
                node.child_spawns.0.push_back((child.started_at, ()));
                true
            });
            // Hash set order is arbitrary. Sort once instead of shifting the
            // queue on each insertion, preserving distinct starts at equal times.
            node.child_spawns
                .0
                .make_contiguous()
                .sort_unstable_by_key(|(at, _)| *at);
            if let Some(at) = node.oldest_evidence() {
                self.expiry.insert((at, pid));
            }
        }
        self.nodes.insert(pid, node);
        if parent_pid != 0
            && parent_pid != pid
            && self
                .nodes
                .get(&parent_pid)
                .is_none_or(|parent| parent.active_at(now))
        {
            self.children.entry(parent_pid).or_default().insert(pid);
            self.update_active(parent_pid, now, |parent| {
                parent.child_spawns.record(now, ())
            });
        }
    }

    pub fn record_process_stop(&mut self, pid: u32, now: DateTime<Utc>) {
        self.prune(now);
        self.update_active(pid, now, |node| {
            node.stopped_at = Some(now);
            // A stop can be delivered after activity from a different lifetime.
            node.file_writes.stop(now);
            node.file_renames.stop(now);
            node.damaged.retain(|_, (at, _)| *at <= now);
            node.child_spawns.stop(now);
            node.connections.stop(now);
        });
    }

    pub fn record_file_write(&mut self, pid: u32, entropy: f32, now: DateTime<Utc>) {
        self.prune(now);
        self.update_active(pid, now, |node| {
            // Preserve the write count without treating an invalid measurement
            // as evidence of high entropy or serializing a non-numeric value.
            let entropy = if entropy.is_finite() {
                entropy.clamp(0.0, 8.0)
            } else {
                0.0
            };
            node.file_writes.record(now, Some(entropy));
        });
    }

    /// A write left one of the person's files full of random data, or unreadable
    /// when `entropy` is `None`. Each file counts once, however many writes it took.
    pub fn record_file_damage(
        &mut self,
        pid: u32,
        file: u64,
        entropy: Option<f32>,
        now: DateTime<Utc>,
    ) {
        self.prune(now);
        self.update_active(pid, now, |node| {
            let recent = now - Duration::seconds(3);
            if let Some((at, known)) = node.damaged.get_mut(&file) {
                if *at < recent {
                    *at = now;
                }
                *known = entropy.or(*known);
                return;
            }
            if node.damaged.len() >= MAX_DAMAGED {
                node.damaged.retain(|_, (at, _)| *at >= recent);
            }
            if node.damaged.len() < MAX_DAMAGED {
                node.damaged.insert(file, (now, entropy));
            }
        });
    }

    /// The file turned out to hold ordinary data.
    pub(crate) fn clear_file_damage(&mut self, pid: u32, file: u64) {
        if let Some(node) = self.nodes.get_mut(&pid) {
            node.damaged.remove(&file);
        }
    }

    /// Classify a file event for delivery. See [`Lane`].
    pub(crate) fn file_event_lane(&mut self, pid: u32, now: DateTime<Utc>) -> Lane {
        let (count, entropy) = self.damaged_files_in(pid, now, Duration::seconds(3));
        if !crate::guardrails::is_ransomware_burst(count, entropy) {
            return Lane::Ordinary;
        }
        let Some(node) = self.nodes.get_mut(&pid) else {
            return Lane::Ordinary;
        };
        if node
            .burst_reported
            .is_some_and(|last| now < last + Duration::milliseconds(BURST_REPORT_MS))
        {
            return Lane::Repeat;
        }
        node.burst_reported = Some(now);
        Lane::Urgent
    }

    /// Whether the next write by `pid` is worth opening the file for.
    pub(crate) fn wants_measurement(&self, pid: u32, now: DateTime<Utc>) -> bool {
        let Some(node) = self.nodes.get(&pid) else {
            return false;
        };
        let recent = node
            .file_writes
            .between(now - Duration::seconds(3), now)
            .len();
        recent < FULLY_MEASURED_WRITES || recent.is_multiple_of(MEASURE_ONE_IN)
    }

    /// Count a write whose contents were not read.
    pub fn record_unmeasured_write(&mut self, pid: u32, now: DateTime<Utc>) {
        self.prune(now);
        self.update_active(pid, now, |node| node.file_writes.record(now, None));
    }

    pub fn record_file_write_buffer(&mut self, pid: u32, data: &[u8], now: DateTime<Utc>) {
        self.record_file_write(pid, shannon_entropy(data), now);
    }

    pub fn record_file_rename(&mut self, pid: u32, now: DateTime<Utc>) {
        self.prune(now);
        self.update_active(pid, now, |node| {
            node.file_renames.record(now, ());
        });
    }

    pub fn record_network_connect(
        &mut self,
        pid: u32,
        remote_ip: impl Into<String>,
        outbound_bytes: u64,
        now: DateTime<Utc>,
    ) {
        self.prune(now);
        self.update_active(pid, now, |node| {
            node.connections
                .record(now, (remote_ip.into(), outbound_bytes));
        });
    }

    /// Snapshot of schema `metrics_window_60s` for `pid` at `now`.
    pub fn metrics(&mut self, pid: u32, now: DateTime<Utc>) -> WindowMetrics60s {
        self.prune(now);
        let Some(node) = self.nodes.get(&pid) else {
            return WindowMetrics60s::default();
        };
        let cutoff = now - self.window;
        let (files_modified_count, avg_written_file_entropy) =
            node.file_writes.summary(cutoff, now);
        let mut ips = HashSet::new();
        let mut outbound_bytes_total = 0u64;
        for (ip, bytes) in node.connections.between(cutoff, now) {
            ips.insert(ip.as_str());
            outbound_bytes_total = outbound_bytes_total.saturating_add(*bytes);
        }
        WindowMetrics60s {
            child_processes_spawned: node.child_spawns.between(cutoff, now).len() as u32,
            files_modified_count,
            files_renamed_count: node.file_renames.between(cutoff, now).len() as u32,
            avg_written_file_entropy,
            unique_external_ips: ips.len() as u32,
            outbound_bytes_total,
        }
    }

    /// File writes per second across the sliding window.
    pub fn file_write_velocity(&mut self, pid: u32, now: DateTime<Utc>) -> f32 {
        let metrics = self.metrics(pid, now);
        let secs = self.window.num_milliseconds() as f32 / 1000.0;
        if secs <= 0.0 {
            return 0.0;
        }
        metrics.files_modified_count as f32 / secs
    }

    /// Existing files scrambled in the most recent `burst` interval, and the
    /// average entropy of those that could be measured. Files that could not be
    /// read count only next to enough that could, so that a program cannot hide by
    /// locking its output and a program that only locks files is left alone.
    pub fn damaged_files_in(
        &mut self,
        pid: u32,
        now: DateTime<Utc>,
        burst: Duration,
    ) -> (u32, f32) {
        self.prune(now);
        let Some(node) = self.nodes.get(&pid) else {
            return (0, 0.0);
        };
        let cutoff = now - burst;
        let (mut sum, mut measured, mut unread) = (0.0f64, 0u32, 0u32);
        for (at, entropy) in node.damaged.values() {
            match entropy {
                _ if *at < cutoff || *at > now => {}
                Some(entropy) => {
                    sum += f64::from(*entropy);
                    measured += 1;
                }
                None => unread += 1,
            }
        }
        if measured == 0 {
            return (0, 0.0);
        }
        let average = (sum / f64::from(measured)) as f32;
        if (measured as usize) < MIN_MEASURED_WRITES {
            unread = 0;
        }
        (measured + unread, average)
    }

    /// File writes observed in the most recent `burst` interval (ransomware heuristic helper).
    pub fn file_writes_in(&mut self, pid: u32, now: DateTime<Utc>, burst: Duration) -> (u32, f32) {
        self.prune(now);
        let Some(node) = self.nodes.get(&pid) else {
            return (0, 0.0);
        };
        let cutoff = now - burst;
        node.file_writes.summary(cutoff, now)
    }

    fn update_active(
        &mut self,
        pid: u32,
        at: DateTime<Utc>,
        update: impl FnOnce(&mut ProcessNode),
    ) {
        let Some(node) = self.nodes.get_mut(&pid).filter(|n| n.active_at(at)) else {
            return;
        };
        let before = node.oldest_evidence();
        update(node);
        let after = node.oldest_evidence();
        // Ordered appends usually leave the oldest sample unchanged. A delayed
        // sample or earlier stop can move the deadline backwards.
        if before != after {
            if let Some(old) = before {
                self.expiry.remove(&(old, pid));
            }
            if let Some(new) = after {
                self.expiry.insert((new, pid));
            }
        }
    }

    /// Expire only due nodes. A sample exactly at the cutoff is still valid.
    pub fn prune(&mut self, now: DateTime<Utc>) {
        let cutoff = now - self.window;
        while let Some(&(oldest, pid)) = self.expiry.first() {
            if oldest >= cutoff {
                break;
            }
            self.expiry.pop_first();
            let Some(node) = self.nodes.get_mut(&pid) else {
                continue;
            };
            if node.stopped_at.is_some_and(|stop| stop < cutoff) {
                self.forget_process(pid);
                continue;
            }
            node.file_writes.expire(cutoff);
            node.file_renames.expire(cutoff);
            node.damaged.retain(|_, (at, _)| *at >= cutoff);
            node.child_spawns.expire(cutoff);
            node.connections.expire(cutoff);
            if let Some(next) = node.oldest_evidence() {
                self.expiry.insert((next, pid));
            }
        }
    }

    /// Discard an obsolete lifetime without inventing an exit timestamp.
    pub(crate) fn forget_process(&mut self, pid: u32) {
        if let Some(node) = self.nodes.remove(&pid) {
            if let Some(at) = node.oldest_evidence() {
                self.expiry.remove(&(at, pid));
            }
            self.unlink_child(node.parent_pid, pid);
            self.children.remove(&pid);
        }
    }

    fn unlink_child(&mut self, parent_pid: u32, pid: u32) {
        if let Some(set) = self.children.get_mut(&parent_pid) {
            set.remove(&pid);
            if set.is_empty() {
                self.children.remove(&parent_pid);
            }
        }
    }
}

/// Thread-safe wrapper used by the collector pipeline.
#[derive(Debug, Default)]
pub struct SharedProcessTreeGraph {
    inner: RwLock<ProcessTreeGraph>,
    urgent: UrgentLane,
}

/// Events that must not wait behind the ordinary telemetry queue. Bounded by
/// [`BURST_REPORT_MS`] per process, and by `MAX` overall.
#[derive(Debug, Default)]
struct UrgentLane {
    events: std::sync::Mutex<VecDeque<common::TelemetryEvent>>,
    ready: tokio::sync::Notify,
}

impl UrgentLane {
    const MAX: usize = 256;

    fn events(&self) -> std::sync::MutexGuard<'_, VecDeque<common::TelemetryEvent>> {
        self.events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl SharedProcessTreeGraph {
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(ProcessTreeGraph::new()),
            urgent: UrgentLane::default(),
        }
    }

    /// Returns the event when the lane is full, so the caller can queue it.
    pub(crate) fn send_urgent(
        &self,
        event: common::TelemetryEvent,
    ) -> Result<(), Box<common::TelemetryEvent>> {
        let mut events = self.urgent.events();
        if events.len() >= UrgentLane::MAX {
            return Err(Box::new(event));
        }
        events.push_back(event);
        drop(events);
        self.urgent.ready.notify_one();
        Ok(())
    }

    /// Wait for the next urgent event. Cancel safe: an event is removed only
    /// when it is returned.
    pub async fn next_urgent(&self) -> common::TelemetryEvent {
        loop {
            if let Some(event) = self.urgent.events().pop_front() {
                return event;
            }
            self.urgent.ready.notified().await;
        }
    }

    /// Never wait on the collector while serving the UI or holding the runtime lock.
    pub(crate) fn pin_alert(&self, event: &common::TelemetryEvent) -> Option<(u32, DateTime<Utc>)> {
        let graph = self.inner.try_read().ok()?;
        let process = &event.process;
        let node = graph.get(process.pid)?;
        (node.stopped_at.is_none()
            && node.active_at(event.timestamp_utc)
            && node.parent_pid == process.ppid
            && node.image_name == process.image_name
            && node.image_path == process.image_path)
            .then_some((node.pid, node.started_at))
    }

    pub(crate) fn alert_tree(
        &self,
        pid: u32,
        start: DateTime<Utc>,
        name: &str,
    ) -> Option<common::ipc::AlertTree> {
        use crate::alert_lineage::valid_name;
        use common::ipc::{AlertTree, ProcessBranch};
        const LIMIT: usize = 64;
        let graph = self.inner.try_read().ok()?;
        let root = graph.get(pid)?;
        if root.started_at != start
            || root.stopped_at.is_some()
            || root.image_name != name
            || !valid_name(name)
        {
            return None;
        }
        let mut nodes = vec![ProcessBranch {
            image_name: name.to_owned(),
            parent: None,
        }];
        let mut queue = std::collections::VecDeque::from([(pid, 0, 1)]);
        let mut seen = HashSet::from([pid]);
        let mut partial = false;
        // Count inspected edges as well as emitted nodes, even for exited children.
        let mut remaining = LIMIT - 1;
        while let Some((parent, index, depth)) = queue.pop_front() {
            let Some(children) = graph.children.get(&parent) else {
                continue;
            };
            if depth >= MAX_LINEAGE_DEPTH || remaining == 0 {
                partial |= !children.is_empty();
                continue;
            }
            partial |= children.len() > remaining;
            let mut ids: Vec<_> = children.iter().take(remaining).copied().collect();
            remaining -= ids.len();
            ids.sort_unstable();
            for id in ids {
                let Some(child) = graph.get(id) else { continue };
                if child.stopped_at.is_some()
                    || graph.linked_parent(child).map(|p| p.pid) != Some(parent)
                {
                    continue;
                }
                if !valid_name(&child.image_name) || !seen.insert(id) {
                    partial = true;
                    continue;
                }
                queue.push_back((id, nodes.len(), depth + 1));
                nodes.push(ProcessBranch {
                    image_name: child.image_name.clone(),
                    parent: Some(index),
                });
            }
        }
        Some(AlertTree { nodes, partial })
    }

    pub fn with_graph<R>(&self, f: impl FnOnce(&ProcessTreeGraph) -> R) -> R {
        let guard = self.inner.read().expect("process tree lock poisoned");
        f(&guard)
    }

    pub fn with_graph_mut<R>(&self, f: impl FnOnce(&mut ProcessTreeGraph) -> R) -> R {
        let mut guard = self.inner.write().expect("process tree lock poisoned");
        f(&mut guard)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn t0() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 12, 19, 4, 0, 0).unwrap()
    }

    fn start(
        graph: &mut ProcessTreeGraph,
        pid: u32,
        parent_pid: u32,
        name: &str,
        now: DateTime<Utc>,
    ) {
        graph.record_process_start(
            pid,
            parent_pid,
            name,
            format!(r"C:\test\{name}"),
            Some(name.to_string()),
            now,
        );
    }

    #[test]
    fn expiry_is_bounded_across_busy_idle_and_reused_pids() {
        let mut g = ProcessTreeGraph::new();
        let t = t0();
        for pid in 1..=1024 {
            start(&mut g, pid, 0, "idle.exe", t);
        }
        assert!(g.expiry.is_empty());
        for ms in 0..4096 {
            g.record_file_rename(1, t + Duration::milliseconds(ms));
        }
        assert_eq!(g.expiry.len(), 1);
        g.record_process_stop(1, t + Duration::seconds(5));
        start(&mut g, 1, 0, "new.exe", t + Duration::seconds(6));
        assert!(g.expiry.is_empty());
        g.record_file_write(1, 2.0, t + Duration::seconds(7));
        g.prune(t + Duration::seconds(66));
        assert_eq!(g.get(1).unwrap().image_name, "new.exe");
        assert_eq!(g.expiry.len(), 1);
        g.forget_process(1);
        assert!(g.expiry.is_empty());
    }

    #[test]
    fn expiry_reindexes_late_samples_ties_and_stops_at_inclusive_cutoff() {
        let mut g = ProcessTreeGraph::new();
        let at = |s| t0() + Duration::seconds(s);
        start(&mut g, 1, 0, "parent.exe", at(0));
        start(&mut g, 2, 1, "child.exe", at(5));
        g.record_network_connect(1, "192.0.2.1", 12, at(8));
        g.record_file_write(1, 1.0, at(2));
        g.record_file_rename(2, at(5));
        g.record_process_stop(2, at(9));
        g.prune(at(62));
        assert_eq!(g.expiry.first(), Some(&(at(2), 1)));
        g.prune(at(65));
        assert_eq!(g.expiry, BTreeSet::from([(at(5), 1), (at(5), 2)]));
        assert!(g.get(1).unwrap().file_writes.0.is_empty());
        g.prune(at(66));
        assert_eq!(g.expiry, BTreeSet::from([(at(8), 1), (at(9), 2)]));
        g.prune(at(69));
        assert!(g.get(2).is_some());
        g.prune(at(69) + Duration::nanoseconds(1));
        assert!(g.get(2).is_none());
        assert!(g.expiry.is_empty());
        assert!(g.children_of(1).is_empty());
    }

    #[test]
    fn links_parent_pid_and_children() {
        let mut graph = ProcessTreeGraph::new();
        let now = t0();
        start(&mut graph, 100, 4, "explorer.exe", now);
        start(&mut graph, 200, 100, "cmd.exe", now);
        start(&mut graph, 300, 200, "powershell.exe", now);

        assert_eq!(graph.parent_pid(300), Some(200));
        assert_eq!(graph.children_of(100), vec![200]);
        assert_eq!(graph.children_of(200), vec![300]);
        assert_eq!(
            graph.lineage(300),
            vec![
                "explorer.exe".to_string(),
                "cmd.exe".to_string(),
                "powershell.exe".to_string()
            ]
        );
    }

    #[test]
    fn lineage_stops_when_parent_is_unknown() {
        let mut graph = ProcessTreeGraph::new();
        start(&mut graph, 50, 999, "orphan.exe", t0());
        assert_eq!(graph.lineage(50), vec!["orphan.exe".to_string()]);
    }

    #[test]
    fn file_write_velocity_and_entropy_aggregate_in_window() {
        let mut graph = ProcessTreeGraph::new();
        let now = t0();
        start(&mut graph, 7, 1, "writer.exe", now);

        graph.record_file_write(7, 2.0, now);
        graph.record_file_write(7, 6.0, now + Duration::seconds(1));
        graph.record_file_rename(7, now + Duration::seconds(2));

        let later = now + Duration::seconds(2);
        let metrics = graph.metrics(7, later);
        assert_eq!(metrics.files_modified_count, 2);
        assert_eq!(metrics.files_renamed_count, 1);
        assert!((metrics.avg_written_file_entropy - 4.0).abs() < 1e-5);

        let velocity = graph.file_write_velocity(7, later);
        assert!((velocity - (2.0 / 60.0)).abs() < 1e-6);
    }

    #[test]
    fn sliding_window_drops_samples_older_than_sixty_seconds() {
        let mut graph = ProcessTreeGraph::new();
        let now = t0();
        start(&mut graph, 9, 1, "burst.exe", now);
        graph.record_file_write(9, 7.5, now);
        graph.record_file_write(9, 7.8, now + Duration::seconds(10));
        graph.record_network_connect(9, "198.51.100.8", 500, now);
        graph.record_network_connect(9, "198.51.100.9", 250, now + Duration::seconds(10));

        let after_window = now + Duration::seconds(61);
        let metrics = graph.metrics(9, after_window);
        assert_eq!(metrics.files_modified_count, 1);
        assert!((metrics.avg_written_file_entropy - 7.8).abs() < 1e-5);
        assert_eq!(metrics.unique_external_ips, 1);
        assert_eq!(metrics.outbound_bytes_total, 250);
        assert!(graph.get(9).unwrap().stopped_at.is_none());
    }

    #[test]
    fn live_parent_is_retained_beyond_window_for_lineage() {
        let mut graph = ProcessTreeGraph::new();
        let now = t0();
        start(&mut graph, 1, 0, "explorer.exe", now);
        start(&mut graph, 2, 1, "notepad.exe", now + Duration::seconds(90));
        assert_eq!(
            graph.lineage(2),
            vec!["explorer.exe".to_string(), "notepad.exe".to_string()]
        );
    }

    #[test]
    fn stopped_process_is_evicted_after_window() {
        let mut graph = ProcessTreeGraph::new();
        let now = t0();
        start(&mut graph, 11, 1, "short.exe", now);
        graph.record_process_stop(11, now + Duration::seconds(5));
        assert!(graph.get(11).is_some());

        graph.prune(now + Duration::seconds(66));
        assert!(graph.get(11).is_none());
    }

    #[test]
    fn pid_reuse_replaces_previous_node() {
        let mut graph = ProcessTreeGraph::new();
        let now = t0();
        start(&mut graph, 42, 1, "old.exe", now);
        graph.record_file_write(42, 1.0, now);
        graph.record_process_stop(42, now + Duration::seconds(1));

        start(&mut graph, 42, 2, "new.exe", now + Duration::seconds(2));
        let node = graph.get(42).unwrap();
        assert_eq!(node.image_name, "new.exe");
        assert_eq!(node.parent_pid, 2);
        assert!(node.stopped_at.is_none());
        assert_eq!(
            graph
                .metrics(42, now + Duration::seconds(2))
                .files_modified_count,
            0
        );
        assert_eq!(graph.children_of(1), Vec::<u32>::new());
        assert_eq!(graph.children_of(2), vec![42]);
    }

    #[test]
    fn late_parent_recovers_spawn_times_once_and_expires_them_in_order() {
        let mut g = ProcessTreeGraph::new();
        let at = |seconds| t0() + Duration::seconds(seconds);
        start(&mut g, 11, 10, "later", at(8));
        start(&mut g, 12, 10, "first", at(3));
        start(&mut g, 13, 10, "tie", at(3));
        start(&mut g, 14, 10, "unrelated", at(1));
        start(&mut g, 10, 0, "parent", at(2));
        start(&mut g, 10, 0, "duplicate", at(2));

        assert_eq!(g.children_of(10), [11, 12, 13]);
        assert_eq!(g.metrics(10, at(2)).child_processes_spawned, 0);
        assert_eq!(g.metrics(10, at(3)).child_processes_spawned, 2);
        assert_eq!(g.metrics(10, at(63)).child_processes_spawned, 3);
        assert_eq!(g.metrics(10, at(64)).child_processes_spawned, 1);
        g.prune(at(69));
        assert!(g.get(10).unwrap().child_spawns.0.is_empty());
        assert!(g.expiry.is_empty());
    }

    #[test]
    fn recovered_spawns_respect_delayed_exit_and_parent_reuse() {
        let mut g = ProcessTreeGraph::new();
        let at = |seconds| t0() + Duration::seconds(seconds);
        start(&mut g, 21, 20, "child", at(2));
        start(&mut g, 22, 20, "after-exit", at(5));
        start(&mut g, 20, 0, "parent", at(1));
        g.record_process_stop(20, at(3));
        assert_eq!(g.metrics(20, at(6)).child_processes_spawned, 1);
        assert_eq!(g.children_of(20), [21]);
        start(&mut g, 20, 0, "replacement", at(7));
        assert_eq!(g.metrics(20, at(8)).child_processes_spawned, 0);
        assert!(g.children_of(20).is_empty());
        assert!(g.expiry.is_empty());
    }

    #[test]
    fn child_spawn_count_tracks_window() {
        let mut graph = ProcessTreeGraph::new();
        let now = t0();
        start(&mut graph, 5, 1, "parent.exe", now);
        start(&mut graph, 6, 5, "child-a.exe", now + Duration::seconds(1));
        start(&mut graph, 8, 5, "child-b.exe", now + Duration::seconds(2));
        assert_eq!(
            graph
                .metrics(5, now + Duration::seconds(2))
                .child_processes_spawned,
            2
        );

        start(
            &mut graph,
            10,
            5,
            "child-c.exe",
            now + Duration::seconds(70),
        );
        assert_eq!(
            graph
                .metrics(5, now + Duration::seconds(70))
                .child_processes_spawned,
            1
        );
    }

    #[test]
    fn network_metrics_count_unique_ips_and_bytes() {
        let mut graph = ProcessTreeGraph::new();
        let now = t0();
        start(&mut graph, 77, 1, "net.exe", now);
        graph.record_network_connect(77, "203.0.113.1", 100, now);
        graph.record_network_connect(77, "203.0.113.1", 50, now);
        graph.record_network_connect(77, "203.0.113.2", 25, now);

        let metrics = graph.metrics(77, now);
        assert_eq!(metrics.unique_external_ips, 2);
        assert_eq!(metrics.outbound_bytes_total, 175);
    }

    #[test]
    fn ransomware_burst_helper_uses_short_interval() {
        let mut graph = ProcessTreeGraph::new();
        let now = t0();
        start(&mut graph, 88, 1, "locker.exe", now);
        for i in 0..5 {
            graph.record_file_write(88, 7.6, now + Duration::seconds(i));
        }
        let (count, avg) =
            graph.file_writes_in(88, now + Duration::seconds(4), Duration::seconds(3));
        // Writes at t+1, t+2, t+3, t+4 fall inside a 3-second lookback from t+4.
        assert_eq!(count, 4);
        assert!((avg - 7.6).abs() < 1e-5);

        graph.record_file_write(88, 3.0, now + Duration::seconds(20));
        let (later_count, later_avg) =
            graph.file_writes_in(88, now + Duration::seconds(20), Duration::seconds(3));
        assert_eq!(later_count, 1);
        assert!((later_avg - 3.0).abs() < 1e-5);
    }

    #[test]
    fn scrambled_files_count_once_each_and_only_within_the_burst() {
        let mut graph = ProcessTreeGraph::new();
        let now = t0();
        let at = |seconds| now + Duration::seconds(seconds);
        let burst = Duration::seconds(3);
        start(&mut graph, 91, 1, "locker.exe", now);
        // One file written for ten seconds is one file.
        for second in 0..10 {
            graph.record_file_damage(91, 1, Some(7.5), at(second));
        }
        assert_eq!(graph.damaged_files_in(91, at(9), burst).0, 1);
        graph.record_file_damage(91, 2, Some(7.7), at(9));
        let (count, average) = graph.damaged_files_in(91, at(9), burst);
        assert_eq!(count, 2);
        assert!((average - 7.6).abs() < 1e-5);
        // It later turned out to be ordinary.
        graph.clear_file_damage(91, 2);
        assert_eq!(graph.damaged_files_in(91, at(9), burst).0, 1);
        assert_eq!(graph.damaged_files_in(91, at(30), burst), (0, 0.0));
        // Ordinary writes and renames are not damage.
        graph.record_file_write(91, 8.0, at(30));
        graph.record_file_rename(91, at(30));
        assert_eq!(graph.damaged_files_in(91, at(30), burst), (0, 0.0));
        // A flood keeps memory bounded and still counts as a flood.
        for file in 0..5000 {
            graph.record_file_damage(91, file, Some(8.0), at(40));
        }
        assert_eq!(graph.damaged_files_in(91, at(40), burst).0, 512);
    }

    #[test]
    fn buffer_write_records_shannon_entropy() {
        let mut graph = ProcessTreeGraph::new();
        let now = t0();
        start(&mut graph, 3, 1, "entropy.exe", now);
        let high: Vec<u8> = (0..=255).collect();
        graph.record_file_write_buffer(3, &high, now);
        let metrics = graph.metrics(3, now);
        assert_eq!(metrics.files_modified_count, 1);
        assert!((metrics.avg_written_file_entropy - 8.0).abs() < 1e-4);
    }

    #[test]
    fn unknown_pid_metrics_are_zero() {
        let mut graph = ProcessTreeGraph::new();
        assert_eq!(graph.metrics(404, t0()), WindowMetrics60s::default());
        assert_eq!(graph.file_write_velocity(404, t0()), 0.0);
    }

    #[test]
    fn shared_graph_records_through_lock() {
        let shared = SharedProcessTreeGraph::new();
        let now = t0();
        shared.with_graph_mut(|graph| {
            start(graph, 15, 1, "shared.exe", now);
            graph.record_file_write(15, 4.0, now);
        });
        let count = shared.with_graph_mut(|graph| graph.metrics(15, now).files_modified_count);
        assert_eq!(count, 1);
    }

    #[test]
    fn reused_parent_does_not_adopt_surviving_descendants() {
        let mut g = ProcessTreeGraph::new();
        let t = t0();
        start(&mut g, 1, 0, "former", t);
        start(&mut g, 2, 1, "child", t);
        start(&mut g, 3, 2, "grandchild", t);
        g.record_process_stop(1, t + Duration::seconds(1));
        let later = t + Duration::seconds(2);
        start(&mut g, 1, 0, "replacement", later);
        assert_eq!(g.lineage(3), ["child", "grandchild"]);
        assert_eq!(g.parent_pid(2), Some(1)); // preserve the reported PPID
        assert!(g.children_of(1).is_empty());
        start(&mut g, 4, 1, "new child", later);
        assert_eq!(g.children_of(1), [4]);
        assert_eq!(g.lineage(4), ["replacement", "new child"]);
        assert_eq!(g.metrics(1, later).child_processes_spawned, 1);
    }

    #[test]
    fn delayed_records_cannot_replace_or_mutate_new_pid() {
        let mut g = ProcessTreeGraph::new();
        let earlier = t0();
        let t = earlier + Duration::seconds(1);
        start(&mut g, 8, 1, "new", t);
        g.record_file_write(8, 6.0, t);
        start(&mut g, 8, 9, "old", earlier);
        g.record_process_stop(8, earlier);
        g.record_file_write(8, 7.0, earlier);
        g.record_file_rename(8, earlier);
        g.record_network_connect(8, "192.0.2.1", 50, earlier);
        assert_eq!(g.lineage(8), ["new"]);
        assert!(g.get(8).unwrap().stopped_at.is_none());
        let m = g.metrics(8, t);
        assert_eq!(m.files_modified_count, 1);
        assert_eq!(m.files_renamed_count, 0);
        assert_eq!(m.outbound_bytes_total, 0);
    }

    #[test]
    fn missing_parent_only_links_to_a_compatible_lifetime() {
        let mut g = ProcessTreeGraph::new();
        let t = t0();
        start(&mut g, 51, 50, "orphan", t);
        start(&mut g, 50, 0, "later", t + Duration::seconds(1));
        assert_eq!(g.lineage(51), ["orphan"]);
        assert!(g.children_of(50).is_empty());
        start(&mut g, 61, 60, "child", t + Duration::seconds(2));
        start(&mut g, 60, 0, "parent", t);
        assert_eq!(g.lineage(61), ["parent", "child"]);
        assert_eq!(g.children_of(60), [61]);
    }

    #[test]
    fn guardrails_use_event_time_and_do_not_cross_pid_lifetimes() {
        let mut g = ProcessTreeGraph::new();
        let t = t0();
        let later = t + Duration::seconds(1);
        start(&mut g, 1, 0, "parent", t);
        start(&mut g, 2, 1, "child", t);
        g.record_file_damage(2, 1, Some(5.0), t);
        g.record_file_damage(2, 2, Some(7.0), later);
        assert_eq!(
            g.guardrail_context(2, 1, t),
            (Some("parent".into()), 1, 5.0)
        );
        start(&mut g, 1, 0, "replacement", later);
        assert_eq!(g.guardrail_context(2, 1, later), (None, 2, 6.0));
        start(&mut g, 2, 1, "new child", later);
        g.record_file_damage(2, 1, Some(8.0), later);
        assert_eq!(g.guardrail_context(2, 1, t), (None, 0, 0.0));
        assert_eq!(g.guardrail_context(2, 99, later), (None, 0, 0.0));
        assert_eq!(
            g.guardrail_context(2, 1, later),
            (Some("replacement".into()), 1, 8.0)
        );
    }

    #[test]
    fn duplicate_start_and_post_stop_samples_do_not_corrupt_history() {
        let mut g = ProcessTreeGraph::new();
        let t = t0();
        start(&mut g, 1, 0, "parent", t);
        start(&mut g, 2, 1, "child", t);
        g.record_file_rename(2, t);
        start(&mut g, 2, 1, "child", t);
        g.record_process_stop(2, t + Duration::seconds(1));
        let later = t + Duration::seconds(2);
        g.record_file_rename(2, later);
        start(&mut g, 3, 2, "unrelated", later);
        assert_eq!(g.metrics(1, later).child_processes_spawned, 1);
        assert_eq!(g.metrics(2, later).files_renamed_count, 1);
        assert_eq!(g.lineage(3), ["unrelated"]);
        assert!(g.children_of(2).is_empty());
    }

    #[test]
    fn delayed_samples_expire_behind_newer_samples_in_every_queue() {
        let mut g = ProcessTreeGraph::new();
        let t = t0();
        start(&mut g, 1, 0, "parent", t);
        for offset in [60, 1, 0, 30] {
            let at = t + Duration::seconds(offset);
            g.record_file_write(1, 4.0, at);
            g.record_file_rename(1, at);
            g.record_network_connect(1, "192.0.2.1", 8, at);
            start(&mut g, 100 + offset as u32, 1, "child", at);
        }
        g.prune(t + Duration::seconds(90));
        let node = g.get(1).unwrap();
        assert_eq!(node.file_writes.0.len(), 2);
        assert_eq!(node.file_renames.0.len(), 2);
        assert_eq!(node.connections.0.len(), 2);
        assert_eq!(node.child_spawns.0.len(), 2);
        assert_eq!(g.children_of(1).len(), 4); // live lineage is independent
    }

    #[test]
    fn late_stop_removes_only_evidence_beyond_exit() {
        let mut g = ProcessTreeGraph::new();
        let t = t0();
        start(&mut g, 1, 0, "parent", t);
        for offset in [2, 1] {
            let at = t + Duration::seconds(offset);
            g.record_file_write(1, offset as f32, at);
            g.record_file_rename(1, at);
            g.record_file_damage(1, offset as u64, Some(offset as f32), at);
            g.record_network_connect(1, "192.0.2.1", 8, at);
            start(&mut g, 10 + offset as u32, 1, "child", at);
        }
        g.record_process_stop(1, t + Duration::seconds(1));
        let now = t + Duration::seconds(2);
        let m = g.metrics(1, now);
        assert_eq!(m.child_processes_spawned, 1);
        assert_eq!(m.files_modified_count, 1);
        assert_eq!(m.files_renamed_count, 1);
        assert_eq!(m.outbound_bytes_total, 8);
        assert_eq!(g.children_of(1), [11]);
        assert_eq!(g.damaged_files_in(1, now, Duration::seconds(3)), (1, 1.0));
    }

    #[test]
    fn burst_uses_inclusive_event_time_with_ties_and_future_samples() {
        let mut g = ProcessTreeGraph::new();
        let t = t0();
        start(&mut g, 1, 0, "writer", t);
        for (file, offset) in [5, 4, 1, 0, 1].into_iter().enumerate() {
            let at = t + Duration::seconds(offset);
            g.record_file_write(1, offset as f32, at);
            g.record_file_damage(1, file as u64, Some(offset as f32), at);
        }
        let at = t + Duration::seconds(4);
        let burst = Duration::seconds(3);
        assert_eq!(g.file_writes_in(1, at, burst), (3, 2.0));
        assert_eq!(g.damaged_files_in(1, at, burst), (3, 2.0));
        assert_eq!(g.damaged_files_in(1, at, Duration::seconds(-1)), (0, 0.0));
    }

    #[test]
    fn shuffled_windows_match_a_direct_scan() {
        let mut g = ProcessTreeGraph::new();
        let t = t0();
        start(&mut g, 1, 0, "writer", t);
        let mut reference = Vec::new();
        // Each block arrives out of order. Multiple samples share timestamps.
        for block in 0..120 {
            for i in 0..100 {
                let millis = block * 1000 + ((i * 37) % 50) * 20;
                let entropy = (i % 9) as f32;
                g.record_file_write(1, entropy, t + Duration::milliseconds(millis));
                reference.push((millis, entropy));
            }
            let end = block * 1000 + 999;
            for seconds in [3, 60] {
                let mut sum = 0.0;
                let mut count = 0;
                for &(millis, entropy) in &reference {
                    if (end - seconds * 1000..=end).contains(&millis) {
                        count += 1;
                        sum += entropy;
                    }
                }
                let actual = g.file_writes_in(
                    1,
                    t + Duration::milliseconds(end),
                    Duration::seconds(seconds),
                );
                assert_eq!(actual, (count, sum / count as f32));
            }
        }
    }

    #[test]
    fn invalid_entropy_and_large_byte_counts_keep_metrics_representable() {
        let mut g = ProcessTreeGraph::new();
        let now = t0();
        start(&mut g, 1, 0, "writer", now);
        for entropy in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
            g.record_file_write(1, entropy, now);
        }
        g.record_network_connect(1, "192.0.2.1", u64::MAX, now);
        g.record_network_connect(1, "192.0.2.1", 1, now);
        let m = g.metrics(1, now);
        assert_eq!(m.files_modified_count, 3);
        assert_eq!(m.avg_written_file_entropy, 0.0);
        assert_eq!(m.unique_external_ips, 1);
        assert_eq!(m.outbound_bytes_total, u64::MAX);
        assert_eq!(g.guardrail_context(1, 0, now), (None, 0, 0.0));
    }

    #[test]
    fn alert_tree_caps_work_and_does_not_bridge_hidden_nodes() {
        let tree = SharedProcessTreeGraph::new();
        let at = t0();
        tree.with_graph_mut(|g| {
            g.record_process_start(1, 0, "root", "root", None, at);
            g.record_process_start(2, 1, "bad/name", "bad", None, at);
            g.record_process_start(3, 2, "leaf", "leaf", None, at);
        });
        let safe = tree.alert_tree(1, at, "root").unwrap();
        assert!(safe.partial);
        assert_eq!(safe.nodes.len(), 1);
        tree.with_graph_mut(|g| {
            for pid in 4..200 {
                g.record_process_start(pid, 1, "child", "child", None, at);
            }
        });
        let wide = tree.alert_tree(1, at, "root").unwrap();
        assert!(wide.partial);
        assert!(wide.nodes.len() <= 64);
        let deep = SharedProcessTreeGraph::new();
        deep.with_graph_mut(|g| {
            for pid in 1..40 {
                g.record_process_start(pid, pid - 1, "node", "node", None, at);
            }
        });
        let chain = deep.alert_tree(1, at, "node").unwrap();
        assert!(chain.partial);
        assert_eq!(chain.nodes.len(), MAX_LINEAGE_DEPTH);
    }

    #[test]
    fn unmeasured_writes_count_without_hiding_a_burst() {
        let now = Utc::now();
        let burst = Duration::seconds(3);
        let mut g = ProcessTreeGraph::new();
        g.record_process_start(1, 0, "a.exe", "a.exe", None, now);
        for _ in 0..30 {
            g.record_unmeasured_write(1, now);
        }
        assert_eq!(g.file_writes_in(1, now, burst), (30, 0.0));
        for _ in 0..9 {
            g.record_file_write(1, 8.0, now);
        }
        let (count, average) = g.file_writes_in(1, now, burst);
        assert_eq!(count, 39);
        assert!(average < 2.0, "too few measurements: {average}");
        g.record_file_write(1, 8.0, now);
        assert_eq!(g.file_writes_in(1, now, burst), (40, 8.0));

        // The same for files it scrambled.
        for file in 0..30 {
            g.record_file_damage(1, file, None, now);
        }
        assert_eq!(g.damaged_files_in(1, now, burst), (0, 0.0));
        for file in 30..39 {
            g.record_file_damage(1, file, Some(8.0), now);
        }
        assert_eq!(g.damaged_files_in(1, now, burst), (9, 8.0));
        g.record_file_damage(1, 39, Some(8.0), now);
        assert_eq!(g.damaged_files_in(1, now, burst), (40, 8.0));
    }

    #[test]
    fn a_long_burst_is_sampled_but_its_start_is_fully_measured() {
        let now = Utc::now();
        let mut g = ProcessTreeGraph::new();
        g.record_process_start(1, 0, "a.exe", "a.exe", None, now);
        let mut measured = 0;
        for n in 0..1064 {
            if g.wants_measurement(1, now) {
                measured += 1;
                g.record_file_write(1, 8.0, now);
            } else {
                assert!(n >= FULLY_MEASURED_WRITES);
                g.record_unmeasured_write(1, now);
            }
        }
        assert_eq!(measured, 64 + 1000 / MEASURE_ONE_IN);
        assert_eq!(g.file_writes_in(1, now, Duration::seconds(3)), (1064, 8.0));
        assert!(g.wants_measurement(1, now + Duration::seconds(4)));
    }
}
