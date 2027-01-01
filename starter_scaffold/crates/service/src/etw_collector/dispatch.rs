//! Provider-dispatch router for the five canonical ETW providers. Unknown
//! GUIDs and malformed records fail closed and increment accounting counters.
//! No native subscription is opened here.

use super::{
    dns_client, kernel_file, kernel_process, powershell, provider_by_guid, tcpip, GUID_DNS_CLIENT,
    GUID_KERNEL_FILE, GUID_KERNEL_PROCESS, GUID_POWERSHELL, GUID_TCPIP,
};
use crate::process_tree::ProcessTreeGraph;
use chrono::{DateTime, Utc};
use common::{
    EventType, NetworkDetail, NetworkProtocol, ProcessInfo, ScriptDetail, TelemetryEvent,
};
use std::collections::{hash_map::DefaultHasher, BTreeSet, HashMap, HashSet};
use std::hash::{Hash, Hasher};
use uuid::Uuid;

const MAX_TRACKED: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    UnknownProvider,
    Unsupported,
    Size,
    Truncated,
    Trailing,
    Malformed,
    Unresolved,
    Mismatch,
    Capacity,
}

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counts {
    pub observed: u64,
    pub decoded: u64,
    pub unknown_provider: u64,
    pub unsupported: u64,
    pub malformed: u64,
    pub unresolved: u64,
    pub mismatch: u64,
    pub capacity: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Decoded {
    Process(ProcessRecord),
    File(kernel_file::Record),
    Tcp(tcpip::Record),
    Dns(dns_client::Record),
    Powershell(powershell::Record),
}

/// Kernel-Process records stay opaque outside this module so dispatch can
/// still route the fifth canonical provider without exposing packed fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProcessRecord {
    Start {
        pid: u32,
        parent_pid: u32,
        image_path: String,
        created: DateTime<Utc>,
    },
    Stop {
        pid: u32,
        created: DateTime<Utc>,
        exit: DateTime<Utc>,
    },
}

pub struct Context<'a> {
    pub timestamp: DateTime<Utc>,
    pub process: ProcessInfo,
    pub sample: Option<&'a [u8]>,
}

/// Alias used by the live intake bridge. Decoding stays on [`Dispatcher`].
pub type Router = Dispatcher;

#[derive(Default)]
pub struct Dispatcher {
    counts: Counts,
    // One start rejection cutoff per PID, independent of graph pruning. No image paths or
    // command lines are retained for stop-before-start delivery.
    blocked_through: HashMap<u32, DateTime<Utc>>,
    cutoffs_by_time: BTreeSet<(DateTime<Utc>, u32)>,
    connections: HashMap<u64, Connection>,
    by_time: BTreeSet<(DateTime<Utc>, u64)>,
    evictions: u64,
    names: HashMap<u64, String>,
    // Previous generation of `names`. Files are opened constantly, so a full
    // table must drop its oldest names, never refuse new ones.
    older_names: HashMap<u64, String>,
    // Files that a program made itself. Writing them again loses nothing of the
    // person's. Keys hold the program's PID.
    own_files: Recent,
    // Where a program put new files full of random data, and where it deleted
    // files it had not made. Both for one name means it swapped the original for
    // a scrambled copy, in either order.
    random_copies: Recent,
    deleted: Recent,
    // Opens that ended by making a new file, until the kernel names the file.
    made_new: HashSet<u64>,
    looked_at: HashMap<u64, Looks>,
    // The last file event added nothing to judge a program by.
    nothing_new: bool,
    // Programs whose first opened file was scored. That reaches the ones that
    // were running before 403. Their later opens say nothing.
    opened_files: Recent,
}

/// How often a file was measured lately.
struct Looks {
    since: DateTime<Utc>,
    count: u8,
    /// When it last counted as one modified file in the 60 second metrics.
    counted: Option<DateTime<Utc>>,
}

/// Reading files is slow, and a backlog delays a freeze. The first write can be
/// seen before its data lands, so one look is not enough.
const LOOKS_PER_SECOND: u8 = 4;

/// The latest [`MAX_TRACKED`] keys at least, and at most twice that.
#[derive(Default)]
struct Recent {
    new: HashSet<u64>,
    old: HashSet<u64>,
}

impl Recent {
    fn insert(&mut self, key: u64) {
        if self.new.len() >= MAX_TRACKED {
            self.old = std::mem::take(&mut self.new);
        }
        self.new.insert(key);
    }

    fn contains(&self, key: u64) -> bool {
        self.new.contains(&key) || self.old.contains(&key)
    }
}

fn file_key_of(pid: u32, path: &str) -> u64 {
    let mut hasher = DefaultHasher::new();
    (pid, path.to_lowercase()).hash(&mut hasher);
    hasher.finish()
}

/// The same for `report.docx`, `report.docx.locked` and `report.locked`.
fn copy_key_of(pid: u32, path: &str) -> u64 {
    let name_at = path.rfind(['\\', '/']).map_or(0, |slash| slash + 1);
    let stem = path[name_at..]
        .find('.')
        .map_or(path.len(), |dot| name_at + dot);
    file_key_of(pid, &path[..stem])
}

/// Random data that a compressed format does not explain.
fn is_scrambled(sample: &kernel_file::Sample) -> bool {
    sample.entropy > crate::guardrails::RANSOMWARE_ENTROPY_THRESHOLD && !sample.intact
}

/// Recorded for an original that was deleted after a scrambled copy was made.
const MAX_ENTROPY: f32 = 8.0;

struct Connection {
    pid: u32,
    started: DateTime<Utc>,
    connected: DateTime<Utc>,
    endpoint: tcpip::Endpoint,
}

// Require the context to match the tracked process at event time, even
// for provider versions without a PID in the payload.
fn owner(
    graph: &ProcessTreeGraph,
    process: &ProcessInfo,
    at: DateTime<Utc>,
) -> Result<DateTime<Utc>, Error> {
    let node = graph.get(process.pid).ok_or(Error::Unresolved)?;
    if node.started_at > at
        || node.stopped_at.is_some_and(|stop| at > stop)
        || node.parent_pid != process.ppid
        || node.image_path != process.image_path
        || node.image_name != process.image_name
    {
        return Err(Error::Mismatch);
    }
    Ok(node.started_at)
}

impl Dispatcher {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn counts(&self) -> Counts {
        self.counts
    }

    fn map_file(err: kernel_file::Error) -> Error {
        match err {
            kernel_file::Error::Unsupported => Error::Unsupported,
            kernel_file::Error::Size => Error::Size,
            kernel_file::Error::Truncated => Error::Truncated,
            kernel_file::Error::Trailing => Error::Trailing,
            kernel_file::Error::Name => Error::Malformed,
        }
    }

    fn map_tcp(err: tcpip::Error) -> Error {
        match err {
            tcpip::Error::Unsupported => Error::Unsupported,
            tcpip::Error::Size => Error::Size,
            tcpip::Error::Truncated => Error::Truncated,
            tcpip::Error::Trailing => Error::Trailing,
            tcpip::Error::Address | tcpip::Error::Text => Error::Malformed,
        }
    }

    fn map_dns(err: dns_client::Error) -> Error {
        match err {
            dns_client::Error::Unsupported => Error::Unsupported,
            dns_client::Error::Size => Error::Size,
            dns_client::Error::Truncated => Error::Truncated,
            dns_client::Error::Trailing => Error::Trailing,
            dns_client::Error::Domain => Error::Malformed,
        }
    }

    fn map_ps(err: powershell::Error) -> Error {
        match err {
            powershell::Error::Unsupported => Error::Unsupported,
            powershell::Error::Size => Error::Size,
            powershell::Error::Truncated => Error::Truncated,
            powershell::Error::Trailing => Error::Trailing,
            powershell::Error::Script | powershell::Error::Range => Error::Malformed,
        }
    }

    fn map_process(err: kernel_process::Error) -> Error {
        match err {
            kernel_process::Error::Unsupported => Error::Unsupported,
            kernel_process::Error::Size => Error::Size,
            kernel_process::Error::Truncated => Error::Truncated,
            kernel_process::Error::Trailing => Error::Trailing,
            kernel_process::Error::Capacity => Error::Capacity,
            kernel_process::Error::Mismatch | kernel_process::Error::Unverified => Error::Mismatch,
            _ => Error::Malformed,
        }
    }

    /// Keep at least the latest [`MAX_TRACKED`] names, and at most twice that.
    fn remember_name(&mut self, key: u64, name: String) {
        if key == 0 {
            return;
        }
        if !self.names.contains_key(&key) && self.names.len() >= MAX_TRACKED {
            self.older_names = std::mem::take(&mut self.names);
        }
        self.names.insert(key, name);
    }

    fn tracked_name(&self, key: u64) -> Option<&String> {
        self.names.get(&key).or_else(|| self.older_names.get(&key))
    }

    /// Prefer an explicit replay/test sample. Live Kernel-File Write events
    /// carry no payload, so sample the tracked path when the caller has none.
    /// `None` means the write could not be measured.
    fn write_sample(path: Option<&str>, sample: Option<&[u8]>) -> Option<kernel_file::Sample> {
        match sample {
            Some(bytes) => Some(kernel_file::Sample::of(path.unwrap_or(""), bytes)),
            None => kernel_file::sample_written(path?),
        }
    }

    /// True when the event just normalized need not be scored. Scoring every one
    /// takes so long that starts of other programs are noticed late.
    pub(super) fn added_nothing(&self) -> bool {
        self.nothing_new
    }

    /// Whether to read this file now, and whether it is a newly modified file for
    /// the 60 second metrics.
    fn look(&mut self, file: u64, now: DateTime<Utc>) -> (bool, bool) {
        if self.looked_at.len() >= MAX_TRACKED && !self.looked_at.contains_key(&file) {
            self.looked_at.clear();
        }
        let looks = self.looked_at.entry(file).or_insert(Looks {
            since: now,
            count: 0,
            counted: None,
        });
        if now >= looks.since + chrono::Duration::seconds(1) {
            looks.since = now;
            looks.count = 0;
        }
        if looks.count >= LOOKS_PER_SECOND {
            return (false, false);
        }
        looks.count += 1;
        let first = looks
            .counted
            .is_none_or(|last| now >= last + chrono::Duration::seconds(60));
        if first {
            looks.counted = Some(now);
        }
        (true, first)
    }

    /// Note what a write did to the file, for the ransomware rule. A program
    /// that fills its own new files with random data is downloading, unpacking
    /// or saving. Ransomware destroys files that were there before.
    ///
    /// Returns true when nothing of the person's was changed for the worse.
    fn judge_write(
        &mut self,
        graph: &mut ProcessTreeGraph,
        pid: u32,
        path: &str,
        sample: Option<kernel_file::Sample>,
        at: DateTime<Utc>,
    ) -> bool {
        let file = file_key_of(pid, path);
        let own = self.own_files.contains(file);
        match sample {
            Some(sample) if !is_scrambled(&sample) => {
                if !own {
                    graph.clear_file_damage(pid, file);
                }
            }
            Some(sample) if own => {
                let copy = copy_key_of(pid, path);
                self.random_copies.insert(copy);
                if self.deleted.contains(copy) {
                    graph.record_file_damage(pid, copy, Some(sample.entropy), at);
                }
            }
            None if own => {}
            sample => graph.record_file_damage(pid, file, sample.map(|s| s.entropy), at),
        }
        own || sample.is_some_and(|sample| sample.intact)
    }

    /// Count capacity evictions separately from raw decoder outcomes.
    pub fn connection_evictions(&self) -> u64 {
        self.evictions
    }

    fn begin_connect(&mut self, tcb: u64, at: DateTime<Utc>) -> Result<(), Error> {
        if tcb == 0 {
            return Err(Error::Malformed);
        }
        // Delayed records must not replace newer endpoints. A new connect
        // invalidates the previous owner even if the new context fails.
        if let Some(old) = self.connections.get(&tcb) {
            if at < old.connected {
                return Err(Error::Mismatch);
            }
            self.by_time.remove(&(old.connected, tcb));
            self.connections.remove(&tcb);
        }
        Ok(())
    }

    /// Apply lifetime evidence independently of event publication. Unresolved
    /// stops still update exit history but cannot supply a telemetry owner.
    pub(super) fn apply_stop(
        &mut self,
        graph: &mut ProcessTreeGraph,
        pid: u32,
        created: DateTime<Utc>,
        exit: DateTime<Utc>,
    ) -> Result<(), Error> {
        if exit < created {
            return Err(Error::Mismatch);
        }
        let Some(node) = graph.get(pid) else {
            self.block_through(pid, exit);
            return Err(Error::Unresolved);
        };
        if created < node.started_at {
            return Err(Error::Mismatch);
        }
        if created > node.started_at {
            // A newer instance exited without a matching start.
            // Forget the stale owner, never publish the newer stop
            // under the old image or let it own future activity.
            if node.stopped_at.is_some_and(|stop| created < stop) {
                return Err(Error::Mismatch);
            }
            graph.forget_process(pid);
            self.block_through(pid, exit);
            return Err(Error::Unresolved);
        }
        if node.stopped_at.is_some() {
            return Err(Error::Mismatch);
        }
        self.block_through(pid, exit);
        graph.record_process_stop(pid, exit);
        Ok(())
    }

    /// A validated but dropped start invalidates an older owner. Do not
    /// create a node or infer an exit. Leave the exact start eligible for
    /// subsequent full delivery, even after delayed older records arrive.
    pub(super) fn apply_start_hint(
        &mut self,
        graph: &mut ProcessTreeGraph,
        pid: u32,
        created: DateTime<Utc>,
    ) {
        if let Some(node) = graph.get(pid) {
            if created <= node.started_at || node.stopped_at.is_some_and(|end| created <= end) {
                return;
            }
            graph.forget_process(pid);
        }
        // Parsed FILETIMEs are restricted to the Unix epoch or later.
        self.block_through(pid, created - chrono::Duration::nanoseconds(1));
    }

    fn block_through(&mut self, pid: u32, cutoff: DateTime<Utc>) {
        if let Some(&previous) = self.blocked_through.get(&pid) {
            if previous >= cutoff {
                return;
            }
            self.cutoffs_by_time.remove(&(previous, pid));
        }
        self.blocked_through.insert(pid, cutoff);
        self.cutoffs_by_time.insert((cutoff, pid));
        if self.blocked_through.len() > MAX_TRACKED {
            if let Some((_, oldest)) = self.cutoffs_by_time.pop_first() {
                self.blocked_through.remove(&oldest);
            }
        }
    }

    fn remember_connect(&mut self, tcb: u64, connection: Connection) {
        // One timestamp per retained TCB, including after repeated reuse.
        // Missing disconnects must not prevent admission of new flows.
        if self.connections.len() == MAX_TRACKED {
            if let Some((_, oldest)) = self.by_time.pop_first() {
                self.connections.remove(&oldest);
                self.evictions += 1;
            }
        }
        self.by_time.insert((connection.connected, tcb));
        self.connections.insert(tcb, connection);
    }

    fn account(&mut self, result: Result<Decoded, Error>) -> Result<Decoded, Error> {
        match &result {
            Ok(_) => self.counts.decoded += 1,
            Err(Error::UnknownProvider) => self.counts.unknown_provider += 1,
            Err(Error::Unsupported) => self.counts.unsupported += 1,
            Err(Error::Unresolved) => self.counts.unresolved += 1,
            Err(Error::Mismatch) => self.counts.mismatch += 1,
            Err(Error::Capacity) => self.counts.capacity += 1,
            Err(_) => self.counts.malformed += 1,
        }
        result
    }

    /// Route one packed record. Unknown provider GUIDs never reach a decoder.
    pub fn decode(
        &mut self,
        provider: Uuid,
        id: u16,
        version: u8,
        data: &[u8],
    ) -> Result<Decoded, Error> {
        self.counts.observed += 1;
        let result = self.decode_inner(provider, id, version, data);
        self.account(result)
    }

    fn decode_inner(
        &mut self,
        provider: Uuid,
        id: u16,
        version: u8,
        data: &[u8],
    ) -> Result<Decoded, Error> {
        let Some(entry) = provider_by_guid(provider) else {
            return Err(Error::UnknownProvider);
        };
        match entry.guid {
            GUID_KERNEL_PROCESS => {
                let record = kernel_process::decode(provider, id, version, data)
                    .map_err(Self::map_process)?;
                Ok(Decoded::Process(match record {
                    kernel_process::Record::Start {
                        instance,
                        parent_pid,
                        image_path,
                    } => ProcessRecord::Start {
                        pid: instance.pid,
                        parent_pid,
                        image_path,
                        created: instance.created,
                    },
                    kernel_process::Record::Stop { instance, exit } => ProcessRecord::Stop {
                        pid: instance.pid,
                        created: instance.created,
                        exit,
                    },
                }))
            }
            GUID_KERNEL_FILE => {
                let record =
                    kernel_file::decode(provider, id, version, data).map_err(Self::map_file)?;
                match &record {
                    kernel_file::Record::Create {
                        irp,
                        file_object,
                        file_name,
                        reported_new,
                    } => {
                        self.remember_name(*file_object, file_name.clone());
                        if !reported_new {
                            self.made_new.remove(irp);
                        }
                    }
                    // Other operations can end with the same number. Only an open
                    // is followed by the name of a new file, see `normalize`.
                    kernel_file::Record::Finished { irp, result }
                        if *result == kernel_file::FILE_CREATED =>
                    {
                        if self.made_new.len() >= MAX_TRACKED {
                            self.made_new.clear();
                        }
                        self.made_new.insert(*irp);
                    }
                    _ => {}
                }
                Ok(Decoded::File(record))
            }
            GUID_TCPIP => {
                let record = tcpip::decode(provider, id, version, data).map_err(Self::map_tcp)?;
                if matches!(record, tcpip::Record::Connect { tcb: 0, .. }) {
                    return Err(Error::Malformed);
                }
                Ok(Decoded::Tcp(record))
            }
            GUID_DNS_CLIENT => dns_client::decode(provider, id, version, data)
                .map(Decoded::Dns)
                .map_err(Self::map_dns),
            GUID_POWERSHELL => powershell::decode(provider, id, version, data)
                .map(Decoded::Powershell)
                .map_err(Self::map_ps),
            _ => Err(Error::UnknownProvider),
        }
    }

    /// Convert a decoded record into a schema-shaped telemetry event and
    /// update the process-tree metrics the guardrails consume.
    pub fn normalize(
        &mut self,
        graph: &mut ProcessTreeGraph,
        decoded: Decoded,
        ctx: Context<'_>,
    ) -> Result<TelemetryEvent, Error> {
        self.nothing_new = false;
        let mut process = ctx.process;
        process.lineage = graph.lineage(process.pid);
        let (event_type, timestamp, network_detail, script_detail) = match decoded {
            Decoded::Process(ProcessRecord::Start {
                pid,
                parent_pid,
                image_path,
                created,
            }) => {
                // Do not emit starts the graph would ignore. A late start
                // must not resurrect an exited PID or borrow newer lineage.
                if pid != process.pid
                    || self
                        .blocked_through
                        .get(&pid)
                        .is_some_and(|cutoff| created <= *cutoff)
                    || graph.get(pid).is_some_and(|node| {
                        created <= node.started_at
                            || node.stopped_at.is_some_and(|exit| created < exit)
                    })
                {
                    return Err(Error::Mismatch);
                }
                let image_name = image_path
                    .rsplit(['\\', '/'])
                    .next()
                    .filter(|name| !name.is_empty())
                    .ok_or(Error::Malformed)?
                    .to_owned();
                process.image_name = image_name.clone();
                process.image_path = image_path.clone();
                process.ppid = parent_pid;
                graph.record_process_start(
                    pid,
                    parent_pid,
                    image_name,
                    image_path,
                    process.command_line.clone(),
                    created,
                );
                process.lineage = graph.lineage(pid);
                (EventType::ProcessStart, created, None, None)
            }
            Decoded::Process(ProcessRecord::Stop { pid, created, exit }) => {
                if pid != process.pid {
                    return Err(Error::Mismatch);
                }
                self.apply_stop(graph, pid, created, exit)?;
                (EventType::ProcessStop, exit, None, None)
            }
            Decoded::File(kernel_file::Record::Create {
                irp,
                file_name,
                reported_new,
                ..
            }) => {
                let program = file_key_of(process.pid, &process.image_path);
                self.nothing_new = reported_new || self.opened_files.contains(program);
                self.opened_files.insert(program);
                if reported_new && self.made_new.remove(&irp) {
                    self.own_files.insert(file_key_of(process.pid, &file_name));
                }
                // Create is path bookkeeping only. Counting it as a zero-entropy
                // write dilutes the 3s ransomware average below the 7.2 gate.
                (EventType::FileWriteBurst, ctx.timestamp, None, None)
            }
            Decoded::File(kernel_file::Record::Write {
                file_object,
                file_key,
                ..
            }) => {
                let path = self
                    .tracked_name(file_object)
                    .or_else(|| self.tracked_name(file_key))
                    .cloned();
                let (look, first) = match &path {
                    Some(path) => self.look(file_key_of(process.pid, path), ctx.timestamp),
                    None => (true, true),
                };
                self.nothing_new = !look;
                if look {
                    let sample = Self::write_sample(path.as_deref(), ctx.sample);
                    let harmless = path.as_deref().is_some_and(|path| {
                        self.judge_write(graph, process.pid, path, sample, ctx.timestamp)
                    });
                    self.nothing_new = harmless;
                    match sample {
                        _ if !first || harmless => {}
                        Some(sample) => {
                            graph.record_file_write(process.pid, sample.entropy, ctx.timestamp)
                        }
                        None => graph.record_unmeasured_write(process.pid, ctx.timestamp),
                    }
                }
                (EventType::FileWriteBurst, ctx.timestamp, None, None)
            }
            Decoded::File(kernel_file::Record::Finished { .. }) => {
                self.nothing_new = true;
                (EventType::FileWriteBurst, ctx.timestamp, None, None)
            }
            Decoded::File(kernel_file::Record::Delete { file_object, path }) => {
                // The path it was opened by matches the one seen when it was made.
                let path = self.tracked_name(file_object).cloned().unwrap_or(path);
                if !self.own_files.contains(file_key_of(process.pid, &path)) {
                    let copy = copy_key_of(process.pid, &path);
                    self.deleted.insert(copy);
                    if self.random_copies.contains(copy) {
                        graph.record_file_damage(
                            process.pid,
                            copy,
                            Some(MAX_ENTROPY),
                            ctx.timestamp,
                        );
                    }
                }
                (EventType::FileWriteBurst, ctx.timestamp, None, None)
            }
            Decoded::File(kernel_file::Record::Rename {
                file_object,
                file_key,
                path,
            }) => {
                if let Some(path) = path {
                    // Saving to a temporary file and renaming it is still the
                    // program's own file.
                    let own = self
                        .tracked_name(file_object)
                        .is_some_and(|old| self.own_files.contains(file_key_of(process.pid, old)));
                    if own {
                        self.own_files.insert(file_key_of(process.pid, &path));
                    }
                    self.remember_name(file_object, path.clone());
                    self.remember_name(file_key, path);
                }
                graph.record_file_rename(process.pid, ctx.timestamp);
                (EventType::FileWriteBurst, ctx.timestamp, None, None)
            }
            Decoded::Tcp(tcpip::Record::Connect { pid, endpoint, tcb }) => {
                self.begin_connect(tcb, ctx.timestamp)?;
                if pid.is_some_and(|value| value != process.pid) {
                    return Err(Error::Mismatch);
                }
                let started = owner(graph, &process, ctx.timestamp)?;
                // A 1002 request still reports an attempted destination and
                // invalidates a reused TCB, but cannot authorize byte attribution.
                // Only a successful 1033 completion carries a validated PID.
                if pid.is_some() {
                    self.remember_connect(
                        tcb,
                        Connection {
                            pid: process.pid,
                            started,
                            connected: ctx.timestamp,
                            endpoint: endpoint.clone(),
                        },
                    );
                }
                graph.record_network_connect(
                    process.pid,
                    endpoint.remote_ip.clone(),
                    0,
                    ctx.timestamp,
                );
                (
                    EventType::NetworkConnect,
                    ctx.timestamp,
                    Some(NetworkDetail {
                        remote_ip: Some(endpoint.remote_ip),
                        remote_port: Some(endpoint.remote_port),
                        protocol: Some(endpoint.protocol),
                        dns_domain: None,
                    }),
                    None,
                )
            }
            Decoded::Tcp(tcpip::Record::Disconnect { tcb, pid, endpoint }) => {
                let connection = self.connections.get(&tcb).ok_or(Error::Unresolved)?;
                if pid != process.pid
                    || connection.pid != pid
                    || connection.endpoint != endpoint
                    || ctx.timestamp < connection.connected
                    || owner(graph, &process, ctx.timestamp)? != connection.started
                {
                    return Err(Error::Mismatch);
                }
                self.by_time.remove(&(connection.connected, tcb));
                self.connections.remove(&tcb);
                // Closing a flow must not extend its metric window or add bytes.
                (
                    EventType::NetworkDisconnect,
                    ctx.timestamp,
                    Some(NetworkDetail {
                        remote_ip: Some(endpoint.remote_ip),
                        remote_port: Some(endpoint.remote_port),
                        protocol: Some(endpoint.protocol),
                        dns_domain: None,
                    }),
                    None,
                )
            }
            Decoded::Tcp(tcpip::Record::Send { tcb, bytes }) => {
                let connection = self.connections.get(&tcb).ok_or(Error::Unresolved)?;
                if connection.pid != process.pid
                    || ctx.timestamp < connection.connected
                    || owner(graph, &process, ctx.timestamp)? != connection.started
                {
                    return Err(Error::Mismatch);
                }
                let endpoint = connection.endpoint.clone();
                graph.record_network_connect(
                    process.pid,
                    endpoint.remote_ip.clone(),
                    u64::from(bytes),
                    ctx.timestamp,
                );
                (
                    EventType::NetworkConnect,
                    ctx.timestamp,
                    Some(NetworkDetail {
                        remote_ip: Some(endpoint.remote_ip),
                        remote_port: Some(endpoint.remote_port),
                        protocol: Some(NetworkProtocol::TCP),
                        dns_domain: None,
                    }),
                    None,
                )
            }
            Decoded::Dns(record) => (
                EventType::DnsQuery,
                ctx.timestamp,
                Some(NetworkDetail {
                    remote_ip: None,
                    remote_port: Some(53),
                    protocol: Some(NetworkProtocol::UDP),
                    dns_domain: Some(record.domain),
                }),
                None,
            ),
            Decoded::Powershell(record) => {
                let (snippet, encoded, entropy, score, host) = match record {
                    powershell::Record::ScriptBlock {
                        snippet,
                        encoded_command,
                        entropy,
                        obfuscation_score,
                        ..
                    } => (snippet, encoded_command, entropy, obfuscation_score, None),
                    powershell::Record::Invocation {
                        host_application,
                        snippet,
                        encoded_command,
                        entropy,
                        obfuscation_score,
                    } => (
                        snippet,
                        encoded_command,
                        entropy,
                        obfuscation_score,
                        host_application,
                    ),
                };
                if process.command_line.is_none() {
                    process.command_line = host.or_else(|| encoded.then_some(snippet.clone()));
                }
                let _ = (encoded, entropy);
                (
                    EventType::PowershellScriptBlock,
                    ctx.timestamp,
                    None,
                    Some(ScriptDetail {
                        script_snippet_truncated: Some(snippet),
                        obfuscation_score: Some(score),
                    }),
                )
            }
        };
        let metrics = graph.metrics(process.pid, timestamp);
        Ok(TelemetryEvent {
            event_id: Uuid::new_v4(),
            timestamp_utc: timestamp,
            event_type,
            process,
            metrics_window_60s: Some(metrics),
            network_detail,
            script_detail,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::etw_collector::{GUID_DNS_CLIENT, GUID_KERNEL_FILE, GUID_POWERSHELL, GUID_TCPIP};

    fn provider(guid: &str) -> Uuid {
        Uuid::parse_str(guid).unwrap()
    }

    #[test]
    fn unknown_guid_is_counted_and_never_decoded() {
        let mut dispatcher = Dispatcher::new();
        assert_eq!(
            dispatcher.decode(Uuid::nil(), 1, 0, &[]).err(),
            Some(Error::UnknownProvider)
        );
        assert_eq!(dispatcher.counts().unknown_provider, 1);
        assert_eq!(dispatcher.counts().decoded, 0);
        assert_eq!(dispatcher.counts().observed, 1);
    }

    #[test]
    fn truncated_known_provider_increments_malformed() {
        let mut dispatcher = Dispatcher::new();
        assert_eq!(
            dispatcher
                .decode(provider(GUID_KERNEL_FILE), 16, 1, &[0, 1, 2])
                .err(),
            Some(Error::Truncated)
        );
        assert_eq!(dispatcher.counts().malformed, 1);
        assert_eq!(
            dispatcher.decode(provider(GUID_TCPIP), 1002, 0, &[]).err(),
            Some(Error::Truncated)
        );
        assert_eq!(
            dispatcher
                .decode(provider(GUID_DNS_CLIENT), 3006, 0, &[])
                .err(),
            Some(Error::Truncated)
        );
        assert_eq!(
            dispatcher
                .decode(provider(GUID_POWERSHELL), 4104, 1, &[])
                .err(),
            Some(Error::Truncated)
        );
        assert_eq!(dispatcher.counts().malformed, 4);
    }

    #[test]
    fn send_without_prior_connect_fails_closed() {
        let mut dispatcher = Dispatcher::new();
        let mut data = 0xAAu64.to_le_bytes().to_vec();
        data.extend([0; 12]);
        data.extend(8u32.to_le_bytes());
        data.extend([0; 32]);
        let decoded = dispatcher
            .decode(provider(GUID_TCPIP), 1073, 0, &data)
            .unwrap();
        let mut graph = ProcessTreeGraph::new();
        let process = ProcessInfo {
            pid: 7,
            ppid: 1,
            image_name: "net.exe".into(),
            image_path: r"C:\Synthetic\net.exe".into(),
            command_line: None,
            sha256: None,
            is_signed: true,
            signer_name: None,
            integrity_level: None,
            lineage: Vec::new(),
        };
        graph.record_process_start(
            7,
            1,
            "net.exe",
            r"C:\Synthetic\net.exe",
            None,
            DateTime::<Utc>::UNIX_EPOCH,
        );
        let err = dispatcher
            .normalize(
                &mut graph,
                decoded,
                Context {
                    timestamp: DateTime::<Utc>::UNIX_EPOCH,
                    process,
                    sample: None,
                },
            )
            .unwrap_err();
        assert_eq!(err, Error::Unresolved);
    }

    fn context(pid: u32, seconds: i64) -> Context<'static> {
        Context {
            timestamp: DateTime::UNIX_EPOCH + chrono::Duration::seconds(seconds),
            process: crate::etw_collector::fixture(pid, 1, "demo.exe"),
            sample: None,
        }
    }

    fn start(graph: &mut ProcessTreeGraph, pid: u32, seconds: i64) {
        let c = context(pid, seconds);
        graph.record_process_start(
            pid,
            1,
            c.process.image_name,
            c.process.image_path,
            None,
            c.timestamp,
        );
    }

    fn connect(tcb: u64, pid: u32) -> Decoded {
        Decoded::Tcp(tcpip::Record::Connect {
            tcb,
            pid: Some(pid),
            endpoint: tcpip::Endpoint {
                remote_ip: "203.0.113.5".into(),
                remote_port: 443,
                protocol: NetworkProtocol::TCP,
            },
        })
    }

    fn send(tcb: u64) -> Decoded {
        Decoded::Tcp(tcpip::Record::Send { tcb, bytes: 42 })
    }

    #[test]
    fn decoding_a_connect_alone_cannot_authorize_sends() {
        let mut d = Dispatcher::new();
        let mut g = ProcessTreeGraph::new();
        start(&mut g, 7, 0);
        let mut payload = 9u64.to_le_bytes().to_vec();
        for ip in [[10, 0, 0, 2], [203, 0, 113, 5]] {
            payload.extend(16u32.to_le_bytes());
            payload.extend(2u16.to_le_bytes());
            payload.extend(443u16.to_be_bytes());
            payload.extend(ip);
            payload.extend([0; 8]);
        }
        payload.extend([0; 8]);
        let decoded = d.decode(provider(GUID_TCPIP), 1002, 0, &payload).unwrap();
        assert_eq!(
            d.normalize(&mut g, send(9), context(7, 1)).unwrap_err(),
            Error::Unresolved
        );
        let mut bad = context(7, 1);
        bad.process.image_path = "different.exe".into();
        assert_eq!(
            d.normalize(&mut g, decoded, bad).unwrap_err(),
            Error::Mismatch
        );
        assert_eq!(
            d.normalize(&mut g, send(9), context(7, 2)).unwrap_err(),
            Error::Unresolved
        );
        assert_eq!(g.metrics(7, context(7, 2).timestamp).unique_external_ips, 0);
    }

    #[test]
    fn a_request_invalidates_reused_tcb_without_authorizing_sends() {
        let mut d = Dispatcher::new();
        let mut g = ProcessTreeGraph::new();
        start(&mut g, 7, 0);
        d.normalize(&mut g, connect(9, 7), context(7, 2)).unwrap();
        let mut request = connect(9, 7);
        let Decoded::Tcp(tcpip::Record::Connect { pid, .. }) = &mut request else {
            unreachable!()
        };
        *pid = None;
        assert_eq!(
            d.normalize(&mut g, request.clone(), context(7, 1))
                .unwrap_err(),
            Error::Mismatch
        );
        d.normalize(&mut g, send(9), context(7, 3)).unwrap();
        d.normalize(&mut g, request, context(7, 4)).unwrap();
        assert!(d.connections.is_empty() && d.by_time.is_empty());
        assert_eq!(
            d.normalize(&mut g, send(9), context(7, 5)).unwrap_err(),
            Error::Unresolved
        );
        assert_eq!(
            g.metrics(7, context(7, 5).timestamp).outbound_bytes_total,
            42
        );
    }

    #[test]
    fn disconnect_only_retires_the_matching_flow() {
        let mut d = Dispatcher::new();
        let mut g = ProcessTreeGraph::new();
        start(&mut g, 7, 0);
        start(&mut g, 8, 0);
        let close = |pid, remote_port| {
            Decoded::Tcp(tcpip::Record::Disconnect {
                tcb: 9,
                pid,
                endpoint: tcpip::Endpoint {
                    remote_ip: "203.0.113.5".into(),
                    remote_port,
                    protocol: NetworkProtocol::TCP,
                },
            })
        };
        d.normalize(&mut g, connect(9, 7), context(7, 2)).unwrap();
        for (record, ctx) in [
            (close(7, 443), context(7, 1)),
            (close(7, 80), context(7, 3)),
            (close(8, 443), context(7, 3)),
            (close(8, 443), context(8, 3)),
        ] {
            assert_eq!(
                d.normalize(&mut g, record, ctx).unwrap_err(),
                Error::Mismatch
            );
        }
        d.normalize(&mut g, send(9), context(7, 3)).unwrap();
        g.record_process_stop(7, context(7, 4).timestamp);
        start(&mut g, 7, 5);
        assert_eq!(
            d.normalize(&mut g, close(7, 443), context(7, 6))
                .unwrap_err(),
            Error::Mismatch
        );
        d.normalize(&mut g, connect(9, 7), context(7, 7)).unwrap();
        assert_eq!(
            d.normalize(&mut g, close(7, 443), context(7, 6))
                .unwrap_err(),
            Error::Mismatch
        );
        d.normalize(&mut g, close(7, 443), context(7, 8)).unwrap();
        assert!(d.connections.is_empty() && d.by_time.is_empty());
        for record in [close(7, 443), send(9)] {
            assert_eq!(
                d.normalize(&mut g, record, context(7, 9)).unwrap_err(),
                Error::Unresolved
            );
        }
    }

    #[test]
    fn sends_require_the_original_process_lifetime() {
        let mut d = Dispatcher::new();
        let mut g = ProcessTreeGraph::new();
        start(&mut g, 7, 0);
        start(&mut g, 8, 0);
        d.normalize(&mut g, connect(9, 7), context(7, 1)).unwrap();
        for c in [context(8, 2), context(7, 0)] {
            assert_eq!(
                d.normalize(&mut g, send(9), c).unwrap_err(),
                Error::Mismatch
            );
        }
        assert_eq!(
            g.metrics(8, context(8, 2).timestamp).outbound_bytes_total,
            0
        );
        g.record_process_stop(7, context(7, 3).timestamp);
        assert_eq!(
            d.normalize(&mut g, send(9), context(7, 4)).unwrap_err(),
            Error::Mismatch
        );
        start(&mut g, 7, 5);
        assert_eq!(
            d.normalize(&mut g, send(9), context(7, 6)).unwrap_err(),
            Error::Mismatch
        );
        assert_eq!(
            g.metrics(7, context(7, 6).timestamp).outbound_bytes_total,
            0
        );
        d.normalize(&mut g, connect(9, 7), context(7, 7)).unwrap();
        let event = d.normalize(&mut g, send(9), context(7, 8)).unwrap();
        assert_eq!(event.metrics_window_60s.unwrap().outbound_bytes_total, 42);
    }

    #[test]
    fn rejected_reconnect_invalidates_old_mapping_without_seeding_new_one() {
        let mut d = Dispatcher::new();
        let mut g = ProcessTreeGraph::new();
        start(&mut g, 7, 0);
        d.normalize(&mut g, connect(9, 7), context(7, 2)).unwrap();
        assert_eq!(
            d.normalize(&mut g, connect(9, 7), context(7, 1))
                .unwrap_err(),
            Error::Mismatch
        );
        d.normalize(&mut g, send(9), context(7, 3)).unwrap();
        assert_eq!(
            d.normalize(&mut g, connect(9, 8), context(7, 4))
                .unwrap_err(),
            Error::Mismatch
        );
        assert_eq!(
            d.normalize(&mut g, send(9), context(7, 5)).unwrap_err(),
            Error::Unresolved
        );
        assert!(d.by_time.is_empty());
        assert_eq!(
            g.metrics(7, context(7, 5).timestamp).outbound_bytes_total,
            42
        );
    }

    #[test]
    fn normal_stop_survives_graph_pruning_and_duplicate_delivery() {
        let mut d = Dispatcher::new();
        let mut g = ProcessTreeGraph::new();
        start(&mut g, 7, 1);
        let stop = Decoded::Process(ProcessRecord::Stop {
            pid: 7,
            created: context(7, 1).timestamp,
            exit: context(7, 2).timestamp,
        });
        d.normalize(&mut g, stop.clone(), context(7, 2)).unwrap();
        assert_eq!(
            d.normalize(&mut g, stop, context(7, 2)).unwrap_err(),
            Error::Mismatch
        );
        g.prune(context(7, 70).timestamp);
        assert!(g.is_empty());
        let delayed = Decoded::Process(ProcessRecord::Start {
            pid: 7,
            parent_pid: 1,
            image_path: "demo.exe".into(),
            created: context(7, 1).timestamp,
        });
        assert_eq!(
            d.normalize(&mut g, delayed, context(7, 1)).unwrap_err(),
            Error::Mismatch
        );
        assert!(g.is_empty());
    }

    #[test]
    fn recent_exits_are_bounded_and_never_move_backwards() {
        let mut d = Dispatcher::new();
        for pid in 1..=MAX_TRACKED as u32 + 1 {
            d.block_through(pid, context(pid, i64::from(pid)).timestamp);
        }
        assert!(!d.blocked_through.contains_key(&1));
        d.block_through(2, context(2, 8000).timestamp);
        d.block_through(2, context(2, 1).timestamp);
        assert_eq!(d.blocked_through[&2], context(2, 8000).timestamp);
        assert_eq!(d.blocked_through.len(), MAX_TRACKED);
        assert_eq!(d.cutoffs_by_time.len(), MAX_TRACKED);
        assert_eq!(d.cutoffs_by_time.first().unwrap().1, 3);
    }

    #[test]
    fn connection_history_is_bounded_and_reuse_does_not_leak_index_entries() {
        let mut d = Dispatcher::new();
        let mut g = ProcessTreeGraph::new();
        start(&mut g, 7, 0);
        for tcb in 1..=MAX_TRACKED as u64 {
            let Decoded::Tcp(tcpip::Record::Connect { endpoint, .. }) = connect(tcb, 7) else {
                unreachable!()
            };
            d.remember_connect(
                tcb,
                Connection {
                    pid: 7,
                    started: DateTime::UNIX_EPOCH,
                    connected: context(7, 1).timestamp,
                    endpoint,
                },
            );
        }
        for i in 2..10 {
            d.normalize(&mut g, connect(1, 7), context(7, i)).unwrap();
        }
        let next = MAX_TRACKED as u64 + 1;
        d.normalize(&mut g, connect(next, 7), context(7, 10))
            .unwrap();
        assert_eq!(d.connections.len(), MAX_TRACKED);
        assert_eq!(d.by_time.len(), MAX_TRACKED);
        assert_eq!(d.connection_evictions(), 1);
        assert_eq!(
            d.normalize(&mut g, send(2), context(7, 11)).unwrap_err(),
            Error::Unresolved
        );
        for key in [1, next] {
            d.normalize(&mut g, send(key), context(7, 11)).unwrap();
        }
    }

    #[test]
    fn ransomware_is_still_measured_after_thousands_of_opened_files() {
        let dir = std::env::temp_dir().join(format!("403-names-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let bytes: Vec<u8> = (0..=255u8).cycle().take(4096).collect();

        let file = |id: u16, object: u64, tail: &dyn Fn(&mut Vec<u8>)| {
            // Version 1 layouts from kernel_file.
            let mut data = Vec::new();
            if id == 16 {
                data.extend(0u64.to_le_bytes()); // ByteOffset
            }
            data.extend(0x11u64.to_le_bytes()); // Irp
            data.extend(object.to_le_bytes());
            tail(&mut data);
            data
        };
        let create = |object: u64, name: &str| {
            file(12, object, &|data| {
                data.extend([0; 16]); // Thread, then 12 option bytes
                data.extend(name.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
            })
        };
        let write = |object: u64| {
            file(16, object, &|data| {
                data.extend(0u64.to_le_bytes()); // FileKey
                data.extend([0; 16]); // Thread, IOSize, IOFlags, ExtraFlags
            })
        };

        let mut d = Dispatcher::new();
        let mut g = ProcessTreeGraph::new();
        start(&mut g, 7, 0);
        let guid = provider(GUID_KERNEL_FILE);
        for object in 1..=3 * MAX_TRACKED as u64 {
            d.decode(guid, 12, 1, &create(object, r"C:\Synthetic\ordinary.txt"))
                .unwrap();
        }
        assert!(d.names.len() + d.older_names.len() <= 2 * MAX_TRACKED);
        for object in 1_000_000..1_000_060u64 {
            let path = dir.join(format!("{object}.txt"));
            std::fs::write(&path, &bytes).unwrap();
            d.decode(guid, 12, 1, &create(object, path.to_str().unwrap()))
                .unwrap();
            let decoded = d.decode(guid, 16, 1, &write(object)).unwrap();
            d.normalize(&mut g, decoded, context(7, 1)).unwrap();
        }
        let (_, count, entropy) = g.guardrail_context(7, 1, context(7, 1).timestamp);
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(count, 60);
        assert!(entropy > 7.2, "entropy {entropy}");
    }
}
