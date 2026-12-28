//! Decode packed Microsoft-Windows-Kernel-Process UserData. No native session,
//! header timestamp assumptions, filesystem lookup or signature inference.
//! Layout reference (ProcessStartArgs, ProcessRundownArgs_V1, ProcessStopArgs):
//! https://github.com/repnz/etw-providers-docs/blob/d5f68e8acda5da154ab44e405b610dd8c2ba1164/Manifests-Win10-18990/Microsoft-Windows-Kernel-Process.xml
//! Start version 4 is what Windows build 26100 sends. Its layout comes from that
//! build's own manifest: version 3 plus a trailing SecurityMitigations u32.

#[cfg(any(windows, test))]
mod binding;

use super::{
    ingress::{Ingress, Submit},
    Lifecycle, GUID_KERNEL_PROCESS,
};
use chrono::{DateTime, Utc};
use common::ProcessInfo;
use uuid::Uuid;

const PROVIDER: Uuid = match Uuid::try_parse(GUID_KERNEL_PROCESS) {
    Ok(id) => id,
    Err(_) => panic!("invalid Kernel-Process GUID"),
};

/// Metadata check only. Full payload validation stays on the decoder worker.
pub(super) fn supported_lifecycle(provider: Uuid, id: u16, version: u8) -> bool {
    provider == PROVIDER && matches!((id, version), (1, 0..=4) | (2, 0..=2))
}

/// Creation time is the payload FILETIME, including its 100 ns precision.
/// Sequence numbers distinguish generations on newer provider versions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Instance {
    pub pid: u32,
    pub created: DateTime<Utc>,
    pub sequence: Option<u64>,
}

// Intentionally no Debug for records containing local paths.
pub enum Record {
    Start {
        instance: Instance,
        parent_pid: u32,
        image_path: String,
    },
    Stop {
        instance: Instance,
        exit: DateTime<Utc>,
    },
}

/// Safe to count by variant. No raw payloads or identifiers in errors.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Unsupported,
    Size,
    Truncated,
    Trailing,
    Time,
    Sid,
    Image,
    Mismatch,
    Unverified,
    Capacity,
}

struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, size: usize) -> Result<&'a [u8], Error> {
        let (value, rest) = self.0.split_at_checked(size).ok_or(Error::Truncated)?;
        self.0 = rest;
        Ok(value)
    }

    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn time(&mut self) -> Result<DateTime<Utc>, Error> {
        const UNIX_EPOCH: u64 = 116_444_736_000_000_000;
        let ticks = self.u64()?.checked_sub(UNIX_EPOCH).ok_or(Error::Time)?;
        // Only accept timestamps that serialize as four-digit RFC 3339 years.
        if ticks >= 253_402_300_800 * 10_000_000 {
            return Err(Error::Time);
        }
        DateTime::from_timestamp(
            (ticks / 10_000_000) as i64,
            ((ticks % 10_000_000) * 100) as u32,
        )
        .ok_or(Error::Time)
    }

    fn wide(&mut self) -> Result<&'a [u8], Error> {
        let units = self
            .0
            .as_chunks::<2>()
            .0
            .iter()
            .position(|u| *u == [0, 0])
            .ok_or(Error::Truncated)?;
        let value = self.take(units * 2)?;
        self.take(2)?;
        Ok(value)
    }

    fn finish(self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::Trailing)
        }
    }
}

// Borrow the image bytes so overflow handling can validate a start
// without allocating or retaining a path in the callback.
enum Parsed<'a> {
    Start {
        instance: Instance,
        parent_pid: u32,
        image: &'a [u8],
    },
    Stop {
        instance: Instance,
        exit: DateTime<Utc>,
    },
}

fn read_image(image: &[u8], mut emit: impl FnMut(char)) -> Result<(), Error> {
    let mut last = None;
    for unit in char::decode_utf16(
        image
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_le_bytes),
    ) {
        let ch = unit.map_err(|_| Error::Image)?;
        emit(ch);
        last = Some(ch);
    }
    if matches!(last, None | Some('\\' | '/')) {
        return Err(Error::Image);
    }
    Ok(())
}

pub(super) fn start_identity(provider: Uuid, version: u8, data: &[u8]) -> Result<Instance, Error> {
    let Parsed::Start {
        instance, image, ..
    } = parse(provider, 1, version, data)?
    else {
        return Err(Error::Unsupported);
    };
    read_image(image, |_| {})?;
    Ok(instance)
}

/// Use a canonical UUID (convert Windows GUID fields before calling).
/// Only the listed manifest versions are accepted. Unknown layouts must
/// be counted separately by the provider adapter, never guessed by length.
pub fn decode(provider: Uuid, id: u16, version: u8, data: &[u8]) -> Result<Record, Error> {
    match parse(provider, id, version, data)? {
        Parsed::Stop { instance, exit } => Ok(Record::Stop { instance, exit }),
        Parsed::Start {
            instance,
            parent_pid,
            image,
        } => {
            let mut image_path = String::with_capacity(image.len() / 2 * 3);
            read_image(image, |ch| image_path.push(ch))?;
            image_path.shrink_to_fit();
            Ok(Record::Start {
                instance,
                parent_pid,
                image_path,
            })
        }
    }
}

fn parse(provider: Uuid, id: u16, version: u8, data: &[u8]) -> Result<Parsed<'_>, Error> {
    if !supported_lifecycle(provider, id, version) {
        return Err(Error::Unsupported);
    }
    if data.len() > u16::MAX as usize {
        return Err(Error::Size);
    }
    let mut f = Fields(data);
    let pid = f.u32()?;
    let sequence = if matches!((id, version), (1, 3 | 4) | (2, 2)) {
        Some(f.u64()?)
    } else {
        None
    };
    let created = f.time()?;
    let instance = Instance {
        pid,
        created,
        sequence,
    };
    if id == 2 {
        let exit = f.time()?;
        if exit < created {
            return Err(Error::Time);
        }
        // ExitCode, elevation, handles, two commit counters, and (v1+)
        // cycle count plus five 32-bit activity counters.
        f.take(if version == 0 { 28 } else { 56 })?;
        // The short ANSI name is not authoritative for identity. Do not
        // retain it or reinterpret bytes using a guessed code page.
        let end = f.0.iter().position(|b| *b == 0).ok_or(Error::Truncated)?;
        f.take(end + 1)?;
        f.finish()?;
        return Ok(Parsed::Stop { instance, exit });
    }

    let parent_pid = f.u32()?;
    if version >= 3 {
        f.take(8)?;
    } // parent sequence
    f.take(4)?; // session
    if version >= 1 {
        f.take(4)?;
    } // flags
    if version >= 3 {
        f.take(8)?; // elevation fields
        let sid = f.take(8)?;
        if sid[0] != 1 || sid[1] > 15 {
            return Err(Error::Sid);
        }
        f.take(usize::from(sid[1]) * 4)?;
    }
    let image = f.wide()?;
    if version >= 2 {
        f.take(8)?; // checksum, timestamp
        f.wide()?; // package full name
        f.wide()?; // package relative app ID
    }
    if version >= 4 {
        f.take(4)?; // security mitigations (Windows build 26100 and later)
    }
    f.finish()?;
    // Validate lengths before allocation. Keep room for name and enrichment
    // in the 16 KiB ingress budget. Do not silently truncate a process path.
    if image.is_empty() || image.len() > 8192 {
        return Err(Error::Image);
    }
    Ok(Parsed::Start {
        instance,
        parent_pid,
        image,
    })
}

/// Only the handle-bound verifier can construct this admission token.
/// It travels with the checked record, never through the wire schema.
pub(super) struct PinnedStart(Instance);

impl PinnedStart {
    pub(super) fn matches(&self, pid: u32, created: DateTime<Utc>) -> bool {
        self.0.pid == pid && self.0.created == created
    }
}

/// Result supplied by an offline verifier. A lookup error, an unsupported
/// signature format or a missing catalog check is not evidence of absence.
#[derive(Clone, Copy)]
pub enum Signature {
    Verified,
    Unsigned,
    Unknown,
}

/// Evidence must refer to the decoded start. The verifier remains responsible
/// for establishing file identity and detecting replacement during the check.
pub struct Evidence<'a> {
    pub instance: Instance,
    pub image_path: &'a str,
    pub signature: Signature,
}

/// One serialized owner per provider session. Discard on session reset.
/// Only accepted starts are retained. Stops reuse exactly the saved metadata,
/// without copying command lines, package strings or caller-provided lineage.
/// Errors precede queue admission and must be counted by the provider.
pub struct ProcessPairs {
    input: Ingress,
    active: std::collections::HashMap<u32, (Instance, ProcessInfo)>,
    string_bytes: usize,
}

impl ProcessPairs {
    pub const MAX_ACTIVE: usize = 4096;
    pub const MAX_STRING_BYTES: usize = 4 * 1024 * 1024;

    pub fn new(input: Ingress) -> Self {
        Self {
            input,
            active: Default::default(),
            string_bytes: 0,
        }
    }

    fn bytes(process: &ProcessInfo) -> usize {
        process.image_name.capacity() + process.image_path.capacity()
    }

    /// Submit in provider order. Preserve the old entry on intake failure.
    /// Capacity exhaustion is explicit, never a silent eviction of a live PID.
    pub fn start(&mut self, record: Record, evidence: Evidence<'_>) -> Result<Submit, Error> {
        let Record::Start {
            instance,
            parent_pid,
            image_path,
        } = record
        else {
            return Err(Error::Mismatch);
        };
        if instance != evidence.instance || image_path != evidence.image_path {
            return Err(Error::Mismatch);
        }
        self.admit_start(instance, parent_pid, image_path, evidence.signature, None)
    }

    fn admit_start(
        &mut self,
        instance: Instance,
        parent_pid: u32,
        image_path: String,
        signature: Signature,
        pin: Option<PinnedStart>,
    ) -> Result<Submit, Error> {
        let is_signed = match signature {
            Signature::Verified => true,
            Signature::Unsigned => false,
            Signature::Unknown => return Err(Error::Unverified),
        };
        let previous = self.active.get(&instance.pid);
        if let Some((old, _)) = previous {
            // The graph cannot distinguish two starts in one clock tick.
            if instance.created <= old.created {
                return Err(Error::Mismatch);
            }
        } else if self.active.len() >= Self::MAX_ACTIVE {
            return Err(Error::Capacity);
        }
        if image_path.capacity() > Self::MAX_STRING_BYTES {
            return Err(Error::Capacity);
        }
        let name = image_path
            .rsplit(['\\', '/'])
            .next()
            .filter(|s| !s.is_empty())
            .ok_or(Error::Image)?;
        let process = ProcessInfo {
            pid: instance.pid,
            ppid: parent_pid,
            image_name: name.to_owned(),
            image_path,
            command_line: None,
            sha256: None,
            is_signed,
            signer_name: None,
            integrity_level: None,
            lineage: Vec::new(),
        };
        let next_bytes = self.string_bytes - previous.map_or(0, |(_, old)| Self::bytes(old))
            + Self::bytes(&process);
        if next_bytes > Self::MAX_STRING_BYTES {
            return Err(Error::Capacity);
        }
        let outcome =
            self.input
                .submit_inner(Lifecycle::Start, instance.created, process.clone(), pin);
        if outcome == Submit::Queued {
            self.active.insert(instance.pid, (instance, process));
            self.string_bytes = next_bytes;
        }
        Ok(outcome)
    }

    pub fn stop(&mut self, record: Record) -> Result<Submit, Error> {
        let Record::Stop { instance, exit } = record else {
            return Err(Error::Mismatch);
        };
        let (key, process) = self.active.get(&instance.pid).ok_or(Error::Mismatch)?;
        if *key != instance || exit < instance.created {
            return Err(Error::Mismatch);
        }
        let outcome = self.input.submit(
            Lifecycle::Stop {
                started_at: instance.created,
            },
            exit,
            process.clone(),
        );
        if outcome == Submit::Queued {
            self.string_bytes -= Self::bytes(process);
            self.active.remove(&instance.pid);
        }
        Ok(outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{etw_collector::ingress, SharedProcessTreeGraph};
    use common::EventType;
    use tokio::sync::mpsc;

    const TIME: u64 = 133_485_408_000_000_001; // 2024-01-01 UTC + 100ns
    const PATH: &str = r"C:\Synthetic\Demo🌙.exe";

    fn wide(data: &mut Vec<u8>, text: &str) {
        data.extend(text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
    }

    fn start(version: u8) -> Vec<u8> {
        let mut b = 42u32.to_le_bytes().to_vec();
        if version >= 3 {
            b.extend(77u64.to_le_bytes());
        }
        b.extend(TIME.to_le_bytes());
        b.extend(7u32.to_le_bytes());
        if version >= 3 {
            b.extend(55u64.to_le_bytes());
        }
        b.extend(1u32.to_le_bytes());
        if version >= 1 {
            b.extend(0u32.to_le_bytes());
        }
        if version >= 3 {
            b.extend([0; 8]);
            b.extend([1, 1, 0, 0, 0, 0, 0, 16, 0, 32, 0, 0]);
        }
        wide(&mut b, PATH);
        if version >= 2 {
            b.extend([0; 8]);
            wide(&mut b, "fixture");
            wide(&mut b, "");
        }
        if version >= 4 {
            b.extend(0u32.to_le_bytes());
        }
        b
    }

    fn stop(version: u8) -> Vec<u8> {
        let mut b = 42u32.to_le_bytes().to_vec();
        if version == 2 {
            b.extend(77u64.to_le_bytes());
        }
        b.extend(TIME.to_le_bytes());
        b.extend((TIME + 10_000_000).to_le_bytes());
        b.extend([0; 12]); // exit, elevation, handles
        b.extend([0; 16]); // commit totals
        if version > 0 {
            b.extend([0; 8]);
            b.extend([0; 20]);
        }
        b.extend(b"short.exe\0");
        b
    }

    #[test]
    fn all_supported_layouts_preserve_instance_time() {
        for v in 0..=4 {
            let Record::Start {
                instance,
                parent_pid,
                image_path,
            } = decode(PROVIDER, 1, v, &start(v)).unwrap()
            else {
                panic!()
            };
            assert_eq!(start_identity(PROVIDER, v, &start(v)).unwrap(), instance);
            assert_eq!(instance.pid, 42);
            assert_eq!(instance.created.timestamp(), 1_704_067_200);
            assert_eq!(instance.created.timestamp_subsec_nanos(), 100);
            assert_eq!(instance.sequence, (v >= 3).then_some(77));
            assert_eq!(parent_pid, 7);
            assert_eq!(image_path, PATH);
        }
        for v in 0..=2 {
            let Record::Stop { instance, exit } = decode(PROVIDER, 2, v, &stop(v)).unwrap() else {
                panic!()
            };
            assert_eq!(instance.sequence, (v == 2).then_some(77));
            assert_eq!(exit.timestamp(), 1_704_067_201);
            assert_eq!(exit.timestamp_subsec_nanos(), 100);
        }
    }

    #[test]
    fn rejects_every_truncated_prefix_and_trailing_data() {
        for (id, v, mut bytes) in (0..=4)
            .map(|v| (1, v, start(v)))
            .chain((0..=2).map(|v| (2, v, stop(v))))
        {
            for len in 0..bytes.len() {
                assert!(
                    decode(PROVIDER, id, v, &bytes[..len]).is_err(),
                    "{id}/{v} prefix {len}"
                );
            }
            bytes.push(0);
            assert_eq!(decode(PROVIDER, id, v, &bytes).err(), Some(Error::Trailing));
        }
    }

    #[test]
    fn unsupported_and_invalid_records_fail_without_exposing_data() {
        assert_eq!(
            decode(Uuid::nil(), 1, 0, &start(0)).err(),
            Some(Error::Unsupported)
        );
        for (id, version) in [(1, 5), (2, 3), (3, 0)] {
            assert_eq!(
                decode(PROVIDER, id, version, &[]).err(),
                Some(Error::Unsupported)
            );
        }
        assert_eq!(
            decode(PROVIDER, 1, 0, &vec![0; 65536]).err(),
            Some(Error::Size)
        );
        let mut b = start(3);
        b[49] = 16;
        assert_eq!(decode(PROVIDER, 1, 3, &b).err(), Some(Error::Sid));
        let mut b = start(0);
        b[20..22].copy_from_slice(&0xdc00u16.to_le_bytes());
        assert_eq!(decode(PROVIDER, 1, 0, &b).err(), Some(Error::Image));
        b.truncate(20);
        wide(&mut b, &"a".repeat(4097));
        assert_eq!(decode(PROVIDER, 1, 0, &b).err(), Some(Error::Image));
        for invalid in [0, u64::MAX, TIME - 1] {
            let mut b = stop(0);
            b[12..20].copy_from_slice(&invalid.to_le_bytes());
            assert_eq!(decode(PROVIDER, 2, 0, &b).err(), Some(Error::Time));
        }
    }

    #[tokio::test]
    async fn synthetic_pair_flows_through_worker_and_wrong_generation_never_queues() {
        let (input, worker, stats) = ingress::channel();
        let (tx, mut rx) = mpsc::channel(2);
        let tree = SharedProcessTreeGraph::new();
        let record = decode(PROVIDER, 1, 3, &start(3)).unwrap();
        let Record::Start { instance, .. } = record else {
            panic!()
        };
        let mut pairs = ProcessPairs::new(input);
        let wrong = Instance {
            sequence: Some(78),
            ..instance
        };
        let evidence = Evidence {
            instance,
            image_path: PATH,
            signature: Signature::Verified,
        };
        assert_eq!(pairs.start(record, evidence), Ok(Submit::Queued));
        assert_eq!(
            pairs.stop(Record::Stop {
                instance: wrong,
                exit: instance.created
            }),
            Err(Error::Mismatch)
        );
        assert_eq!(
            pairs.stop(decode(PROVIDER, 2, 2, &stop(2)).unwrap()),
            Ok(Submit::Queued)
        );
        assert_eq!(
            pairs.stop(decode(PROVIDER, 2, 2, &stop(2)).unwrap()),
            Err(Error::Mismatch)
        );
        assert!(pairs.active.is_empty());
        assert_eq!(pairs.string_bytes, 0);
        drop(pairs);
        worker.run(&tree, &tx).await.unwrap();
        assert_eq!(stats.starts().submitted, 1);
        assert_eq!(stats.stops().submitted, 1);
        assert_eq!(rx.try_recv().unwrap().event_type, EventType::ProcessStart);
        let exit = rx.try_recv().unwrap();
        assert_eq!(exit.event_type, EventType::ProcessStop);
        assert_eq!(exit.process.image_path, PATH);
        assert!(exit.process.is_signed);
        assert_eq!(exit.process.ppid, 7);
        assert!(exit.process.command_line.is_none());
        assert_eq!(exit.process.lineage, ["Demo🌙.exe"]);
        assert_eq!(
            tree.with_graph(|g| g.get(42).unwrap().stopped_at),
            Some(exit.timestamp_utc)
        );
    }

    fn instance(pid: u32, ticks: i64) -> Instance {
        Instance {
            pid,
            created: DateTime::UNIX_EPOCH + chrono::Duration::nanoseconds(ticks * 100),
            sequence: Some(ticks as u64),
        }
    }

    fn begin(
        pairs: &mut ProcessPairs,
        key: Instance,
        path: &str,
        signature: Signature,
    ) -> Result<Submit, Error> {
        pairs.start(
            Record::Start {
                instance: key,
                parent_pid: 1,
                image_path: path.to_owned(),
            },
            Evidence {
                instance: key,
                image_path: path,
                signature,
            },
        )
    }

    fn end(key: Instance) -> Record {
        Record::Stop {
            instance: key,
            exit: key.created + chrono::Duration::seconds(1),
        }
    }

    #[test]
    fn missing_or_mismatched_signing_evidence_never_enters_the_queue() {
        let (input, _worker, stats) = ingress::channel();
        let mut pairs = ProcessPairs::new(input);
        let key = instance(42, 1);
        assert_eq!(
            begin(&mut pairs, key, PATH, Signature::Unknown),
            Err(Error::Unverified)
        );
        for (other, path) in [(key, "other.exe"), (instance(42, 2), PATH)] {
            let record = Record::Start {
                instance: key,
                parent_pid: 1,
                image_path: PATH.to_owned(),
            };
            assert_eq!(
                pairs.start(
                    record,
                    Evidence {
                        instance: other,
                        image_path: path,
                        signature: Signature::Verified
                    }
                ),
                Err(Error::Mismatch)
            );
        }
        assert_eq!(stats.starts().submitted, 0);
        assert_eq!(pairs.stop(end(key)), Err(Error::Mismatch));
        assert_eq!(pairs.string_bytes, 0);
    }

    #[tokio::test]
    async fn only_the_new_lifetime_can_supply_exit_metadata() {
        let (input, worker, stats) = ingress::channel();
        let mut pairs = ProcessPairs::new(input);
        let old = instance(42, 1);
        let new = instance(42, 2);
        let collision = Instance {
            sequence: Some(99),
            ..new
        };
        assert_eq!(
            begin(&mut pairs, old, PATH, Signature::Verified),
            Ok(Submit::Queued)
        );
        assert_eq!(
            begin(&mut pairs, new, "other.exe", Signature::Unsigned),
            Ok(Submit::Queued)
        );
        for stale in [old, collision, new] {
            assert_eq!(
                begin(&mut pairs, stale, PATH, Signature::Verified),
                Err(Error::Mismatch)
            );
        }
        for stale in [
            old,
            collision,
            Instance {
                sequence: None,
                ..new
            },
        ] {
            assert_eq!(pairs.stop(end(stale)), Err(Error::Mismatch));
        }
        assert_eq!(pairs.stop(end(new)), Ok(Submit::Queued));
        assert_eq!(pairs.string_bytes, 0);
        drop(pairs);
        let (tx, mut rx) = mpsc::channel(3);
        worker
            .run(&SharedProcessTreeGraph::new(), &tx)
            .await
            .unwrap();
        assert_eq!(stats.starts().forwarded, 2);
        assert_eq!(stats.stops().forwarded, 1);
        assert!(rx.try_recv().unwrap().process.is_signed);
        let replacement = rx.try_recv().unwrap();
        let exit = rx.try_recv().unwrap();
        assert_eq!(replacement.process, exit.process);
        assert!(!exit.process.is_signed);
        assert_eq!(exit.process.image_name, "other.exe");
    }

    #[test]
    fn failed_handoffs_do_not_overwrite_or_remove_saved_metadata() {
        let (input, worker, stats) = ingress::channel();
        let mut pairs = ProcessPairs::new(input);
        for pid in 1..=ingress::QUEUE_CAPACITY as u32 {
            assert_eq!(
                begin(&mut pairs, instance(pid, 1), PATH, Signature::Verified),
                Ok(Submit::Queued)
            );
        }
        let bytes = pairs.string_bytes;
        let old = instance(1, 1);
        assert_eq!(
            begin(&mut pairs, instance(1, 2), "later.exe", Signature::Unsigned),
            Ok(Submit::Full)
        );
        assert_eq!(pairs.stop(end(old)), Ok(Submit::Full));
        drop(worker);
        assert_eq!(pairs.stop(end(old)), Ok(Submit::Closed));
        assert_eq!(pairs.active[&1].0, old);
        assert_eq!(pairs.string_bytes, bytes);
        assert_eq!(stats.starts().full, 1);
        assert_eq!(stats.stops().closed, 1);
    }

    #[test]
    fn retained_capacity_is_charged_before_queue_admission() {
        let (input, _worker, stats) = ingress::channel();
        let mut pairs = ProcessPairs::new(input);
        let key = instance(1, 1);
        let mut path = String::with_capacity(ProcessPairs::MAX_STRING_BYTES);
        path.push_str(PATH);
        assert_eq!(
            pairs.start(
                Record::Start {
                    instance: key,
                    parent_pid: 1,
                    image_path: path
                },
                Evidence {
                    instance: key,
                    image_path: PATH,
                    signature: Signature::Verified
                }
            ),
            Err(Error::Capacity)
        );
        assert_eq!(pairs.string_bytes, 0);
        assert_eq!(stats.starts().submitted, 0);
        assert_eq!(
            begin(&mut pairs, key, &"a".repeat(9000), Signature::Verified),
            Ok(Submit::Oversize)
        );
        assert_eq!(pairs.string_bytes, 0);
        assert!(pairs.active.is_empty());
    }
}
