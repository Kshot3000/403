//! Decode packed Microsoft-Windows-Kernel-Process UserData. No native session,
//! header timestamp assumptions, filesystem lookup or signature inference.
//! Layout reference (ProcessStartArgs, ProcessRundownArgs_V1, ProcessStopArgs):
//! https://github.com/repnz/etw-providers-docs/blob/d5f68e8acda5da154ab44e405b610dd8c2ba1164/Manifests-Win10-18990/Microsoft-Windows-Kernel-Process.xml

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
            .chunks_exact(2)
            .position(|u| u == [0, 0])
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

/// Use a canonical UUID (convert Windows GUID fields before calling).
/// Only the listed manifest versions are accepted. Unknown layouts must
/// be counted separately by the provider adapter, never guessed by length.
pub fn decode(provider: Uuid, id: u16, version: u8, data: &[u8]) -> Result<Record, Error> {
    if provider != PROVIDER || !matches!((id, version), (1, 0..=3) | (2, 0..=2)) {
        return Err(Error::Unsupported);
    }
    if data.len() > u16::MAX as usize {
        return Err(Error::Size);
    }
    let mut f = Fields(data);
    let pid = f.u32()?;
    let sequence = if matches!((id, version), (1, 3) | (2, 2)) {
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
        return Ok(Record::Stop { instance, exit });
    }

    let parent_pid = f.u32()?;
    if version == 3 {
        f.take(8)?;
    } // parent sequence
    f.take(4)?; // session
    if version >= 1 {
        f.take(4)?;
    } // flags
    if version == 3 {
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
    f.finish()?;
    // Validate lengths before allocation. Keep room for name and enrichment
    // in the 16 KiB ingress budget. Do not silently truncate a process path.
    if image.is_empty() || image.len() > 8192 {
        return Err(Error::Image);
    }
    let mut image_path = String::with_capacity(image.len() / 2 * 3);
    for unit in char::decode_utf16(
        image
            .chunks_exact(2)
            .map(|u| u16::from_le_bytes([u[0], u[1]])),
    ) {
        image_path.push(unit.map_err(|_| Error::Image)?);
    }
    image_path.shrink_to_fit();
    if image_path.ends_with(['\\', '/']) {
        return Err(Error::Image);
    }
    Ok(Record::Start {
        instance,
        parent_pid,
        image_path,
    })
}

impl Record {
    /// Supply independently enriched metadata for this exact instance. In
    /// particular, missing Authenticode evidence must not become is_signed=false.
    /// Stop payloads have no PPID or full path, so use the saved start metadata.
    pub fn submit(
        self,
        input: &Ingress,
        key: Instance,
        process: ProcessInfo,
    ) -> Result<Submit, Error> {
        if key.pid != process.pid {
            return Err(Error::Mismatch);
        }
        match self {
            Self::Start {
                instance,
                parent_pid,
                image_path,
            } => {
                if key != instance
                    || parent_pid != process.ppid
                    || image_path != process.image_path
                    || image_path.rsplit(['\\', '/']).next() != Some(process.image_name.as_str())
                {
                    return Err(Error::Mismatch);
                }
                Ok(input.submit(Lifecycle::Start, instance.created, process))
            }
            Self::Stop { instance, exit } => {
                if key != instance {
                    return Err(Error::Mismatch);
                }
                Ok(input.submit(
                    Lifecycle::Stop {
                        started_at: instance.created,
                    },
                    exit,
                    process,
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        etw_collector::{fixture, ingress},
        SharedProcessTreeGraph,
    };
    use common::EventType;
    use tokio::sync::mpsc;

    const TIME: u64 = 133_485_408_000_000_001; // 2024-01-01 UTC + 100ns
    const PATH: &str = r"C:\Synthetic\Demo🌙.exe";

    fn wide(data: &mut Vec<u8>, text: &str) {
        data.extend(text.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
    }

    fn start(version: u8) -> Vec<u8> {
        let mut b = 42u32.to_le_bytes().to_vec();
        if version == 3 {
            b.extend(77u64.to_le_bytes());
        }
        b.extend(TIME.to_le_bytes());
        b.extend(7u32.to_le_bytes());
        if version == 3 {
            b.extend(55u64.to_le_bytes());
        }
        b.extend(1u32.to_le_bytes());
        if version >= 1 {
            b.extend(0u32.to_le_bytes());
        }
        if version == 3 {
            b.extend([0; 8]);
            b.extend([1, 1, 0, 0, 0, 0, 0, 16, 0, 32, 0, 0]);
        }
        wide(&mut b, PATH);
        if version >= 2 {
            b.extend([0; 8]);
            wide(&mut b, "fixture");
            wide(&mut b, "");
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
        for v in 0..=3 {
            let Record::Start {
                instance,
                parent_pid,
                image_path,
            } = decode(PROVIDER, 1, v, &start(v)).unwrap()
            else {
                panic!()
            };
            assert_eq!(instance.pid, 42);
            assert_eq!(instance.created.timestamp(), 1_704_067_200);
            assert_eq!(instance.created.timestamp_subsec_nanos(), 100);
            assert_eq!(instance.sequence, (v == 3).then_some(77));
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
        for (id, v, mut bytes) in (0..=3)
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
        for (id, version) in [(1, 4), (2, 3), (3, 0)] {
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
        let process = fixture(42, 7, "Demo🌙.exe");
        let wrong = Instance {
            sequence: Some(78),
            ..instance
        };
        assert_eq!(
            decode(PROVIDER, 2, 2, &stop(2))
                .unwrap()
                .submit(&input, wrong, process.clone()),
            Err(Error::Mismatch)
        );
        assert_eq!(
            decode(PROVIDER, 1, 3, &start(3)).unwrap().submit(
                &input,
                instance,
                fixture(42, 8, "Demo🌙.exe")
            ),
            Err(Error::Mismatch)
        );
        assert_eq!(
            record.submit(&input, instance, process.clone()),
            Ok(Submit::Queued)
        );
        assert_eq!(
            decode(PROVIDER, 2, 2, &stop(2))
                .unwrap()
                .submit(&input, instance, process),
            Ok(Submit::Queued)
        );
        drop(input);
        worker.run(&tree, &tx).await.unwrap();
        assert_eq!(stats.starts().submitted, 1);
        assert_eq!(stats.stops().submitted, 1);
        assert_eq!(rx.try_recv().unwrap().event_type, EventType::ProcessStart);
        let exit = rx.try_recv().unwrap();
        assert_eq!(exit.event_type, EventType::ProcessStop);
        assert_eq!(exit.process.image_path, PATH);
        assert_eq!(exit.process.lineage, ["Demo🌙.exe"]);
        assert_eq!(
            tree.with_graph(|g| g.get(42).unwrap().stopped_at),
            Some(exit.timestamp_utc)
        );
    }
}
